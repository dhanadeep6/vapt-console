'use strict';
// VC_APPDEPS_V1 - Python packages and in-house executables, matched OFFLINE against the OSV records in the snapshot.
// Lives in lib/match next to packages.js. No network, no project changes. Called from index.js analyze().
//
// Inputs (from the collector, stored in the inventory so re-verify works without contacting the server):
//   inv.pythonEnvs  = [{ path, pythonVersion, status, error, packages:[{ name, version }] }]
//   inv.executables = [{ file, components:[{ name, version, ecosystem, cpe, source }], ... }]
// Output findings use the same shape as packages.js so enrich(), claims, re-verify and reports work unchanged.
const { CVE_RE } = require('../util');
let osvSeverity = () => null;
try { osvSeverity = require('./packages').osvSeverity || osvSeverity; } catch { /* optional */ }
const { semver } = require('../version');

// ---------------------------------------------------------------- PEP 440 (PyPI)
const PEP = /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d+)?)?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d+)?))?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$/i;
function pepParse(v) {
  const m = PEP.exec(String(v));
  if (!m) return null;
  const preTag = m[3] ? ({ alpha: 'a', a: 'a', beta: 'b', b: 'b', c: 'rc', pre: 'rc', preview: 'rc', rc: 'rc' })[m[3].toLowerCase()] : null;
  return {
    epoch: Number(m[1] || 0), rel: m[2].split('.').map(Number),
    pre: preTag ? [preTag, Number(m[4] || 0)] : null,
    post: m[5] !== undefined ? Number(m[5]) : (m[6] ? Number(m[7] || 0) : null),
    dev: m[8] ? Number(m[9] || 0) : null,
    local: m[10] ? m[10].toLowerCase().split(/[-_.]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x)) : null,
  };
}
const cmpNum = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
function pep440(a, b) {
  const x = pepParse(a), y = pepParse(b);
  if (!x || !y) return null;
  if (x.epoch !== y.epoch) return cmpNum(x.epoch, y.epoch);
  const n = Math.max(x.rel.length, y.rel.length);
  for (let i = 0; i < n; i++) { const d = cmpNum(x.rel[i] || 0, y.rel[i] || 0); if (d) return d; }
  // pre-release segment: a dev release of X sorts before X's alphas; no pre-release sorts after every pre-release
  const preKey = (p) => (p.pre ? p.pre : (p.post === null && p.dev !== null ? ['', -1] : ['~', 0]));
  const px = preKey(x), py = preKey(y);
  if (px[0] !== py[0]) return px[0] < py[0] ? -1 : 1;
  if (px[1] !== py[1]) return cmpNum(px[1], py[1]);
  const pa = x.post === null ? -1 : x.post, pb = y.post === null ? -1 : y.post;
  if (pa !== pb) return cmpNum(pa, pb);
  const da = x.dev === null ? Infinity : x.dev, db = y.dev === null ? Infinity : y.dev;
  if (da !== db) return cmpNum(da, db);
  if (!x.local && !y.local) return 0;
  if (!x.local) return -1;
  if (!y.local) return 1;
  for (let i = 0; i < Math.max(x.local.length, y.local.length); i++) {
    const p = x.local[i], q = y.local[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    if (p === q) continue;
    if (typeof p === 'number' && typeof q === 'number') return cmpNum(p, q);
    if (typeof p === 'number') return 1;
    if (typeof q === 'number') return -1;
    return p < q ? -1 : 1;
  }
  return 0;
}

// ---------------------------------------------------------------- range logic (same rules as packages.js, kind-aware)
const KINDS = {
  pypi: { cmp: pep440, label: 'PyPI' },
  go: { cmp: semver, label: 'Go' },
  crates: { cmp: semver, label: 'crates.io' },
  nuget: { cmp: semver, label: 'NuGet' },
};
const RANGE_TYPES = new Set(['SEMVER', 'ECOSYSTEM']); // the publishers use either; the version syntax is the ecosystem's own

/** true / false / null (cannot decide) */
function affected(a, version, cmp) {
  if ((a.versions || []).includes(version)) return true;
  let unknown = false;
  for (const r of a.ranges || []) {
    if (!RANGE_TYPES.has(r.type)) { if (!(a.versions || []).length && r.type !== 'GIT') unknown = true; continue; }
    let start = null;
    for (const e of r.events || []) {
      if (e.introduced !== undefined) { start = e.introduced; continue; }
      const end = e.fixed ?? e.last_affected ?? e.limit;
      if (end === undefined || start === null) continue;
      const lo = start === '0' ? 1 : cmp(version, start), hi = cmp(version, end);
      if (lo === null || hi === null) { unknown = true; start = null; continue; }
      if (lo >= 0 && (e.last_affected !== undefined ? hi <= 0 : hi < 0)) return true;
      start = null;
    }
    if (start !== null) {
      const lo = start === '0' ? 1 : cmp(version, start);
      if (lo === null) unknown = true; else if (lo >= 0) return true;
    }
  }
  return unknown ? null : false;
}
function fixedFor(a, version, cmp) {
  for (const r of a.ranges || []) {
    if (!RANGE_TYPES.has(r.type)) continue;
    let start = null;
    for (const e of r.events || []) {
      if (e.introduced !== undefined) { start = e.introduced; continue; }
      if (e.fixed !== undefined && start !== null) {
        const lo = start === '0' ? 1 : cmp(version, start), hi = cmp(version, e.fixed);
        if (lo !== null && hi !== null && lo >= 0 && hi < 0) return e.fixed;
      }
      if (e.fixed !== undefined || e.last_affected !== undefined || e.limit !== undefined) start = null;
    }
  }
  return null;
}

// ---------------------------------------------------------------- collectors' output -> packages to check
const pyNorm = (n) => String(n).toLowerCase().replace(/[-_.]+/g, '-');
const baseName = (f) => String(f).split(/[\\/]/).pop();

function collect(inv, notes, coverage) {
  const out = [];
  for (const env of Array.isArray(inv.pythonEnvs) ? inv.pythonEnvs : []) {
    const d = { path: env.path, status: env.status || 'ok', packages: 0, pythonVersion: env.pythonVersion || '' };
    coverage.pythonEnvs.push(d);
    if (env.status === 'error' || env.error) { d.error = String(env.error || 'unknown error').slice(0, 300); notes.push(`Python folder ${env.path}: ${d.error}`); continue; }
    const seen = new Set();
    for (const p of env.packages || []) {
      if (!p || !p.name || !p.version) continue;
      const k = `${pyNorm(p.name)}|${p.version}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ kind: 'pypi', eco: 'PyPI', name: pyNorm(p.name), names: [...new Set([pyNorm(p.name), String(p.name), String(p.name).toLowerCase(), pyNorm(p.name).replace(/-/g, '_')])], version: String(p.version), where: env.path,
        component: `${p.name} (PyPI, ${env.path})`, confidence: 'High', from: 'python' });
      d.packages++;
    }
    if (!d.packages) notes.push(`Python folder ${env.path}: no installed packages found (check that the folder is the virtual environment or contains site-packages).`);
    else notes.push(`Python folder ${env.path}: ${d.packages} installed package(s)${d.pythonVersion ? ', Python ' + d.pythonVersion : ''}.`);
  }
  for (const ex of Array.isArray(inv.executables) ? inv.executables : []) {
    const exe = baseName(ex.file);
    for (const c of ex.components || []) {
      if (!c || !c.name || !c.version) continue;
      let kind = null, eco = null, name = c.name, conf = 'High';
      if (c.ecosystem === 'go') { kind = 'go'; eco = 'Go'; }
      else if (c.name === 'Go toolchain') { kind = 'go'; eco = 'Go'; name = 'stdlib'; conf = 'Medium'; }
      else if (c.ecosystem === 'rust') { kind = 'crates'; eco = 'crates.io'; conf = 'Medium'; }
      else if (c.ecosystem === 'nuget') { kind = 'nuget'; eco = 'NuGet'; }
      else if (c.cpe === 'microsoft:.net' || c.cpe === 'rust-lang:rust') continue; // the .NET runtime is inventoried separately; the compiler version is not a library
      else { coverage.nativeComponents++; coverage.nativeList.push(`${c.name} ${c.version} in ${exe}`); continue; }
      out.push({ kind, eco, name, names: [name], version: String(c.version), where: ex.file, exe,
        component: `${c.name === 'Go toolchain' ? 'Go standard library' : c.name} (${eco}, embedded in ${exe})`, confidence: conf, from: 'exe', source: c.source });
      coverage.exeComponents++;
    }
  }
  return out;
}

function groupText(g) {
  const where = g.from === 'exe' ? g.exe : `the ${g.eco} environment ${g.where}`;
  const list = [...g.matched.values()];
  const fixes = list.filter((m) => m.fixed).map((m) => m.fixed).sort((a, b) => KINDS[g.kind].cmp(a, b) ?? 0);
  const noFix = [...new Set(list.filter((m) => !m.fixed).map((m) => m.id))];
  const target = fixes.length ? fixes[fixes.length - 1] : null;
  const owner = g.from === 'exe' ? `Ask the owner of ${g.exe} for a rebuild that uses ${g.label} ${target || 'a fixed release'} or later` : null;
  const fixText = target
    ? (owner || `Upgrade ${g.label} (installed ${g.version}) to ${target} or later in ${where}`) + `; this covers the ${list.filter((m) => m.fixed).length} advisory(ies) that have a fix. Re-check afterwards: a newer release may be needed if other advisories apply to it.`
    : null;
  const noFixText = noFix.length ? `No fixed ${g.label} release is published yet for ${noFix.slice(0, 6).join(', ')}${noFix.length > 6 ? ' and more' : ''} (installed ${g.version}, ${where}). Mitigate, replace the package, or monitor; they are re-checked after every feed update.` : null;
  return { fixText, noFixText };
}

function matchAppDeps(db, inv) {
  const notes = [], findings = [];
  const coverage = { pythonEnvs: [], pythonPackages: 0, exeComponents: 0, nativeComponents: 0, nativeList: [], feeds: {}, unsupportedRanges: 0, executables: Array.isArray(inv.executables) ? inv.executables.length : 0 };
  const pkgs = collect(inv, notes, coverage);
  coverage.pythonPackages = pkgs.filter((p) => p.from === 'python').length;
  if (!pkgs.length) {
    if (coverage.nativeComponents) notes.push(`Native libraries embedded in executables were found (${[...new Set(coverage.nativeList)].slice(0, 8).join('; ')}${coverage.nativeList.length > 8 ? '; ...' : ''}). They are listed for review; automatic CVE matching of embedded C/C++ libraries is not enabled.`);
    return { findings, notes, coverage };
  }
  let hasTable = true;
  try { db.prepare('SELECT 1 FROM osv LIMIT 1').get(); } catch { hasTable = false; }
  if (!hasTable) { notes.push('No OSV table in this snapshot - Python and executable dependencies were collected but not evaluated.'); return { findings, notes, coverage }; }
  for (const eco of new Set(pkgs.map((p) => p.eco))) {
    coverage.feeds[eco] = !!db.prepare('SELECT 1 FROM osv WHERE ecosystem = ? LIMIT 1').get(eco);
    if (!coverage.feeds[eco]) notes.push(`No OSV data loaded for ${eco} - those dependencies were collected but not evaluated. Enable "${eco}" under Feeds > Settings and update feeds.`);
  }
  const cache = new Map();
  const load = (p) => {
    const ck = `${p.eco}|${p.names.join('|')}`;
    if (cache.has(ck)) return cache.get(ck);
    const ph = p.names.map(() => '?').join(',');
    const rows = db.prepare(`SELECT body FROM osv WHERE ecosystem = ? AND name IN (${ph})`).all(p.eco, ...p.names);
    const seen = new Set(), list = [];
    for (const r of rows) { let v; try { v = JSON.parse(r.body); } catch { continue; } if (v && v.id && v.affected && !seen.has(v.id)) { seen.add(v.id); list.push(v); } }
    cache.set(ck, list);
    return list;
  };
  const groups = new Map();
  for (const p of pkgs) {
    if (!coverage.feeds[p.eco]) continue;
    const cmp = KINDS[p.kind].cmp;
    const fixKey = `pkg:${p.eco}:${p.name}:${p.where}`;
    for (const v of load(p)) {
      const res = affected(v.affected, p.version, cmp);
      if (res === null) { coverage.unsupportedRanges++; continue; }
      if (!res) continue;
      const malicious = /^MAL-/.test(v.id);
      const fixed = fixedFor(v.affected, p.version, cmp);
      if (!groups.has(fixKey)) groups.set(fixKey, { eco: p.eco, kind: p.kind, label: p.component.split(' (')[0], version: p.version, where: p.where, exe: p.exe, from: p.from, matched: new Map(), findings: [] });
      const g = groups.get(fixKey);
      g.matched.set(v.id, { id: v.id, fixed });
      const vendorUnfixed = !fixed && !malicious;
      const cves = [v.id, ...(v.aliases || []), ...(v.upstream || [])].filter((x) => CVE_RE.test(x));
      for (const cve of new Set(cves.length ? cves : [v.id])) {
        const f = {
          cve, advisory: v.id, title: v.summary, component: p.component, installedVersion: p.version,
          fixedVersion: fixed, vendorSeverity: osvSeverity(v), distroSeverity: false, vendorUnfixed,
          detectedBy: 'OSV', confidence: p.confidence, malicious,
          basis: malicious ? `OSV lists ${p.name}@${p.version} as a MALICIOUS package (${v.id}).`
            : `${p.from === 'exe' ? `Version ${p.version} was read from inside ${p.exe} (${p.source || 'embedded data'}) and ` : `Installed version ${p.version} `}is inside the affected range of ${v.id} (${p.eco})${fixed ? `; fixed in ${fixed}` : '; no fixed version published yet'}. Version match only: whether the vulnerable code is used is not checked.${p.confidence === 'Medium' ? ' Confidence is Medium because the version list inside a binary can be incomplete.' : ''}`,
          fixKey: vendorUnfixed ? `${fixKey}:nofix` : fixKey, fixAction: '', references: [`https://osv.dev/vulnerability/${v.id}`],
        };
        g.findings.push(f); findings.push(f);
      }
    }
  }
  for (const g of groups.values()) { const t = groupText(g); for (const f of g.findings) f.fixAction = (f.vendorUnfixed ? t.noFixText : t.fixText) || t.noFixText || t.fixText || ''; }
  if (coverage.nativeComponents) notes.push(`Native libraries embedded in executables were found (${[...new Set(coverage.nativeList)].slice(0, 8).join('; ')}${coverage.nativeList.length > 8 ? '; ...' : ''}). They are listed for review; automatic CVE matching of embedded C/C++ libraries is not enabled.`);
  if (coverage.unsupportedRanges) notes.push(`${coverage.unsupportedRanges} Python/executable advisories could not be decided (version format not comparable).`);
  return { findings, notes, coverage };
}

module.exports = { matchAppDeps, pep440, affected, fixedFor, collect };
