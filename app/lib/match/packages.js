'use strict';
// Local OSV matching for Linux distro packages and npm lockfiles. No HTTP requests, no project changes.
const { debian, semver } = require('../version');
const { CVE_RE } = require('../util');
const crypto = require('node:crypto');
const { TextDecoder } = require('node:util');
const MAX_LOCK_BYTES = 50 * 1024 * 1024;

function osvEcosystem(os = {}) {
  const id = String(os.ID || '').toLowerCase(), ver = String(os.VERSION_ID || '');
  if (id === 'ubuntu') return /LTS/i.test(os.VERSION || '') ? `Ubuntu:${ver}:LTS` : `Ubuntu:${ver}`;
  if (id === 'debian') return `Debian:${ver.split('.')[0]}`;
  return null;
}
const cmpFor = (kind) => (kind === 'npm' ? semver : debian);
const typeFor = (kind) => (kind === 'npm' ? 'SEMVER' : 'ECOSYSTEM');

/** true / false / null (cannot decide) */
function affected(a, version, kind) {
  if ((a.versions || []).includes(version)) return true;
  const cmp = cmpFor(kind), wantType = typeFor(kind);
  let unknown = false;
  for (const r of a.ranges || []) {
    if (r.type !== wantType) { if (!(a.versions || []).length) unknown = true; continue; }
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
      if (lo === null) unknown = true;
      else if (lo >= 0) return true;
    }
  }
  return unknown ? null : false;
}

/** The fix for the affected interval that contains the installed version (release-branch aware). */
function fixedFor(a, version, kind) {
  const cmp = cmpFor(kind), wantType = typeFor(kind);
  for (const r of a.ranges || []) {
    if (r.type !== wantType) continue;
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
  // Fallback: lowest published fix above the installed version.
  let best = null;
  for (const r of a.ranges || []) {
    if (r.type !== wantType) continue;
    for (const e of r.events || []) {
      if (e.fixed === undefined) continue;
      const above = cmp(e.fixed, version);
      if (above !== null && above > 0 && (best === null || (cmp(e.fixed, best) ?? 1) < 0)) best = e.fixed;
    }
  }
  return best;
}

/**
 * Lowest published fix that is NOT affected by any matched advisory and not newly affected by any other
 * advisory known locally for the package. Returns { target, unresolvedIds }.
 */
function chooseTarget(matched, allAdvisories, kind, installedVersions = []) {
  const cmp = cmpFor(kind);
  const noFix = [...new Set(matched.filter((m) => !m.fixed).map((m) => m.id))];
  if (noFix.length) return { target: null, noFix };
  const fixes = [];
  for (const a of [...matched, ...allAdvisories]) for (const r of a.affected?.ranges || []) for (const e of r.events || []) if (e.fixed) fixes.push(e.fixed);
  // Only real upgrades: above every installed copy of the package.
  const candidates = [...new Set(fixes)]
    .filter((t) => installedVersions.every((v) => (cmp(t, v) ?? -1) > 0))
    .sort((x, y) => cmp(x, y) ?? 0);
  for (const t of candidates) {
    if (!matched.every((m) => affected(m.affected, t, kind) === false)) continue;
    if (allAdvisories.some((a) => affected(a.affected, t, kind) === true)) continue;
    return { target: t, noFix: [] };
  }
  return { target: null, noFix: [] };
}

function asArray(v) { return v == null ? [] : Array.isArray(v) ? v : [v]; }
function unwrapString(v) {
  if (typeof v === 'string') return v;
  if (v && typeof v === 'object') for (const k of ['value', 'Value']) if (typeof v[k] === 'string') return v[k];
  return null;
}
function decodeBytes(bytes) {
  let encoding = 'utf-8';
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) encoding = 'utf-16le';
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) encoding = 'utf-16be';
  return new TextDecoder(encoding, { fatal: true }).decode(bytes).replace(/^\uFEFF/, '');
}
function readLockfile(lf) {
  if (!lf || typeof lf !== 'object') throw new Error('Collector returned an invalid lockfile record.');
  if (lf.status === 'error' || lf.error) throw new Error(`Collector read failed: ${String(lf.error || 'unknown error').slice(0, 400)}`);
  const b64 = unwrapString(lf.contentBase64);
  if (b64 !== null) {
    if (!b64.length || b64.length > Math.ceil(MAX_LOCK_BYTES / 3) * 4 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
      throw new Error('Base64 payload is empty, malformed or exceeds the collection limit.');
    }
    const bytes = Buffer.from(b64, 'base64');
    if (bytes.toString('base64') !== b64) throw new Error('Non-canonical Base64 payload.');
    if (!bytes.length || bytes.length >= MAX_LOCK_BYTES) throw new Error('Lockfile is empty or reaches/exceeds the 50 MB limit.');
    if (lf.byteLength != null && (!Number.isSafeInteger(Number(lf.byteLength)) || Number(lf.byteLength) !== bytes.length)) throw new Error('Byte count mismatch: collector response may be truncated.');
    if (lf.sha256 != null) {
      if (!/^[a-f0-9]{64}$/i.test(String(lf.sha256))) throw new Error('Invalid collector SHA-256 value.');
      if (crypto.createHash('sha256').update(bytes).digest('hex') !== String(lf.sha256).toLowerCase()) throw new Error('SHA-256 mismatch: lockfile transfer did not preserve the bytes.');
    }
    return decodeBytes(bytes);
  }
  if (lf.encoding === 'base64') throw new Error('Collector Base64 content is missing or has an unsupported serialization shape.');
  const legacy = unwrapString(lf.content);
  if (legacy === null) throw new Error('No usable file content in the collector response. Run a full scan with the updated collector.');
  if (!legacy.trim()) throw new Error('Lockfile is empty.');
  if (Buffer.byteLength(legacy, 'utf8') >= MAX_LOCK_BYTES) throw new Error('Legacy content reaches/exceeds the 50 MB limit.');
  return legacy.replace(/^\uFEFF/, '');
}

function npmFromLockfiles(lockfiles, notes = [], diagnostics = []) {
  const out = [];
  for (const lf of asArray(lockfiles)) {
    const app = typeof lf?.app === 'string' ? lf.app : '(unknown folder)';
    const diagnostic = { app, path: lf?.path || null, status: 'failed', packages: 0, lockfileVersion: null };
    diagnostics.push(diagnostic);
    try {
      const text = readLockfile(lf);
if (require('./depfiles').isPnpm(lf.path)) { // VC_DEPFILES_V1
  const pr = require('./depfiles').parsePnpm(text);
  diagnostic.lockfileVersion = pr.lockfileVersion;
  for (const p of pr.packages) { out.push({ name: p.name, version: p.version, ecosystem: 'npm', component: p.name + ' (npm, ' + app + (p.dev ? ', dev' : '') + ')', app, dev: !!p.dev, nested: false }); diagnostic.packages++; }
  diagnostic.status = 'parsed'; diagnostic.invalidEntries = pr.skipped;
  notes.push('pnpm lockfile parsed in ' + app + ': ' + diagnostic.packages + ' dependency entries (lockfile version ' + pr.lockfileVersion + ')' + (pr.skipped ? '; ' + pr.skipped + ' non-registry entries skipped' : '') + '.');
  continue;
}
      let j;
      try { j = JSON.parse(text); } catch { throw new Error('Invalid JSON after decoding. Check BOM/encoding, truncation or unresolved merge conflicts. File contents are not logged.'); }
      if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error('Lockfile root must be a JSON object.');
      diagnostic.lockfileVersion = j.lockfileVersion ?? null;
      if (!j.packages || typeof j.packages !== 'object' || Array.isArray(j.packages)) {
        diagnostic.status = 'unsupported';
        diagnostic.error = 'No supported packages object (v2/v3 structure required). No project files were changed.';
        notes.push(`npm lockfile unsupported in ${app}: ${diagnostic.error}`);
        continue;
      }
      let invalidEntries = 0;
      for (const [key, v] of Object.entries(j.packages)) {
        if (!key) continue;
        if (!v || typeof v !== 'object' || Array.isArray(v)) { invalidEntries++; continue; }
        if (v.link) continue;
        const normalized = key.replace(/\\/g, '/');
        if (!normalized.startsWith('node_modules/') && !normalized.includes('/node_modules/')) continue;
        if (typeof v.version !== 'string' || !v.version.trim()) { invalidEntries++; continue; }
        const name = typeof v.name === 'string' && v.name ? v.name : normalized.split('node_modules/').pop();
        if (!name) { invalidEntries++; continue; }
        const nested = normalized.split('node_modules/').length > 2;
        out.push({ name, version: v.version, ecosystem: 'npm', component: `${name} (npm, ${app}${v.dev ? ', dev' : ''})`, app, dev: !!v.dev, nested });
        diagnostic.packages++;
      }
      diagnostic.status = 'parsed';
      diagnostic.invalidEntries = invalidEntries;
      notes.push(`npm lockfile parsed in ${app}: ${diagnostic.packages} dependency entries (lockfile version ${j.lockfileVersion ?? 'unspecified'})${invalidEntries ? `; ${invalidEntries} incomplete entries skipped` : ''}.`);
    } catch (err) {
      diagnostic.error = err.message;
      notes.push(`npm lockfile failed in ${app}: ${err.message}`);
    }
  }
  return out;
}

// VC_V14_LINUX: distribution severity and fix detection for OSV records
/** Distribution / database severity label of an OSV record (Ubuntu priority, Debian urgency, GHSA severity). Never a CVSS vector. */
function osvSeverity(v) {
  const label = (x) => (x && typeof x === 'string' && !/^CVSS:/i.test(x) && !/^\d/.test(x) ? x : null);
  if (typeof v?.severity === 'string') return label(v.severity);
  for (const s of Array.isArray(v?.severity) ? v.severity : []) {
    if (/^(ubuntu|debian)$/i.test(String(s?.type || '')) && label(String(s.score || ''))) return String(s.score);
  }
  const a = v?.affected || {};
  return label(a.ecosystem_specific?.ubuntu_priority) || label(a.ecosystem_specific?.severity) || label(a.ecosystem_specific?.urgency)
    || label(a.database_specific?.severity) || label(v?.database_specific?.severity) || null;
}
/** true when the record publishes at least one fixed version (any release interval). */
function hasAnyFix(a, kind) {
  const t = typeFor(kind);
  return (a?.ranges || []).some((r) => r.type === t && (r.events || []).some((e) => e.fixed !== undefined));
}
function groupAction(g) {
  const where = g.kind === 'npm' ? `project ${g.app}` : 'the OS packages';
  const installed = [...g.versions].join(', ');
  if (g.malicious) { const t = `Remove ${g.name} from ${where} immediately and investigate the host`; return { fixText: t, noFixText: t }; }
  const list = [...g.matched.values()];
  const fixable = list.filter((m) => m.fixed);
  const noFixIds = [...new Set(list.filter((m) => !m.fixed).map((m) => m.id))];
  const adv = (n) => `${n} advisor${n === 1 ? 'y' : 'ies'}`;
  const short = (arr) => (arr.length > 8 ? `${arr.slice(0, 8).join(', ')} and ${arr.length - 8} more (see Findings)` : arr.join(', '));
  const tails = [];
  if (g.kind === 'npm' && g.nested) tails.push('Some copies are nested dependencies: update the parent package or add an npm "overrides" entry');
  if (g.kind === 'npm' && g.devOnly) tails.push('The lockfile marks it dev-only; confirm it is not deployed to production');
  if (g.kind === 'deb' && /^linux(-|$)/.test(g.name) && g.versions.size > 1) tails.push(`Several kernel versions are installed (${installed}); older kernels stay reported until they are removed (sudo apt autoremove --purge) and the server runs the newest kernel`);
  const tail = tails.length ? `. ${tails.join('. ')}` : '';
  let fixText = null;
  if (fixable.length) {
    const n = new Set(fixable.map((m) => m.id)).size;
    const { target } = chooseTarget(fixable, g.all.filter((a) => hasAnyFix(a.affected, g.kind)), g.kind, [...g.versions]);
    if (target) {
      const majorJump = g.kind === 'npm' && [...g.versions].some((v) => String(v).split('.')[0] !== String(target).split('.')[0]);
      fixText = `Upgrade ${g.name} (installed ${installed}) to ${target} or later in ${where}; this resolves ${n === 1 ? 'the' : `all ${n}`} fixable ${n === 1 ? 'advisory' : 'advisories'}`
        + (majorJump ? '. Major-version change: test for breaking changes' : '')
        + (g.kind === 'deb' ? ' (sudo apt update && sudo apt upgrade)' : '');
    } else {
      fixText = `No single published ${g.name} release resolves all ${adv(n)} that have a fix (installed ${installed}, ${where}). Review each advisory`;
    }
    fixText += tail;
  }
  const noFixText = noFixIds.length
    ? `No published ${g.name} release fixes ${adv(noFixIds.length)} yet (installed ${installed}, ${where}): ${short(noFixIds)}. `
      + (g.kind === 'deb' ? 'The distribution has not released a fix (status needed/deferred) - mitigate or monitor; they are re-checked after every feed update' : 'Mitigate, replace the package, or monitor for a fix') + tail
    : null;
  return { fixText, noFixText };
}
function matchPackages(db, inv) {
  const notes = [], findings = [];
  const coverage = { osPackages: 0, npmPackages: 0, ecosystem: null, unsupportedRanges: 0, lockfiles: [], noVendorFix: 0 };
  const pkgs = [];
  if (inv.platform === 'linux') {
    const eco = osvEcosystem(inv.os);
    coverage.ecosystem = eco;
    if (!eco) notes.push(`Linux distribution "${inv.os?.PRETTY_NAME || inv.os?.ID || 'unknown'}" is not supported for package matching (Debian/Ubuntu only).`);
    else {
      if (!db.prepare('SELECT 1 FROM osv WHERE ecosystem = ? LIMIT 1').get(eco)) notes.push(`No OSV data loaded for ${eco}. Enable "${eco.split(':')[0]}" under Feeds > Settings and update feeds.`);
      const seen = new Set();
      for (const p of inv.packages || []) {
        const name = p.source || p.name, version = p.sourceVersion || p.version, k = `${name}|${version}`;
        if (seen.has(k)) continue;
        seen.add(k);
        pkgs.push({ name, version, ecosystem: eco, component: name, kind: 'deb' });
      }
      coverage.osPackages = pkgs.length;
      coverage.osBinaryPackages = (inv.packages || []).length;
    }
  }
  const npm = npmFromLockfiles(inv.lockfiles, notes, coverage.lockfiles).map((p) => ({ ...p, kind: 'npm' }));
  coverage.npmPackages = npm.length;
  coverage.lockfilesParsed = coverage.lockfiles.filter((x) => x.status === 'parsed').length;
  coverage.lockfilesFailed = coverage.lockfiles.filter((x) => x.status === 'failed').length;
  coverage.lockfilesUnsupported = coverage.lockfiles.filter((x) => x.status === 'unsupported').length;
  coverage.npmFeedAvailable = !!db.prepare("SELECT 1 FROM osv WHERE ecosystem = 'npm' LIMIT 1").get();
  if (npm.length && !coverage.npmFeedAvailable) notes.push('No OSV npm data loaded - npm dependencies were collected but not evaluated. Enable npm under feed settings and update feeds.');
  const q = db.prepare('SELECT body FROM osv WHERE ecosystem = ? AND name = ?');
  const rowCache = new Map();
  const groups = new Map();
  let distroLabelled = 0;
  for (const p of [...pkgs, ...npm]) {
    const ck = `${p.ecosystem}|${p.name}`;
    if (!rowCache.has(ck)) rowCache.set(ck, q.all(p.ecosystem, p.name).map((r) => JSON.parse(r.body)));
    const advisories = rowCache.get(ck);
    const fixKey = `pkg:${p.ecosystem}:${p.name}${p.app ? ':' + p.app : ''}`;
    for (const v of advisories) {
      const res = affected(v.affected, p.version, p.kind);
      if (res === null) { coverage.unsupportedRanges++; continue; }
      if (!res) continue;
      const malicious = /^MAL-/.test(v.id);
      const fixed = fixedFor(v.affected, p.version, p.kind);
      if (!groups.has(fixKey)) groups.set(fixKey, { name: p.name, app: p.app, kind: p.kind, versions: new Set(), matched: new Map(), all: advisories, malicious: false, devOnly: true, nested: false, findings: [] });
      const g = groups.get(fixKey);
      g.versions.add(p.version);
      g.matched.set(`${v.id}|${p.version}`, { id: v.id, affected: v.affected, fixed });
      g.malicious ||= malicious;
      if (!p.dev) g.devOnly = false;
      if (p.nested) g.nested = true;
      const vendorUnfixed = !fixed && !malicious;
      const sevLabel = osvSeverity(v);
      if (p.kind === 'deb' && sevLabel) distroLabelled++;
      const cves = [v.id, ...(v.aliases || []), ...(v.upstream || []), ...(/^(USN|DSA|DLA)-/.test(v.id) ? (v.related || []) : [])].filter((x) => CVE_RE.test(x));
      for (const cve of new Set(cves.length ? cves : [v.id])) {
        const f = {
          cve, advisory: v.id, title: v.summary, component: p.component, installedVersion: p.version,
          fixedVersion: fixed, vendorSeverity: sevLabel, distroSeverity: p.kind === 'deb', vendorUnfixed,
          detectedBy: 'OSV', confidence: 'High', malicious,
          basis: malicious ? `OSV lists ${p.name}@${p.version} as a MALICIOUS package (${v.id}).`
            : `Version ${p.version} is inside the affected range of ${v.id} (${p.ecosystem})${fixed ? `; this advisory is fixed in ${fixed} for the installed release line` : '; no fixed version published yet by the distribution/publisher'}. Version match only: whether the vulnerable feature/configuration is used is not checked.`,
          fixKey: vendorUnfixed ? `${fixKey}:nofix` : fixKey, fixAction: '', references: [`https://osv.dev/vulnerability/${v.id}`],
        };
        if (vendorUnfixed) coverage.noVendorFix++;
        g.findings.push(f);
        findings.push(f);
      }
    }
  }
  // Fixable and not-yet-fixed advisories get separate actions, so an unfixed record never hides the upgrade.
  for (const g of groups.values()) {
    const a = groupAction(g);
    for (const f of g.findings) f.fixAction = (f.vendorUnfixed ? a.noFixText : a.fixText) || a.noFixText || a.fixText || '';
  }
  if (coverage.noVendorFix) notes.push(`${coverage.noVendorFix} package finding(s) have no fix published yet by the distribution/publisher (shown as "No published ... fixes ... yet"; priority P4 unless known exploited).`);
  if (pkgs.length && findings.length && !distroLabelled) notes.push('The loaded OSV data carries no distribution priority (Ubuntu/Debian) - severity falls back to NVD CVSS. Run "Update now" on the Feeds page once so the v14 importer stores it.');
  return { findings, notes, coverage };
}
module.exports = { matchPackages, affected, fixedFor, chooseTarget, osvEcosystem, npmFromLockfiles, readLockfile, osvSeverity, hasAnyFix };
