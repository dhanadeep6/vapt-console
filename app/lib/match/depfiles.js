'use strict';
// VC_DEPFILES_V1 - pnpm lockfiles and .NET dependency files, parsed OFFLINE (no packages, no network).
// Lives in lib/match. Used by packages.js (pnpm) and collectors/windows.js (.NET).
//   node depfiles.js <file>      prints what would be extracted from one file (for testing)

const VERSION_OK = /^\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.+-]*)?$/;

const isPnpm = (p) => /pnpm-lock\.yaml$/i.test(String(p || ''));
const isDotnet = (p) => /(?:\.deps\.json|\.csproj|\.vbproj|\.fsproj|\.props|packages\.lock\.json|packages\.config)$/i.test(String(p || ''));

// ------------------------------------------------------------------ pnpm
function pnpmKey(raw, major) {
  let k = raw.trim();
  if (k.startsWith('/')) k = k.slice(1);
  const paren = k.indexOf('(');
  if (paren > 0) k = k.slice(0, paren);                   // v6+: name@1.0.0(peer@2.0.0)
  let name, version;
  const at = k.lastIndexOf('@');
  if (major >= 6) {                                       // name@version
    if (at <= 0) return null;
    name = k.slice(0, at); version = k.slice(at + 1);
  } else {                                                // v5: name/version[_peers]
    const slash = k.lastIndexOf('/');
    if (slash <= 0) return null;
    name = k.slice(0, slash); version = k.slice(slash + 1);
  }
  const us = version.indexOf('_');
  if (us > 0) version = version.slice(0, us);             // v5 peer suffix
  if (!name || !VERSION_OK.test(version)) return null;    // git / tarball / link entries are skipped
  return { name, version };
}

function parsePnpm(text) {
  const lines = String(text).replace(/^\uFEFF/, '').split(/\r?\n/);
  let lockVersion = null;
  for (const l of lines.slice(0, 20)) {
    const m = /^lockfileVersion:\s*['"]?([\d.]+)['"]?/.exec(l);
    if (m) { lockVersion = m[1]; break; }
  }
  if (lockVersion === null) throw new Error('Not a pnpm lockfile: no lockfileVersion line found.');
  const major = parseInt(lockVersion, 10);
  const out = new Map();
  let inPackages = false, cur = null, skipped = 0;
  for (const line of lines) {
    if (/^\S/.test(line)) { inPackages = /^packages:\s*$/.test(line); cur = null; continue; }
    if (!inPackages) continue;
    const m = /^ {2}(?:'([^']+)'|"([^"]+)"|(\S+?)):\s*(?:\{.*)?$/.exec(line);
    if (m) {
      const id = pnpmKey(m[1] || m[2] || m[3], major);
      if (!id) { skipped++; cur = null; continue; }
      const k = id.name + '@' + id.version;
      cur = out.get(k) || { name: id.name, version: id.version, dev: false };
      out.set(k, cur);
      continue;
    }
    if (cur && /^ {4}dev:\s*true\s*$/.test(line)) cur.dev = true;
  }
  return { lockfileVersion: lockVersion, packages: [...out.values()], skipped };
}

// ------------------------------------------------------------------ .NET
const splitId = (s) => { const i = s.lastIndexOf('/'); return i > 0 ? [s.slice(0, i), s.slice(i + 1)] : [s, '']; };

function parseDotnet(text, file) {
  const t = String(text).replace(/^\uFEFF/, '');
  const f = String(file || '').toLowerCase();
  const pk = new Map();
  let unresolved = 0, kind = '';
  const add = (name, version, source) => {
    if (!name || !version) { unresolved++; return; }
    let v = String(version).trim();
    const br = /^\[\s*([^,\]\s]+)\s*\]$/.exec(v);          // [1.2.3] = exactly 1.2.3
    if (br) v = br[1];
    if (!VERSION_OK.test(v)) { unresolved++; return; }      // ranges, wildcards, $(Variables)
    pk.set(name.toLowerCase() + '@' + v, { name, version: v, source });
  };
  if (f.endsWith('.deps.json')) {
    kind = '.deps.json';
    const j = JSON.parse(t);
    for (const [k, v] of Object.entries(j.libraries || {})) {
      if (v && v.type === 'package') { const [n, ver] = splitId(k); add(n, ver, kind); }
    }
  } else if (f.endsWith('packages.lock.json')) {
    kind = 'packages.lock.json';
    const j = JSON.parse(t);
    for (const fw of Object.values(j.dependencies || {})) {
      for (const [n, v] of Object.entries(fw || {})) {
        if (v && v.type !== 'Project') add(n, v.resolved, kind);
      }
    }
  } else if (f.endsWith('packages.config')) {
    kind = 'packages.config';
    for (const m of t.matchAll(/<package\b([^>]*)>/gi)) {
      const id = /\bid\s*=\s*"([^"]+)"/i.exec(m[1]), ver = /\bversion\s*=\s*"([^"]+)"/i.exec(m[1]);
      if (id) add(id[1], ver && ver[1], kind);
    }
  } else if (/\.(cs|vb|fs)proj$|\.props$/.test(f)) {
    kind = /\.props$/.test(f) ? 'Directory.Packages.props' : 'project file';
    const vars = {};
    for (const m of t.matchAll(/<([A-Za-z_][\w.-]*)>([^<$]*)<\/\1>/g)) if (!(m[1] in vars)) vars[m[1]] = m[2].trim();
    const sub = (s) => (s == null ? s : String(s).replace(/\$\(([^)]+)\)/g, (x, n) => (n in vars ? vars[n] : x)));
    for (const m of t.matchAll(/<(PackageReference|PackageVersion)\b([^>]*?)(\/?)>/gi)) {
      const nm = /\b(?:Include|Update)\s*=\s*"([^"]+)"/i.exec(m[2]);
      if (!nm) continue;
      let ver = /\b(?:Version|VersionOverride)\s*=\s*"([^"]+)"/i.exec(m[2]);
      ver = ver ? ver[1] : null;
      if (ver === null && !m[3]) {
        const rest = t.slice(m.index + m[0].length, m.index + m[0].length + 400);
        const c = /^[\s\S]*?<Version>([^<]+)<\/Version>/i.exec(rest.split(/<\/Package(?:Reference|Version)>/i)[0]);
        if (c) ver = c[1];
      }
      add(sub(nm[1]), sub(ver), kind);
    }
  } else {
    throw new Error('Unsupported .NET dependency file: ' + file);
  }
  return { kind, packages: [...pk.values()], unresolved };
}

// ---------------------------------------------------------------- collector integration
const baseName = (p) => String(p || '').split(/[\\/]/).pop();

/** Lockfile records from the collector that are NOT .NET (kept for the npm / pnpm parser; errors stay visible). */
function npmLockfiles(list) {
  return (Array.isArray(list) ? list : []).filter((lf) => !(lf && lf.status !== 'error' && !lf.error && isDotnet(lf.path)));
}

/** .NET dependency files -> pseudo "executables" entries so appdeps.js matches them against NuGet advisories. */
function dotnetEntries(list) {
  const { readLockfile } = require('./packages');
  const out = [];
  for (const lf of Array.isArray(list) ? list : []) {
    if (!lf || lf.status === 'error' || lf.error || !isDotnet(lf.path)) continue;
    const entry = { file: String(lf.path), name: baseName(lf.path), size: Number(lf.byteLength) || 0, status: 'ok',
      sha256: lf.sha256 || null, kind: '.NET dependency file', components: [], checks: [] };
    try {
      const r = parseDotnet(readLockfile(lf), lf.path);
      entry.components = r.packages.map((p) => ({ name: p.name, version: p.version, ecosystem: 'nuget', cpe: null, source: p.source }));
      entry.note = r.packages.length + ' NuGet packages' + (r.unresolved ? '; ' + r.unresolved + ' skipped (version range, variable or missing)' : '');
    } catch (e) {
      entry.status = 'error'; entry.error = String(e.message).slice(0, 300);
    }
    out.push(entry);
  }
  return out;
}

module.exports = { isPnpm, isDotnet, parsePnpm, parseDotnet, npmLockfiles, dotnetEntries };

if (require.main === module) {
  const fs = require('node:fs');
  const p = process.argv[2];
  if (!p) { console.log('Usage: node depfiles.js <pnpm-lock.yaml | *.deps.json | packages.lock.json | *.csproj | packages.config>'); process.exit(1); }
  const text = fs.readFileSync(p, 'utf8');
  const r = isPnpm(p) ? parsePnpm(text) : parseDotnet(text, p);
  console.log(isPnpm(p) ? 'pnpm lockfileVersion ' + r.lockfileVersion + ', skipped non-registry entries: ' + r.skipped : 'Format: ' + r.kind + ', skipped (range/variable): ' + r.unresolved);
  console.log('Packages: ' + r.packages.length);
  for (const x of r.packages.slice(0, 15)) console.log('  ' + x.name + ' ' + x.version + (x.dev ? ' (dev)' : ''));
  if (r.packages.length > 15) console.log('  ... ' + (r.packages.length - 15) + ' more');
}
