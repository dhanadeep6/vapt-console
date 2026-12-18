'use strict';
// VC_NATIVELIBS_V1 - matches native libraries found inside executables (OpenSSL, zlib, Python with a full x.y.z version)
// against the NVD CPE ranges in the snapshot (table cpe_ranges). Self-contained: it does not depend on software.js internals.
//
// Input : inv.executables[].components[] = { name, version, ecosystem, cpe, source }   (from exe-collect / exe-analyze)
// Output: { findings, notes, coverage }  - findings use the same fields as the NVD findings built in software.js.
//
// Only components that have BOTH an allow-listed CPE product AND an exact numeric version are matched.
// Everything else (Chromium strings, "Python 3.12 (minor only)", ...) stays list-only, exactly as before.

// CPE key in the feed (cpe_ranges.product) for each allow-listed "vendor:product" the collector reports.
const ALLOW = {
  'openssl:openssl': { key: 'a:openssl:openssl', label: 'OpenSSL' },
  'zlib:zlib': { key: 'a:zlib:zlib', label: 'zlib' },
  'python:python': { key: 'a:python:python', label: 'Python', needPatch: true },
};
const NON_TARGET_OS = ['linux', 'linux_kernel', 'macos', 'mac_os_x', 'macosx', 'android', 'iphone_os', 'ios', 'freebsd', 'openbsd', 'netbsd', 'solaris', 'aix', 'hp-ux', 'debian_linux'];
const PRE = /(^|[^a-z])(preview|rc|alpha|beta|ea|pre|prerelease|dev|ctp|insider|nightly|canary|snapshot|milestone)(?![a-z])/;

const baseName = (f) => String(f || '').split(/[\\/]/).pop();

/** "3.5.9" -> { nums:[3,5,9], suffix:'' } ; "1.1.1k" -> { nums:[1,1,1], suffix:'k' } ; anything else -> null */
function parseVersion(v) {
  const m = /^(\d+(?:\.\d+)*)([a-z]*)$/i.exec(String(v == null ? '' : v).trim().replace(/\\(.)/g, '$1'));
  return m ? { nums: m[1].split('.').map(Number), suffix: m[2].toLowerCase() } : null;
}
/** -1 / 0 / 1, or null when the two versions cannot be ordered with certainty. */
function cmp(a, b) {
  const pa = parseVersion(a), pb = parseVersion(b);
  if (!pa || !pb) return null;
  const n = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < n; i++) {
    const x = pa.nums[i] || 0, y = pb.nums[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  if (pa.suffix === pb.suffix) return 0;
  return null; // same numbers but different letter suffix (OpenSSL 1.1.1k vs 1.1.1): not decided here
}
const split = (s) => {
  const out = []; let part = '', esc = false;
  for (const ch of String(s || '')) { if (ch === ':' && !esc) { out.push(part); part = ''; continue; } part += ch; esc = ch === '\\' ? !esc : false; }
  out.push(part); return out;
};

/** Decide one NVD range against the installed version. { result: true|false|null, why } */
function decide(c, version) {
  const p = split(c.criteria);
  if (p.length !== 13 || p[0] !== 'cpe' || p[1] !== '2.3') return { result: null, why: 'malformed CPE' };
  const target = (p[10] || '*').toLowerCase();
  if (NON_TARGET_OS.includes(target)) return { result: false, why: 'other platform' };
  const exact = p[5];
  if (exact === '-') return { result: null, why: 'no version in NVD entry' };
  const upd = String(p[6] || '*').replace(/\\(.)/g, '$1').toLowerCase();
  if (exact !== '*' && upd !== '*' && upd !== '-' && PRE.test(upd)) return { result: false, why: 'pre-release entry' };
  if (exact !== '*') {
    if (/(?<!\\)[*?]/.test(exact)) return { result: null, why: 'wildcard version' };
    const d = cmp(version, exact);
    if (d === null) {
      // not orderable: treat as different only when the plain strings differ AND the numeric parts are not equal
      const pa = parseVersion(version), pb = parseVersion(exact);
      if (pa && pb) return { result: null, why: 'letter-suffix version' };
      return { result: false, why: 'exact version differs' };
    }
    if (d !== 0) return { result: false, why: 'exact version differs' };
    return { result: true, why: 'exact version match' };
  }
  const lower = c.vsi || c.vse || null, upper = c.vei || c.vee || null;
  if (!lower && !upper) return { result: null, why: 'all versions, no boundaries' };
  for (const [key, ok] of [['vsi', (d) => d >= 0], ['vse', (d) => d > 0], ['vei', (d) => d <= 0], ['vee', (d) => d < 0]]) {
    if (c[key] == null || c[key] === '') continue;
    const d = cmp(version, c[key]);
    if (d === null) return { result: null, why: 'boundary ' + key + ' ' + c[key] + ' cannot be ordered against ' + version };
    if (!ok(d)) return { result: false, why: 'outside ' + key };
  }
  return { result: true, why: 'range match' };
}

function matchNative(db, inv) {
  const findings = [], notes = [];
  const coverage = { evaluated: [], listOnly: [], undecided: 0, cves: 0 };
  const exes = Array.isArray(inv && inv.executables) ? inv.executables : [];
  const q = db.prepare('SELECT cve, crit, complex FROM cpe_ranges WHERE product = ?');
  const rowsCache = new Map();
  const rowsFor = (key) => { if (!rowsCache.has(key)) rowsCache.set(key, q.all(key)); return rowsCache.get(key); };
  const seenOut = new Set();

  for (const ex of exes) {
    const exe = baseName(ex && ex.file);
    for (const comp of (ex && ex.components) || []) {
      if (!comp || !comp.name || !comp.version || comp.ecosystem) continue; // ecosystem components are handled by appdeps.js
      const rule = ALLOW[String(comp.cpe || '').toLowerCase()];
      if (!rule) continue;
      const version = String(comp.version).trim();
      const okVersion = /^\d+(\.\d+)*$/.test(version) && (!rule.needPatch || /^\d+\.\d+\.\d+/.test(version));
      if (!okVersion) { coverage.listOnly.push(comp.name + ' ' + version + ' in ' + exe); continue; }
      const dedupe = rule.key + '|' + version + '|' + ex.file;
      if (seenOut.has(dedupe)) continue;
      seenOut.add(dedupe);

      const byCve = new Map();
      for (const row of rowsFor(rule.key)) {
        let c; try { c = JSON.parse(row.crit); } catch { continue; }
        if (!byCve.has(row.cve)) byCve.set(row.cve, []);
        byCve.get(row.cve).push({ c, complex: !!row.complex });
      }
      let hits = 0, undecided = 0;
      for (const [cve, ranges] of byCve) {
        let best = null, unknown = false;
        for (const r of ranges) {
          const d = decide(r.c, version);
          if (d.result === true) {
            const qualified = r.complex || [6, 7, 8, 9, 11, 12].some((i) => !['*', '-'].includes(split(r.c.criteria)[i] || '*'));
            const score = qualified ? 1 : 2;
            if (!best || score > best.score) best = { r, score, qualified, why: d.why };
          } else if (d.result === null) unknown = true;
        }
        if (!best) { if (unknown) undecided++; continue; }
        const c = best.r.c;
        const fixed = c.vee || (c.vei ? '> ' + c.vei : null);
        findings.push({
          cve,
          component: `${rule.label} (native library, embedded in ${exe})`,
          installedVersion: version,
          fixedVersion: fixed,
          detectedBy: 'NVD',
          confidence: best.qualified ? 'Low' : 'Medium',
          basis: `Compared ${version} (found as ${comp.source || 'text in the binary'}) with ${c.criteria}; lower=${c.vsi || c.vse || 'unspecified'}, upper=${c.vei || c.vee || 'unspecified'}.`
            + (best.qualified ? ' Needs applicability review: NVD attaches a platform or configuration condition to this entry.' : '')
            + ' The version was read from strings inside the binary, so confirm it is the library the program actually uses.',
          fixKey: `native:${rule.key}:${ex.file}`,
          fixAction: `Ask the owner of ${exe} for a rebuild that bundles ${rule.label} ${fixed ? fixed.replace(/^> /, 'newer than ') : 'a fixed release'}.`,
          references: [`https://nvd.nist.gov/vuln/detail/${cve}`],
        });
        hits++;
      }
      coverage.undecided += undecided;
      coverage.cves += hits;
      coverage.evaluated.push(`${rule.label} ${version} in ${exe}: ${hits} CVE(s)` + (undecided ? `, ${undecided} undecided` : ''));
    }
  }
  if (coverage.evaluated.length) notes.push('Embedded native libraries were matched against NVD CPE ranges (OpenSSL, zlib, Python x.y.z): ' + coverage.evaluated.slice(0, 12).join('; ') + (coverage.evaluated.length > 12 ? '; ...' : '') + '. The version comes from strings in the binary (confidence Medium).');
  if (coverage.listOnly.length) notes.push('Embedded libraries without an exact version were listed only, not matched: ' + [...new Set(coverage.listOnly)].slice(0, 8).join('; ') + '.');
  return { findings, notes, coverage };
}

module.exports = { matchNative, decide, cmp, parseVersion, ALLOW };
