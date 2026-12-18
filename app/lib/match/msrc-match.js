'use strict';
/**
 * Microsoft security update data (MSRC CVRF, already downloaded into the "msrc" table) for Microsoft products other
 * than Windows: each row = (product name, CVE, fixed build, KB). Naming config says which MSRC product names belong
 * to an installed program ("msrc": [regex, ...], placeholders {year} {major} {majorMinor} {1}..{9}).
 * Decision per CVE, from the data only:
 *   installed build below EVERY fixed build of the matching rows  -> affected (fix = nearest fixed build)
 *   installed build at/above EVERY fixed build                    -> not affected
 *   between fixed builds of different update lines (e.g. GDR/CU)  -> undecided (the installed line is not known)
 * Rows without a fixed build are ignored here (other sources decide). No CVE ids or versions in this file.
 */
const { compareSafe } = require('./compare');
const lineFilter = require('./line-filter'); // VC_LINE_FILTER_V135

const caches = new WeakMap();
function cacheFor(db) {
  if (!caches.has(db)) {
    let ok = false;
    try { ok = !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='msrc'").get(); } catch { ok = false; }
    caches.set(db, {
      ok,
      products: ok ? db.prepare('SELECT DISTINCT product FROM msrc').all().map((r) => r.product) : [],
      rows: ok ? db.prepare('SELECT * FROM msrc WHERE product = ?') : null,
      months: (() => { try { return ok ? db.prepare('SELECT count(DISTINCT release) n FROM msrc').get().n : 0; } catch { return 0; } })(),
    });
  }
  return caches.get(db);
}
const reEsc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function fillPattern(p, version, facts, match) {
  const parts = String(version || '').split('.');
  const vals = { year: facts?.release?.year, major: parts[0], majorMinor: parts.length > 1 ? `${parts[0]}.${parts[1]}` : null,
    hostOs: (String(facts?.hostOs?.caption || '').match(/Windows (Server \d{4}( R2)?|\d+)/) || [])[0] || null };
  let missing = false;
  const out = String(p).replace(/\{(year|major|majorMinor|hostOs|\d)\}/g, (_, k) => {
    const v = /^\d$/.test(k) ? match?.[Number(k)] : vals[k];
    if (v === undefined || v === null || v === '') { missing = true; return ''; }
    return reEsc(v);
  });
  return missing ? null : new RegExp(out, 'i');
}

function evaluate(db, identity, version, facts) {
  const out = { rows: 0, perCve: new Map(), products: [] };
  const pats = Array.isArray(identity?.msrc) ? identity.msrc : identity?.msrc ? [identity.msrc] : [];
  if (!pats.length || !version) return out;
  const c = cacheFor(db);
  if (!c.ok) return out;
  const res = pats.map((p) => fillPattern(p, version, facts, identity.match)).filter(Boolean);
  const products = c.products.filter((p) => res.some((r) => r.test(p)));
  out.products = products;
  const byCve = new Map();
  const lf = { dotnetKind: facts?.dotnetKind || null, majorIsProduct: !!facts?.majorIsProduct };
  for (const p of products) for (const r of c.rows.all(p)) {
    out.rows++;
    if (!r.fixed_build || !/^\d+(\.\d+)+$/.test(String(r.fixed_build).trim())) continue;
    if (lineFilter.active(lf) && !lineFilter.applies({ end: r.fixed_build }, version, lf)) continue; // VC_LINE_FILTER_V135: build of another line
    if (!byCve.has(r.cve)) byCve.set(r.cve, []);
    byCve.get(r.cve).push(r);
  }
  for (const [cve, rows] of byCve) {
    const ds = rows.map((r) => ({ r, d: compareSafe(version, r.fixed_build) }));
    const base = { product: rows[0].product, title: rows[0].title, severity: rows[0].severity, cvss: rows[0].cvss,
      exploited: rows.some((r) => r.exploited === 1), release: rows[0].release, url: rows[0].url };
    if (ds.some((x) => x.d === null)) { out.perCve.set(cve, { ...base, status: 'unknown', gap: 'evaluator-not-implemented', reason: `MSRC fixed build cannot be compared with ${version}` }); continue; }
    const builds = [...new Set(rows.map((r) => r.fixed_build))].sort(compareSafe);
    if (ds.every((x) => x.d < 0)) {
      const nearest = builds[0];
      const kb = [...new Set(rows.filter((r) => r.fixed_build === nearest).map((r) => r.kb).filter(Boolean))].map((k) => (/^\d+$/.test(k) ? `KB${k}` : k)).join(', ');
      out.perCve.set(cve, { ...base, status: 'affected', fixed: nearest, kb, builds,
        reason: `Installed ${version} is below every fixed build Microsoft lists for "${base.product}" (${builds.join(', ')}).` });
    } else if (ds.every((x) => x.d >= 0)) {
      out.perCve.set(cve, { ...base, status: 'unaffected', builds, reason: `Installed ${version} is at or above the fixed build(s) ${builds.join(', ')}.` });
    } else {
      out.perCve.set(cve, { ...base, status: 'unknown', gap: 'missing-inventory-evidence', builds,
        reason: `Installed ${version} is between Microsoft's fixed builds of different update lines (${builds.join(', ')}); which line is installed is not known` });
    }
  }
  return out;
}

function finding(m, cve, o) {
  const f = {
    cve, component: o.component, installedVersion: o.installedVersion, fixedVersion: m.fixed, kb: m.kb || '',
    title: m.title || null, vendorSeverity: m.severity || null, vendorCvss: m.cvss ?? null, msrcExploited: m.exploited,
    detectedBy: 'MSRC', confidence: 'High',
    basis: `${m.reason} Source: Microsoft security update data (${m.release || 'MSRC'}).`,
    fixKey: o.fixKey, fixAction: '', references: [...new Set([`https://msrc.microsoft.com/update-guide/vulnerability/${cve}`, m.url].filter(Boolean))], // advisory first, download/KB page second
  };
  if (o.viaParent) { f.confidence = 'Low'; f.viaParent = o.viaParent; f.basis = `Assessed through parent product ${o.viaParent}. ${f.basis}`; }
  return f;
}
module.exports = { evaluate, finding, fillPattern, cacheFor };
