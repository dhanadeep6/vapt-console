'use strict';
/**
 * Evaluates CVE List (CVE JSON 5) affected[] entries for an installed program.
 * Affected ranges, fixed versions, platforms and default status are read from the imported records.
 * This file contains no CVE ids, product names or version numbers.
 *
 * CVE JSON 5 rules used (schema "version range" algorithm):
 *  - { version, status }                              exact version, expression "< 1.2, >= 1.0", list
 *                                                     "19.3-19.26, 21.3-21.17", or wording "8.0.33 and prior"
 *  - { version, lessThan | lessThanOrEqual, status }  a range ("0"/"*" start, "*" end, "4.*" = whole 4.x line)
 *  - changes: [{ at, status }]                        the status changes from version "at" on
 *  - defaultStatus                                    status of versions not covered; ABSENT = unknown.
 * Generic interpretation (no product knowledge):
 *  - entries naming an operating system are compared with the host OS
 *  - entries naming deployment types (SaaS / on-prem) apply only to those
 *  - release filter: when the naming configuration says which release is installed (e.g. year 2022, or major 21),
 *    a record whose PRODUCT NAME names a different release ("... 2017 ...", "... Studio 17.9") is not applicable.
 */
const names = require('../names');
const { cmpBound, parseVersion, parseBound, prefixCompare, parseExpression, parseNatural, evalExpression, parseRangeList, evalRangeList } = require('./compare');
const javaVersion = require('./java-version'); // VC_JAVA_V12
const guard = require('./naming-guard');
const lineFilter = require('./line-filter'); // VC_LINE_FILTER_V135

const NON_WINDOWS_OS = /^(linux|macos|mac ?os( x)?|osx|ios|ipados|android|unix|freebsd|openbsd|netbsd|solaris|aix|hp-?ux|chrome ?os|tvos|watchos)\b/;
const DEPLOY = [[/\b(saas|cloud)\b/i, 'saas'], [/\bon[ -]?prem(ise|ises)?\b/i, 'on-prem']];
const DEPLOYMENTS = ['on-prem', 'saas'];

const caches = new WeakMap();
function cacheFor(db) {
  if (!caches.has(db)) {
    let ok = false;
    try { ok = !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cve5_affected'").get() && !!db.prepare('SELECT 1 FROM cve5_affected LIMIT 1').get(); } catch { ok = false; }
    caches.set(db, {
      available: ok,
      byProduct: ok ? db.prepare('SELECT cve, source, vendor, product, entry FROM cve5_affected WHERE vendor_norm = ? AND product_norm = ?') : null,
      record: ok ? db.prepare('SELECT * FROM cve5_records WHERE id = ?') : null,
      catalog: null, vendorProducts: new Map(), autoIndex: null,
    });
  }
  return caches.get(db);
}
const available = (db) => cacheFor(db).available;

/** identity.cveList = [{ vendors, products, productPattern }] - naming only, resolved against downloaded names. */
function aliasPairs(identity, db) {
  const out = [];
  for (const g of identity?.cveList || []) {
    for (const v of g.vendors || []) {
      const vn = names.normVendor(v);
      for (const p of g.products || []) out.push([vn, names.normProduct(p)]);
      if (g.productPattern && db) {
        const c = cacheFor(db);
        if (!c.available) continue;
        if (!c.vendorProducts.has(vn)) c.vendorProducts.set(vn, db.prepare('SELECT product_norm FROM cve5_products WHERE vendor_norm = ?').all(vn).map((r) => r.product_norm));
        const re = new RegExp(g.productPattern, 'i');
        for (const pn of c.vendorProducts.get(vn)) if (re.test(pn)) out.push([vn, pn]);
      }
    }
  }
  const seen = new Set();
  return out.filter(([v, p]) => { const k = `${v}\u0000${p}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

// ---------- automatic identification (exact name + publisher) ----------
const AUTO_EXTRA_STOP = new Set(['english', 'en', 'us', 'setup', 'installer', 'redistributable', 'runtime', 'update', 'package', 'uninstall', 'tool']);
const vendorKey = (v) => names.tokens(names.normVendor(v))[0] || '';
function productKey(product, vendor) {
  const vt = new Set(names.tokens(vendor));
  const t = names.tokens(product).filter((x) => !vt.has(x));
  return t.length >= 2 ? t.sort().join(' ') : null;
}
function autoIdentify(db, programName, publisher, nvdProducts = []) {
  const vk = vendorKey(publisher || '');
  if (!vk) return null;
  if (names.tokens(programName).some((t) => AUTO_EXTRA_STOP.has(t))) return null;
  const pk = productKey(programName, publisher);
  if (!pk) return null;
  const c = cacheFor(db);
  const cve = [];
  if (c.available) {
    if (!c.autoIndex) {
      c.autoIndex = new Map();
      for (const r of db.prepare('SELECT vendor, product FROM cve5_products').all()) {
        const k = productKey(r.product, r.vendor);
        if (!k) continue;
        const key = `${vendorKey(r.vendor)}|${k}`;
        if (!c.autoIndex.has(key)) c.autoIndex.set(key, []);
        c.autoIndex.get(key).push({ vendor: r.vendor, product: r.product });
      }
    }
    cve.push(...(c.autoIndex.get(`${vk}|${pk}`) || []).filter((x) => guard.sameRelease(programName, x.product)));
  }
  const cpe = [];
  for (const p of nvdProducts) {
    const [, v, prod] = String(p).split(/(?<!\\):/);
    if (!v || !prod || vendorKey(v.replace(/_/g, ' ')) !== vk) continue;
    if (productKey(prod.replace(/\\/g, '').replace(/_/g, ' '), v.replace(/_/g, ' ')) === pk) cpe.push(p);
  }
  if (!cve.length && !cpe.length) return null;
  return { cve: cve.slice(0, 20), cpe: cpe.slice(0, 10) };
}

// ---------- release filter ----------
/** Returns a reason string when the record's product name names another release than the installed one. */
function otherRelease(product, release) {
  if (!release) return null;
  const p = String(product || '');
  if (release.year) {
    const years = p.match(/\b(19|20)\d{2}\b/g);
    if (years && !years.includes(String(release.year))) return `record is for release ${[...new Set(years)].join('/')}; installed release is ${release.year}`;
  }
  if (release.major) {
    const nums = (p.match(/\b\d+(?:\.\d+)*\b/g) || []).filter((n) => !/^(19|20)\d{2}$/.test(n) && !/^(32|64|86)$/.test(n));
    if (nums.length && !nums.some((n) => n.split('.')[0] === String(release.major))) return `record is for release ${nums.join('/')}; installed release is ${release.major}`;
  }
  return null;
}

// ---------- deployment ----------
function deploymentLimit(text) {
  const parts = String(text || '').split(/,|;|\band\b|\bor\b/i).map((s) => s.trim()).filter(Boolean);
  if (!parts.length) return null;
  const set = new Set();
  let unspecified = false;
  for (const p of parts) {
    let d = null;
    for (const [re, v] of DEPLOY) if (re.test(p)) d = v;
    if (d) set.add(d); else unspecified = true;
  }
  if (!set.size || unspecified || DEPLOYMENTS.every((d) => set.has(d))) return null;
  return set;
}

// ---------- operating-system qualified entries ----------
const OS_TEXT = /\bwindows\s+(server|\d+|rt|vista|xp|version)\b/i;
function isOsText(t) { return OS_TEXT.test(String(t || '')) && !/^\s*v?\d/.test(String(t || '')); }
function hostOsInfo(os) {
  const cap = String(os?.caption || '');
  let m = cap.match(/Windows Server (\d{4})( R2)?/i);
  if (m) return { kind: 'server', year: m[1], r2: !!m[2], text: `Windows Server ${m[1]}${m[2] ? ' R2' : ''}` };
  m = cap.match(/Windows (\d+)\b/i);
  if (m) return { kind: 'client', major: m[1], release: String(os?.displayVersion || ''), text: `Windows ${m[1]} ${os?.displayVersion || ''}`.trim() };
  return null;
}
function osMatches(text, host) {
  if (!host) return null;
  const t = String(text);
  if (host.kind === 'server') return new RegExp(`windows server ${host.year}${host.r2 ? '\\s*r2' : '(?!\\s*r2)'}\\b`, 'i').test(t);
  if (host.release && new RegExp(`windows (${host.major}\\b[^,;]*?|version )\\b${host.release}\\b`, 'i').test(t)) return true;
  if (new RegExp(`windows ${host.major}\\b`, 'i').test(t)) return null;
  return false;
}

function platformCheck(platforms) {
  const list = (platforms || []).map((p) => names.normProduct(p)).filter(Boolean);
  if (!list.length) return { ok: true };
  if (list.some((p) => /\bwin(dows|32|64)?\b/.test(p))) return { ok: true, note: `platforms: ${platforms.join(', ')}` };
  if (list.every((p) => NON_WINDOWS_OS.test(p))) return { ok: false, note: `record limits it to ${platforms.join(', ')}` };
  return { ok: true, note: `platforms: ${platforms.join(', ')} (no operating system stated)` };
}

const isStart = (v) => v === undefined || v === null || /^(0|\*|0(\.0)*)$/.test(String(v).trim());
const describe = (v) => (v.lessThan !== undefined ? `${v.version} <= v < ${v.lessThan}` : v.lessThanOrEqual !== undefined ? `${v.version} <= v <= ${v.lessThanOrEqual}` : `${v.version}`);
function summarize(items) {
  const s = items.slice(0, 6).map((v) => `${describe(v)} ${String(v.status || '').toLowerCase()}`).join('; ');
  return items.length > 6 ? `${s}; +${items.length - 6} more` : s;
}
const GAP_ORDER = ['missing-inventory-evidence', 'evaluator-not-implemented', 'missing-advisory-data'];
const pickGap = (list) => GAP_ORDER.find((g) => list.some((u) => u.gap === g)) || 'missing-advisory-data';

function aboveStart(version, start, evidence) {
  if (isStart(start)) return { r: true };
  const b = parseBound(start);
  if (b.kind === 'wildcard') { const d = prefixCompare(version, b.prefix); return d === null ? { r: null, why: `range start "${start}" cannot be compared`, gap: 'evaluator-not-implemented' } : { r: d >= 0, how: `wildcard "${start}"` }; }
  const c = cmpBound(version, start, evidence);
  return c.d === null ? { r: null, why: `range start "${start}": ${c.why}`, gap: c.gap } : { r: c.d >= 0, how: c.how, labeled: c.labeled };
}
function belowEnd(version, end, inclusive, evidence) {
  if (String(end).trim() === '*') return { r: true };
  const b = parseBound(end);
  if (b.kind === 'wildcard') { const d = prefixCompare(version, b.prefix); return d === null ? { r: null, why: `range end "${end}" cannot be compared`, gap: 'evaluator-not-implemented' } : { r: d <= 0, how: `wildcard "${end}" = whole ${b.prefix.join('.')}.x line` }; }
  const c = cmpBound(version, end, evidence);
  return c.d === null ? { r: null, why: `range end "${end}": ${c.why}`, gap: c.gap } : { r: inclusive ? c.d <= 0 : c.d < 0, how: c.how, labeled: c.labeled };
}

/**
 * Evaluates one affected[] entry. Returns
 *  { status: 'affected'|'unaffected'|'outside'|'not-applicable'|'unknown', reason, gap, fixed, basis, how, labeled }
 * facts: { deployment, hostOs, release }
 */
function evaluateEntry(entry, product, version, evidence, facts = {}) {
  const plat = platformCheck(entry.platforms);
  if (!plat.ok) return { status: 'not-applicable', reason: `Not a Windows record (${plat.note}).` };
  const rel = otherRelease(product, facts.release);
  if (rel) return { status: 'not-applicable', reason: `Other release: ${rel}.`, otherRelease: true };
  const allItems = (Array.isArray(entry.versions) ? entry.versions : []).filter((v) => ['affected', 'unaffected', 'unknown'].includes(String(v?.status || '').toLowerCase()));
  // VC_LINE_FILTER_V135: entries written for another release line (.NET SDK band vs runtime, other major line) do not apply
  const lf = { dotnetKind: facts.dotnetKind || null, majorIsProduct: !!facts.majorIsProduct };
  const items = lineFilter.active(lf) ? allItems.filter((v) => (v.lessThan === undefined && v.lessThanOrEqual === undefined
    ? lineFilter.textApplies(v.version, version, lf)
    : lineFilter.applies({ start: v.version, end: v.lessThan !== undefined ? v.lessThan : v.lessThanOrEqual }, version, lf))) : allItems;
  if (allItems.length && !items.length) return { status: 'not-applicable', reason: `Every version entry of this record is for another release line (${lineFilter.describe(lf)}): ${summarize(allItems)}.`, otherRelease: true };
  const productLimit = deploymentLimit(product);
  const itemLimited = items.some((v) => deploymentLimit(`${v.version || ''}`) || deploymentLimit(`${v.lessThan || ''} ${v.lessThanOrEqual || ''}`));
  if ((productLimit || itemLimited) && !facts.deployment) {
    const results = DEPLOYMENTS.map((d) => evaluateEntry(entry, product, version, evidence, { ...facts, deployment: d }));
    if (results.every((r) => r.status === results[0].status) && results[0].status !== 'unknown') {
      return { ...results[0], reason: `${results[0].reason} (same result for on-prem and SaaS deployments)` };
    }
    return { status: 'unknown', gap: 'missing-inventory-evidence', reason: `Record has deployment-specific entries (${summarize(items)}); the result depends on whether this host is on-prem or SaaS, which was not collected.` };
  }
  if (productLimit && !productLimit.has(facts.deployment)) return { status: 'not-applicable', reason: `Record is for ${[...productLimit].join('/')} deployments; this host is ${facts.deployment}.` };

  const def = String(entry.defaultStatus || '').toLowerCase();
  const fromDefault = (why) => {
    if (def === 'affected') return { status: 'affected', reason: `${why}; record states all other versions are affected (defaultStatus).`, basis: 'defaultStatus=affected' };
    if (def === 'unaffected') return { status: 'unaffected', reason: `${why}; record defaultStatus is unaffected.` };
    return null;
  };
  if (!items.length) return fromDefault('Record lists no versions') || { status: 'unknown', gap: 'missing-advisory-data', reason: 'Record lists no versions and no defaultStatus.' };

  const host = facts.hostOs ? hostOsInfo(facts.hostOs) : null;
  const matched = [], unknown = [];
  let osOnly = 0, osExcluded = 0, labeled = false;
  for (const v of items) {
    const s = String(v.status).toLowerCase();
    const vtext = String(v.version ?? '');
    const lim = deploymentLimit(vtext) || deploymentLimit(`${v.lessThan || ''} ${v.lessThanOrEqual || ''}`);
    if (lim && facts.deployment && !lim.has(facts.deployment)) continue;
    if (v.lessThan === undefined && v.lessThanOrEqual === undefined && otherRelease(vtext, facts.release)) { osOnly++; osExcluded++; continue; }
    if (facts.osEntries === 'ignore' && isOsText(vtext) && v.lessThan === undefined && v.lessThanOrEqual === undefined) { osOnly++; osExcluded++; continue; } // VC_OS_ENTRIES_V16
      if (isOsText(vtext) && v.lessThan === undefined && v.lessThanOrEqual === undefined) {
      osOnly++;
      const m = osMatches(vtext, host);
      if (m === true) matched.push({ status: s, desc: `operating system "${vtext}" (this host: ${host.text})` });
      else if (m === false) osExcluded++;
      else unknown.push({ gap: 'missing-inventory-evidence', why: `entry "${vtext}" names an operating system release; this host's release could not be matched` });
      continue;
    }
    if (String(v.versionType || '').toLowerCase() === 'git') { unknown.push({ gap: 'evaluator-not-implemented', why: `entry uses git commit ids ("${vtext}")` }); continue; }
    if (v.lessThan === undefined && v.lessThanOrEqual === undefined) {
      const expr = parseExpression(vtext) || parseNatural(vtext);
      if (expr) {
        const r = evalExpression(version, expr, evidence);
        if (r.result === null) { unknown.push({ gap: r.gap, why: `entry "${vtext}": ${r.why}` }); continue; }
        if (r.result) matched.push({ status: s, desc: `"${vtext}"`, how: r.hows.join('; ') });
        continue;
      }
      const list = parseRangeList(vtext);
      if (list) {
        const r = evalRangeList(version, list, evidence);
        if (r.result === null) { unknown.push({ gap: r.gap, why: `entry "${vtext}": ${r.why}` }); continue; }
        if (r.result) matched.push({ status: s, desc: `"${vtext}" (${r.match})` });
        continue;
      }
      const b = parseBound(vtext);
      if (b.kind === 'wildcard') { const d = prefixCompare(version, b.prefix); if (d === null) unknown.push({ gap: 'evaluator-not-implemented', why: `entry "${vtext}" cannot be compared` }); else if (d === 0) matched.push({ status: s, desc: `"${vtext}"` }); continue; }
      const r = cmpBound(version, vtext, evidence);
      if (r.d === null) { unknown.push({ gap: r.gap, why: `entry "${vtext}": ${r.why}` }); continue; }
      if (r.labeled) labeled = true;
      if (r.d === 0) { matched.push({ status: s, desc: `= ${vtext}`, how: r.how }); continue; }
      if (r.d < 0 && s === 'affected' && facts.listedAndEarlier && javaVersion.sameLine(version, vtext)) { matched.push({ status: s, desc: `${vtext} and earlier versions of that line (publisher convention)`, how: r.how }); continue; }
      const pv = parseVersion(r.labeled ? (vtext.match(/\d+(?:\.\d+)+/) || [])[0] : vtext), iv = parseVersion(version);
      if (pv && iv && pv.core.length < iv.core.length && pv.core.every((c, i) => iv.core[i] === c) && iv.core.slice(pv.core.length).some((c) => c !== 0n)) {
        unknown.push({ gap: 'missing-advisory-data', why: `entry "${vtext}" may mean the whole ${pv.core.join('.')} release line or exactly that version; installed ${version} is inside that line` });
      }
      continue;
    }
    const lo = aboveStart(version, v.version, evidence);
    const end = v.lessThan !== undefined ? v.lessThan : v.lessThanOrEqual;
    const hi = belowEnd(version, end, v.lessThan === undefined, evidence);
    if (lo.labeled || hi.labeled) labeled = true;
    if (lo.r === false || hi.r === false) continue;
    if (lo.r === null || hi.r === null) { const u = lo.r === null ? lo : hi; unknown.push({ gap: u.gap, why: u.why }); continue; }
    let status = s, fixed = null, changeUnknown = null;
    for (const ch of Array.isArray(v.changes) ? v.changes : []) {
      const r = cmpBound(version, ch.at, evidence);
      if (r.d === null) { changeUnknown = { gap: r.gap, why: `change at "${ch.at}": ${r.why}` }; break; }
      if (r.d >= 0) status = String(ch.status || status).toLowerCase();
      else if (String(ch.status).toLowerCase() === 'unaffected' && !fixed) fixed = ch.at;
    }
    if (changeUnknown) { unknown.push(changeUnknown); continue; }
    if (!fixed && status === 'affected' && String(end).trim() !== '*' && parseBound(end).kind === 'version') fixed = v.lessThan !== undefined ? end : `> ${end}`;
    matched.push({ status, desc: describe(v), how: [lo.how, hi.how].filter((h) => h && h !== 'numeric').join('; '), fixed });
  }
  const aff = matched.find((m) => m.status === 'affected');
  if (aff) return { status: 'affected', reason: `Installed ${version} is in published entry ${aff.desc}.`, fixed: aff.fixed || null, basis: aff.desc, how: aff.how, platform: plat.note, labeled };
  if (unknown.length) return { status: 'unknown', gap: pickGap(unknown), reason: [...new Set(unknown.map((u) => u.why))].slice(0, 8).join('; ') };
  const un = matched.find((m) => m.status === 'unaffected');
  if (un) return { status: 'unaffected', reason: `Installed ${version} is in published entry ${un.desc} marked unaffected.`, how: un.how, labeled };
  if (matched.some((m) => m.status === 'unknown')) return { status: 'unknown', gap: 'missing-advisory-data', reason: 'Record marks this version as status "unknown".' };
  if (facts.osEntries === 'ignore' && osOnly && osOnly === items.length) return { status: 'not-applicable', reason: `Record lists only operating-system entries and no product version (${summarize(items)}); this product is versioned independently of Windows (naming configuration), so these entries do not apply.` }; // VC_OS_ENTRIES_V16
    if (osOnly && osOnly === items.length && osExcluded) {
    return { status: 'not-applicable', reason: `Record limits the affected product to operating systems or releases this host does not run (${summarize(items)}).` };
  }
  const d = fromDefault(`Installed ${version} is not in any listed entry`);
  if (d) return { ...d, labeled };
  if (items.some((v) => String(v.status).toLowerCase() === 'affected')) {
    return { status: 'outside', reason: `Installed ${version} is outside every affected entry the record lists (${summarize(items)}); the record states no default status, so this is not an explicit "unaffected".`, labeled };
  }
  return { status: 'unknown', gap: 'missing-advisory-data', reason: `Record lists only ${[...new Set(items.map((v) => String(v.status).toLowerCase()))].join('/')} entries (${summarize(items)}); installed ${version} is not among them and the record states no default status.` };
}

const RANK = { affected: 5, unaffected: 4, 'not-applicable': 3, outside: 2, unknown: 1 };
function combine(results) {
  const sorted = [...results].sort((a, b) => (RANK[b.res.status] - RANK[a.res.status]) || ((a.source.startsWith('cna') ? 0 : 1) - (b.source.startsWith('cna') ? 0 : 1)));
  const chosen = sorted[0];
  const aff = results.find((r) => r.res.status === 'affected'), un = results.find((r) => r.res.status === 'unaffected');
  const conflict = aff && un ? `${aff.source} says affected, ${un.source} says unaffected` : null;
  return { ...chosen, conflict };
}

function evaluateIdentity(db, identity, version, evidence, facts) {
  const c = cacheFor(db);
  const out = { available: c.available, rows: 0, perCve: new Map() };
  if (!c.available) return out;
  const grouped = new Map();
  for (const [v, p] of aliasPairs(identity, db)) {
    for (const row of c.byProduct.all(v, p)) {
      out.rows++;
      if (!grouped.has(row.cve)) grouped.set(row.cve, []);
      let entry; try { entry = JSON.parse(row.entry); } catch { entry = {}; }
      grouped.get(row.cve).push({ source: row.source, vendor: row.vendor, product: row.product, res: evaluateEntry(entry, row.product, version, evidence, facts) });
    }
  }
  for (const [cve, list] of grouped) out.perCve.set(cve, combine(list));
  return out;
}

function record(db, cve) { const c = cacheFor(db); return c.available ? c.record.get(cve) || null : null; }

/** Naming suggestions only: CVE List names resembling an installed program. Never findings. */
function suggest(db, programName, limit = 5, publisher = '') {
  const c = cacheFor(db);
  if (!c.available) return [];
  if (!c.catalog) {
    const rows = db.prepare('SELECT vendor, product, vendor_norm, product_norm, records FROM cve5_products').all();
    const index = new Map();
    rows.forEach((r, i) => {
      r.tokens = new Set([...names.tokens(r.vendor), ...names.tokens(r.product)]);
      for (const t of r.tokens) { if (!index.has(t)) index.set(t, []); index.get(t).push(i); }
    });
    c.catalog = { rows, index };
  }
  const want = new Set(names.tokens(programName));
  if (!want.size) return [];
  const seen = new Set(), scored = [];
  for (const t of want) {
    const ids = c.catalog.index.get(t) || [];
    if (ids.length > 20000) continue;
    for (const i of ids) {
      if (seen.has(i)) continue;
      seen.add(i);
      const r = c.catalog.rows[i];
      if (!String(r.vendor || '').trim() || !String(r.product || '').trim()) continue;
      let inter = 0;
      for (const x of want) if (r.tokens.has(x)) inter++;
      const score = inter / (want.size + r.tokens.size - inter);
      if (score >= 0.5 && guard.vendorOk(publisher, r.vendor) && guard.sameRelease(programName, r.product)) scored.push({ vendor: r.vendor, product: r.product, records: r.records, score: Math.round(score * 100) / 100 });
    }
  }
  return scored.sort((a, b) => b.score - a.score || b.records - a.records).slice(0, limit);
}

module.exports = { available, evaluateEntry, evaluateIdentity, combine, record, suggest, autoIdentify, aliasPairs, platformCheck, deploymentLimit, osMatches, hostOsInfo, isOsText, otherRelease };
