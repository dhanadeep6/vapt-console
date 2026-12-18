'use strict';
/**
 * Installed Windows programs -> vulnerability assessment from LOCAL downloaded data.
 *
 *  1. Identification (naming only): config/cpe-map.json, config/product-identities.json, or an automatic exact
 *     name + publisher match with a downloaded product name.
 *  2. Assessment, in this order:
 *     a. records naming the product itself (NVD CPE names, CVE List vendor/product names);
 *     b. "parent" (naming config): a component whose version is a build of its parent product (SQL Server setup,
 *        VSS Writer, WebView2, Veeam components ...) is compared, at its OWN version, with the parent's records
 *        for the same release -> category "evaluated-via-parent", findings Low confidence;
 *     c. "coveredBy" (naming config): a component without own records and without a comparable version (fonts,
 *        installer, launcher) is "covered-by-parent" when the parent program on the same host was assessed.
 *  3. Reconciliation per CVE: affected in any source -> finding; explicit "unaffected" elsewhere -> source conflict.
 *  Release filter: records naming another release of the product are not applicable.
 *  NVD platform conditions: when NVD says "vulnerable product X running on Windows", the condition is confirmed for
 *  this Windows host (needs the platform list stored by the v7 importer).
 *
 * This file contains no CVE ids, product names or version numbers.
 */
const fs = require('node:fs');
const path = require('node:path');
const paths = require('../paths');
const { compareSafe, evidenceVersions, cmpBound } = require('./compare');
const records = require('./advisory-records');
// VC_MSRC_V10
const msrcMatch = require('./msrc-match');
const precedence = require('./precedence');
const eol = require('./eol');
const javaVersion = require('./java-version'); // VC_JAVA_V12
const lineFilter = require('./line-filter'); // VC_LINE_FILTER_V135

const CONF_NAME = ['', 'Low', 'Medium', 'High'];
const NON_WINDOWS = ['linux', 'linux_kernel', 'macos', 'mac_os', 'mac_os_x', 'macos_x', 'android', 'ios', 'iphone_os', 'ipados'];
const GAP_LABEL = { 'missing-advisory-data': 'missing advisory data', 'missing-inventory-evidence': 'missing inventory evidence', 'evaluator-not-implemented': 'evaluator not implemented' };
const GAP_ORDER = ['missing-inventory-evidence', 'evaluator-not-implemented', 'missing-advisory-data'];
const ASSESSED = new Set(['evaluated', 'partial', 'source-conflict', 'evaluated-via-parent', 'covered-by-parent']);
const pl = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
const INTERNAL = ['_rows', '_decided', '_undecided', '_evidence', '_coveredBy'];
const dropInternal = (item) => { for (const k of INTERNAL) delete item[k]; };

// ---------- identification ----------
function loadRules(file = path.join(paths.config, 'cpe-map.json')) {
  if (!fs.existsSync(file)) return [];
  return readJson(file).products.map((r) => ({ ...r, re: new RegExp(r.match, 'i'), nameRe: r.versionFromName ? new RegExp(r.versionFromName, 'i') : null }));
}
function loadIdentities(file = path.join(paths.config, 'product-identities.json')) {
  if (!fs.existsSync(file)) return [];
  return readJson(file).identities.map((r) => ({ ...r, re: new RegExp(r.match, 'i'), nameRe: r.versionFromName ? new RegExp(r.versionFromName, 'i') : null }));
}
// {1}, {2}... = capture groups of the identity's "match" regex. Regex templates only accept safe characters.
const fill = (tpl, m, forRegex = false) => String(tpl).replace(/\{(\d)\}/g, (_, i) => { const v = String(m?.[Number(i)] ?? ''); return forRegex ? v.replace(/[^A-Za-z0-9_-]/g, '') : v; });
const fillGroups = (groups, m) => (groups || []).map((g) => ({ vendors: g.vendors || [], products: (g.products || []).map((p) => fill(p, m)), productPattern: g.productPattern ? fill(g.productPattern, m, true) : null }));
function buildSource(src, m) {
  if (!src) return null;
  return {
    label: src.label ? fill(src.label, m).replace(/\s+/g, ' ').trim() : null,
    cpe: (src.cpe || []).map((p) => `a:${p}`),
    cpeRegex: src.cpeRegex ? new RegExp(fill(src.cpeRegex, m, true)) : null,
    cveList: fillGroups(src.cveList, m),
    release: src.release || null,
    msrc: src.msrc || null,
    branchAware: !!src.branchAware,
    osEntries: src.osEntries || null, // VC_OS_ENTRIES_V18
  };
}

function identify(sw, rules, identities) {
  let rule = null, ident = null, identMatch = null;
  for (const r of rules) if (r.re.test(sw.name)) rule = r;
  for (const r of identities) { const m = sw.name.match(r.re); if (m) { ident = r; identMatch = m; } }
  if (!rule && !ident) return null;
  const cpe = [];
  if (rule) cpe.push(rule.cpe, ...(rule.cpeAliases || []));
  if (ident?.cpe) cpe.push(...ident.cpe);
  return {
    id: ident?.id || (rule ? `cpe:${rule.cpe}` : null),
    label: ident?.label ? fill(ident.label, identMatch).replace(/\s+/g, ' ').trim() : rule ? rule.cpe : sw.name,
    cpe: [...new Set(cpe)].map((p) => `a:${p}`),
    cpeRegex: ident?.cpeRegex ? new RegExp(fill(ident.cpeRegex, identMatch, true)) : null,
    cveList: fillGroups(ident?.cveList, identMatch),
    inventoryList: ident?.dotnet ? 'dotnet' : ident?.inventoryList || null,
    listProducts: ident?.dotnetProducts || ident?.listProducts || null,
    listCveList: ident?.dotnetCveList || ident?.listCveList || null,
    branchAware: !!(rule?.branchAware || ident?.branchAware),
    nameRe: ident?.nameRe || rule?.nameRe || null,
    release: ident?.release || null,
    parent: buildSource(ident?.parent, identMatch),
    coveredBy: ident?.coveredBy ? { program: new RegExp(fill(ident.coveredBy.program, identMatch, true), 'i'), label: fill(ident.coveredBy.label || '', identMatch) } : null,
    msrc: ident?.msrc || null, listMsrc: ident?.listMsrc || null, eol: ident?.eol || null,
    versionScheme: ident?.versionScheme || null, listedMeansAndEarlier: !!ident?.listedMeansAndEarlier, majorIsProduct: !!ident?.majorIsProduct,
    facts: ident?.facts || {}, derive: ident?.derive || [], note: ident?.note || null,
    osEntries: ident?.osEntries || null, remediationText: ident?.remediationText || null, // VC_OS_ENTRIES_V18
    match: identMatch, auto: false, userAdded: !!ident?.addedBy,
  };
}
function autoIdentity(db, sw, ctx) {
  const a = records.autoIdentify(db, sw.name, sw.publisher, ctx.cache.products());
  if (!a) return null;
  return {
    id: `auto:${sw.name}`, label: a.cve[0]?.product || a.cpe[0]?.split(':').slice(1).join(':') || sw.name,
    cpe: a.cpe, cpeRegex: null, cveList: a.cve.map((x) => ({ vendors: [x.vendor], products: [x.product], productPattern: null })),
    inventoryList: null, listProducts: null, listCveList: null, branchAware: false, nameRe: null, release: null, parent: null, coveredBy: null,
    facts: {}, derive: [], note: 'Identified automatically (data-source name and vendor equal the program name and publisher).', auto: true,
  };
}

/** Installed release from naming config: { kind: 'year', value: '{1}' | majorMap } or { kind: 'major' }. */
function releaseOf(rel, version, m) {
  if (!rel) return null;
  if (rel.kind === 'year') {
    let y = rel.value ? fill(rel.value, m) : null;
    if (!/^(19|20)\d{2}$/.test(String(y || '')) && rel.majorMap) {
      const parts = String(version).split('.');
      y = rel.majorMap[`${parts[0]}.${(parts[1] || '0').slice(0, 1)}`] || rel.majorMap[parts[0]] || null;
    }
    return /^(19|20)\d{2}$/.test(String(y || '')) ? { year: String(y) } : null;
  }
  if (rel.kind === 'major') { const mj = String(version).match(/^\d+/); return mj ? { major: mj[0] } : null; }
  return null;
}

function factsFor(identity, probes) {
  const facts = { ...(identity.facts || {}) };
  const source = {};
  for (const k of Object.keys(facts)) source[k] = 'product-identities.json';
  for (const d of identity.derive || []) {
    if (facts[d.fact]) continue;
    const p = (probes || []).find((x) => x.identity === identity.id && x.id === d.probe && x.found);
    if (p && new RegExp(d.pattern, 'i').test(String(p.value))) { facts[d.fact] = d.value; source[d.fact] = `probe ${d.probe}="${String(p.value).slice(0, 80)}"`; }
  }
  return { facts, source };
}

// ---------- NVD CPE ranges ----------
function splitCpe(s) {
  const out = []; let part = '', escaped = false;
  for (const ch of String(s || '')) { if (ch === ':' && !escaped) { out.push(part); part = ''; continue; } part += ch; escaped = ch === '\\' ? !escaped : false; }
  out.push(part);
  return out;
}
const lowerOf = (c) => c.vsi || c.vse || null;
const upperOf = (c) => c.vei || c.vee || null;
const major = (v) => String(v).split(/[^0-9]/)[0];

function rangeDecision(c, version, evidence) {
  const p = splitCpe(c.criteria);
  if (p.length !== 13 || p[0] !== 'cpe' || p[1] !== '2.3') return { result: null, gap: 'evaluator-not-implemented', reason: 'Malformed CPE 2.3 criteria.' };
  const exact = p[5];
  if (exact === '-') return { result: null, gap: 'missing-advisory-data', reason: 'NVD lists this product without a version (CPE "-").' };
  // VC_PRERELEASE_V22: an NVD entry for a pre-release build (CPE update field preview/rc/beta/...) does not apply to the
  // final release with the same version number (e.g. ".net:11.0.0:preview1" vs installed 11.0.0).
  {
    const upd = String(p[6] || '*').replace(/\\(.)/g, '$1').toLowerCase();
    const PRE = /(^|[^a-z])(preview|rc|alpha|beta|ea|pre|prerelease|dev|ctp|insider|nightly|canary|snapshot|milestone)(?![a-z])/;
    if (exact !== '*' && upd !== '*' && upd !== '-' && PRE.test(upd) && !PRE.test(String(version).toLowerCase())) {
      return { result: false, reason: `NVD entry is for the pre-release build ${exact.replace(/\\(.)/g, '$1')} ${upd}; installed ${version} is the final release.`, notes: [] };
    }
  }
  let unknown = null;
  const notes = [];
  const explain = (label, value, r) => `${label} "${String(value).slice(0, 100)}" vs installed ${version}: ${r.why}.`;
  if (exact !== '*') {
    if (/(?<!\\)[*?]/.test(exact)) unknown = { gap: 'evaluator-not-implemented', reason: 'Wildcard version expression needs CPE name matching.' };
    else {
      const value = exact.replace(/\\(.)/g, '$1');
      const r = cmpBound(version, value, evidence);
      if (r.d === null) unknown = { gap: r.gap, reason: explain('Exact version', value, r) };
      else if (r.d !== 0) return { result: false, reason: 'Exact version differs.', notes: r.how === 'numeric' ? [] : [r.how] };
      else if (r.how !== 'numeric') notes.push(r.how);
    }
  }
  for (const [key, ok] of [['vsi', (d) => d >= 0], ['vse', (d) => d > 0], ['vei', (d) => d <= 0], ['vee', (d) => d < 0]]) {
    if (c[key] == null || c[key] === '') continue;
    const r = cmpBound(version, c[key], evidence);
    if (r.d === null) { unknown = { gap: r.gap, reason: explain(`Boundary ${key}`, c[key], r) }; continue; }
    if (r.how !== 'numeric') notes.push(r.how);
    if (!ok(r.d)) return { result: false, reason: `Outside ${key} boundary.`, notes };
  }
  if (unknown) return { result: null, ...unknown };
  if (exact === '*' && !lowerOf(c) && !upperOf(c)) return { result: null, gap: 'missing-advisory-data', reason: 'NVD lists all versions without boundaries.' };
  return { result: true, reason: 'Version comparison matched.', notes };
}
const inRange = (c, v, evidence) => rangeDecision(c, v, evidence).result;
function platformDecision(c) {
  const target = (splitCpe(c.criteria)[10] || '*').toLowerCase();
  if (NON_WINDOWS.includes(target)) return 'exclude';
  if (target === '*' || target === '-' || target === 'windows') return 'ok';
  return 'unknown';
}
/** NVD "running on" condition, from the platform list stored by the v7 importer (crit.env). */
function envDecision(c) {
  const env = Array.isArray(c.env) ? c.env : null;
  if (!env || !env.length) return 'unknown';
  const os = env.filter((x) => /^cpe:2\.3:o:/i.test(x));
  if (os.length && os.length === env.length) {
    if (os.some((x) => /^cpe:2\.3:o:microsoft:windows/i.test(x))) return 'windows';
    return 'other-os';
  }
  return 'unknown';
}
const caches = new WeakMap();
function cacheFor(db) {
  if (!caches.has(db)) {
    const q = db.prepare('SELECT cve, crit, has_lower, complex FROM cpe_ranges WHERE product = ?');
    let products = null;
    caches.set(db, { rows: (product) => q.all(product), products: () => (products ||= db.prepare('SELECT DISTINCT product FROM cpe_ranges').all().map((r) => r.product)) });
  }
  return caches.get(db);
}

function evaluateNvd(ctx, identity, version, evidence, o) {
  const products = [...identity.cpe];
  if (identity.cpeRegex) for (const p of ctx.cache.products()) if (identity.cpeRegex.test(p)) products.push(p);
  const byCve = new Map();
  let rows = 0;
  for (const product of new Set(products)) for (const row of ctx.cache.rows(product)) {
    rows++;
    let c; try { c = JSON.parse(row.crit); } catch { c = { criteria: '' }; }
    if (!byCve.has(row.cve)) byCve.set(row.cve, []);
    byCve.get(row.cve).push({ ...row, c });
  }
  const out = new Map();
  for (const [cve, ranges] of byCve) {
    let pool = ranges;
    if (identity.branchAware) { const same = ranges.filter((x) => lowerOf(x.c) && major(lowerOf(x.c)) === major(version)); if (same.length) pool = same; }
    let hit = null, compared = false, unknown = null, otherLine = 0;
    const hows = [];
    for (const x of pool) {
      // VC_LINE_FILTER_V135: a range written for another release line (.NET SDK band vs runtime, other major line) does not apply
      if (lineFilter.active(identity)) {
        const ex = splitCpe(x.c.criteria)[5];
        if (!lineFilter.applies({ start: lowerOf(x.c), end: upperOf(x.c), exact: ex && ex !== '*' && ex !== '-' ? ex.replace(/\\(.)/g, '$1') : null }, version, identity)) { compared = true; otherLine++; continue; }
      }
      const platform = platformDecision(x.c);
      if (platform === 'exclude') { compared = true; continue; }
      const env = x.complex ? envDecision(x.c) : 'none';
      if (env === 'other-os') { compared = true; continue; }
      const dec = rangeDecision(x.c, version, evidence);
      if (dec.result === false) { compared = true; hows.push(...(dec.notes || [])); continue; }
      if (dec.result === null) { unknown = unknown || { ...dec, crit: x.c }; continue; }
      compared = true;
      hows.push(...(dec.notes || []));
      const why = [];
      const notes = [...(dec.notes || [])];
      if (x.complex && env === 'windows') notes.push('NVD platform condition "running on Windows" confirmed for this host');
      else if (x.complex) why.push('NVD requires another product/platform in the same configuration');
      if ([6, 7, 8, 9, 11, 12].some((i) => !['*', '-'].includes(splitCpe(x.c.criteria)[i] || '*'))) why.push('CPE edition/language/hardware qualifier');
      if (platform === 'unknown') why.push(`CPE target platform "${splitCpe(x.c.criteria)[10]}"`);
      if (identity.branchAware && !lowerOf(x.c) && upperOf(x.c) && major(upperOf(x.c)) !== major(version)) why.push(`open-ended range belongs to the ${major(upperOf(x.c))}.x branch`);
      const score = why.length ? 1 : lowerOf(x.c) || splitCpe(x.c.criteria)[5] !== '*' ? 3 : 2;
      if (!hit || score > hit.score) hit = { ...x, score, why, notes };
    }
    if (hit) {
      const c = hit.c;
      out.set(cve, { status: 'affected', why: hit.why, hows, finding: {
        cve, component: o.component, installedVersion: o.installedVersion, fixedVersion: c.vee || (c.vei ? `> ${c.vei}` : null), detectedBy: 'NVD', confidence: CONF_NAME[hit.score],
        basis: `Compared ${version} with ${c.criteria}; lower=${lowerOf(c) || 'unspecified'}, upper=${upperOf(c) || 'unspecified'}.`
          + (hit.notes.length ? ` (${hit.notes.join('; ')})` : '') + (hit.why.length ? ` Needs applicability review: ${hit.why.join('; ')}.` : ''),
        fixKey: o.fixKey, fixAction: '', references: [`https://nvd.nist.gov/vuln/detail/${cve}`] } });
    } else if (unknown) out.set(cve, { status: 'unknown', gap: unknown.gap, reason: unknown.reason, crit: unknown.crit });
    else if (compared && otherLine === pool.length) out.set(cve, { status: 'unaffected', otherLine: true, hows });
    else if (compared) out.set(cve, { status: 'unaffected', hows });
  }
  return { rows, perCve: out };
}

function cveListFinding(ctx, o, cve, d) {
  const rec = records.record(ctx.db, cve) || {};
  const res = d.res;
  return {
    cve, component: o.component, installedVersion: o.installedVersion, fixedVersion: res.fixed || null,
    title: rec.title || null, vendorSeverity: rec.severity || null, vendorCvss: rec.cvss ?? null,
    detectedBy: 'CVE List', confidence: d.conflict || res.basis === 'defaultStatus=affected' || res.labeled || /^operating system "/.test(String(res.basis || '')) ? 'Medium' : 'High', // VC_OS_CONF_V19
    basis: `${res.reason} Source: CVE List record ${cve} (${d.source}${rec.date_updated ? `, updated ${rec.date_updated}` : ''}), product "${d.vendor} / ${d.product}".`
      + (res.how ? ` (${res.how})` : '') + (res.platform ? ` ${res.platform}.` : '') + (res.labeled ? ' A version was read from a release label.' : '')
      + ' Version match only: whether the vulnerable feature/configuration is used is not checked.'
      + (/^operating system "/.test(String(res.basis || '')) ? ' Matched only because the record names this host\'s Windows release, not a version of this product - verify that the advisory applies to this product generation.' : ''),
    fixKey: o.fixKey, fixAction: '', references: [`https://www.cve.org/CVERecord?id=${cve}`],
  };
}

const EV_RE = /(ProductVersion|FileVersion) (\S+) of (.+?)(?= and (?:ProductVersion|FileVersion) |$)/g;
function noteEvidence(item, hows) {
  for (const h of hows || []) {
    const s = String(h || '');
    if (!s.startsWith('evidence: ')) continue;
    for (const m of s.slice(10).matchAll(EV_RE)) item._evidence.set(`${m[2]}|${m[3]}`, { field: m[1], version: m[2], file: m[3] });
  }
}
function evidenceSummary(item) {
  const byVer = new Map();
  for (const e of item._evidence.values()) { if (!byVer.has(e.version)) byVer.set(e.version, []); byVer.get(e.version).push(path.win32.basename(e.file)); }
  return [...byVer].map(([v, files]) => `${v} from ${files.length} executable${files.length === 1 ? '' : 's'} (${files.slice(0, 3).join(', ')}${files.length > 3 ? `, +${files.length - 3} more` : ''})`).join('; ');
}

/** o.viaParent: label of the parent product (findings Low confidence). */
function assessComponent(ctx, item, identity, version, evidence, facts, o, withCveList = true) {
  const nvd = evaluateNvd(ctx, identity, version, evidence, o);
  const cl = withCveList ? records.evaluateIdentity(ctx.db, identity, version, evidence, facts) : { rows: 0, perCve: new Map(), available: true };
  const ms = msrcMatch.evaluate(ctx.db, identity, version, facts);
  item._rows += nvd.rows + cl.rows + ms.rows;
  for (const cve of new Set([...nvd.perCve.keys(), ...cl.perCve.keys(), ...ms.perCve.keys()])) {
    const n = nvd.perCve.get(cve), c = cl.perCve.get(cve);
    const cs = c?.res.status;
    noteEvidence(item, [...(n?.hows || []), ...String(c?.res.how || '').split('; ')]);
    const key = `${o.component}|${cve}`;
    const ms1 = ms.perCve.get(cve);
    if (ms1 && (ms1.status === 'affected' || (ms1.status === 'unaffected' && n?.status !== 'affected' && cs !== 'affected'))) { // VC_ANY_AFFECTED_V102
      // Microsoft security update data states the fixed build: it decides first.
      const others = [n && n.status !== 'unknown' ? `NVD ${n.status}` : null, cs && cs !== 'unknown' ? `CVE List ${cs}` : null].filter(Boolean);
      const disagree = ms1.status === 'affected' ? (n?.status === 'unaffected' || cs === 'unaffected') : (n?.status === 'affected' || cs === 'affected');
      if (disagree) {
        item.resolvedConflicts++;
        ctx.coverage.resolvedRows.push({ program: o.component, installedVersion: o.installedVersion, cve, decision: ms1.status === 'affected' ? 'affected' : 'not affected',
          detail: `Decided by Microsoft security update data: ${ms1.reason} Other sources said: ${others.join(', ')}.` });
      }
      item._decided.add(key);
      if (ms1.status === 'affected') ctx.findings.push(msrcMatch.finding(ms1, cve, o));
      continue;
    }
    if ((c?.res.otherRelease && n?.status !== 'affected') || (n?.otherLine && cs !== 'affected' && cs !== 'unaffected')) { item._decided.add(key); item.otherRelease++; continue; } // VC_LINE_FILTER_V135
    if (n?.status === 'affected' || cs === 'affected') {
      const f = n?.status === 'affected' ? n.finding : cveListFinding(ctx, o, cve, c);
      const conflicts = [];
      if (n?.status === 'affected' && cs === 'unaffected') conflicts.push(`NVD range says affected; CVE List (${c.source}) says unaffected`);
      if (cs === 'affected' && n?.status === 'unaffected') conflicts.push(`CVE List (${c.source}) says affected; NVD ranges do not include this version`);
      if (c?.conflict) conflicts.push(`CVE List containers disagree: ${c.conflict}`);
      if (ms1?.status === 'unaffected') conflicts.push(`Microsoft security update data: ${ms1.reason}`);
      if (conflicts.length) {
        // At least one source lists this version as affected: it is counted as a vulnerability.
        item.resolvedConflicts++;
        f.anySourceAffected = true;
        f.basis += ` Sources disagree (${conflicts.join('; ')}); counted as a vulnerability because at least one source lists this version as affected.`;
        ctx.coverage.resolvedRows.push({ program: o.component, installedVersion: o.installedVersion, cve, decision: 'affected (vulnerability)',
          detail: `Counted as a vulnerability: at least one source lists this version as affected. ${conflicts.join('; ')}.` });
      }
      if (n?.status === 'affected' && n.why.length) {
        item.reviewCount++;
        ctx.coverage.reviewRows.push({ program: o.component, installedVersion: o.installedVersion, cve, source: 'NVD', reason: n.why.join('; ') });
      }
      if (identity.auto && f.confidence === 'High') { f.confidence = 'Medium'; f.basis += ' Product identified automatically by name and publisher.'; }
      if (o.viaParent) { f.confidence = 'Low'; f.viaParent = o.viaParent; f.basis = `Assessed through parent product ${o.viaParent} (this component's version is a ${o.viaParent} build). ${f.basis}`; }
      if (c?.res.labeled) item.labeledDecisions++;
      ctx.findings.push(f);
      item._decided.add(key);
      continue;
    }
    const decidedBy = [n?.status === 'unaffected' ? 'NVD' : null, ['unaffected', 'not-applicable', 'outside'].includes(cs) ? 'CVE List' : null].filter(Boolean);
    if (decidedBy.length) {
      item._decided.add(key);
      if (n?.status !== 'unaffected' && cs === 'outside') item.outsideListed++;
      if (c?.res.labeled) item.labeledDecisions++;
      continue;
    }
    const parts = [n && `NVD: ${n.reason}`, c && `CVE List (${c.source}): ${c.res.reason}`].filter(Boolean);
    const gap = GAP_ORDER.find((g) => n?.gap === g || c?.res.gap === g) || 'missing-advisory-data';
    item._undecided.set(key, {
      program: o.component, installedVersion: o.installedVersion, comparisonVersion: version, cve,
      source: [n && 'NVD', c && `CVE List (${c.source})`].filter(Boolean).join(' + ') + (o.viaParent ? ` via ${o.viaParent}` : ''),
      criteria: [n?.crit?.criteria, c && `${c.vendor} / ${c.product}`].filter(Boolean).join(' | '),
      gap, reason: parts.join(' | '),
    });
  }
  return { cveListAvailable: cl.available };
}

function newItem(sw) {
  return {
    name: sw.name, installedVersion: sw.version || '', publisher: sw.publisher || '',
    identity: { recognized: false, id: null, label: null, sources: [], auto: false },
    category: 'not-identified', status: 'not-identified', reason: '', viaParent: null,
    product: null, comparisonVersion: null, comparedAdvisories: 0, skippedRanges: 0, reviewCount: 0,
    outsideListed: 0, otherRelease: 0, labeledDecisions: 0, resolvedConflicts: 0, eol: null, conflicts: [], gaps: {}, evidenceSummary: '', facts: {}, suggestions: [],
    installLocation: sw.installLocation || null, services: sw.services || [],
    _rows: 0, _decided: new Set(), _undecided: new Map(), _evidence: new Map(), _coveredBy: null,
  };
}

function finish(ctx, item, identity, searched, cveListAvailable) {
  for (const key of item._decided) item._undecided.delete(key);
  const undecided = [...item._undecided.values()];
  for (const u of undecided) item.gaps[u.gap] = (item.gaps[u.gap] || 0) + 1;
  ctx.coverage.skippedRanges.push(...undecided);
  ctx.coverage.unsupportedRanges += undecided.length;
  item.comparedAdvisories = item._decided.size;
  item.skippedRanges = undecided.length;
  item.evidenceSummary = evidenceSummary(item);
  const extra = [];
  if (item.resolvedConflicts) extra.push(`${pl(item.resolvedConflicts, 'source conflict')} counted as vulnerabilities because at least one source lists the version as affected (see Resolved source conflicts)`);
  if (item.otherRelease) extra.push(`${pl(item.otherRelease, 'advisory', 'advisories')} for other releases set aside`);
  if (item.outsideListed) extra.push(`${pl(item.outsideListed, 'advisory', 'advisories')}: installed version is outside the listed affected ranges and the record states no default status`);
  if (item.reviewCount) extra.push(`${pl(item.reviewCount, 'finding')} need${item.reviewCount === 1 ? 's' : ''} an applicability review (see Applicability review)`);
  if (item.labeledDecisions) extra.push(`${pl(item.labeledDecisions, 'decision')} read a version from a release label such as "2019 (14.0)"`);
  if (item.evidenceSummary) extra.push(`executable version evidence: ${item.evidenceSummary}`);
  const gapText = Object.entries(item.gaps).map(([g, n]) => `${n} ${GAP_LABEL[g] || g}`).join(', ');
  const decided = item._decided.size;
  const via = item.viaParent ? ` through parent product ${item.viaParent}` : '';
  if (!item._rows) {
    item.category = 'missing-advisory-data';
    item.reason = `Identified, but no advisory record in the downloaded data names it. Searched: ${searched || 'nothing configured'}.${identity.cveList.length && !cveListAvailable ? ' The CVE List source is not loaded (update feeds or enable it in Settings).' : ''}`;
  } else if (undecided.length && decided) {
    item.category = 'partial';
    item.reason = `Decided ${pl(decided, 'advisory', 'advisories')}${via}; ${undecided.length} undecided (${gapText}).`;
  } else if (undecided.length) {
    item.category = GAP_ORDER.find((g) => item.gaps[g]) || 'missing-advisory-data';
    item.reason = `${pl(undecided.length, 'advisory names', 'advisories name')} this product${via}, but none could be decided (${gapText}).`;
  } else if (item.conflicts.length) {
    item.category = 'source-conflict';
    item.reason = `Decided ${pl(decided, 'advisory', 'advisories')}${via}; ${item.conflicts.length} ${item.conflicts.length === 1 ? 'has' : 'have'} conflicting source decisions (see Source conflicts).`;
  } else {
    item.category = item.viaParent ? 'evaluated-via-parent' : 'evaluated';
    item.reason = item.viaParent
      ? `No records name this component itself. Its version ${item.comparisonVersion} is a ${item.viaParent} build, so it was compared with ${pl(decided, `${item.viaParent} advisory`, `${item.viaParent} advisories`)} for the same release. Findings are Low confidence. Not proof of safety.`
      : `Decided ${pl(decided, 'advisory', 'advisories')}. Not proof of safety.`;
  }
  if (extra.length) item.reason += ` ${extra.join('. ')}.`;
  if (identity.note) item.reason += ` ${identity.note}`;
  item.status = item.category;
  delete item._rows; delete item._decided; delete item._undecided; delete item._evidence;
}

// ---------- inventory lists (.NET runtimes, SQL Server instances) ----------
function listEntries(inv, name) {
  if (name === 'dotnet' && !inv?.dotnetCollected && !Array.isArray(inv?.dotnet)) return null;
  const raw = inv?.[name];
  if (!Array.isArray(raw)) return null;
  const seen = new Set();
  return raw.filter((x) => x && x.version && String(x.version).trim() && !seen.has(`${x.name}|${x.version}`) && seen.add(`${x.name}|${x.version}`));
}
const LIST_TEXT = {
  netFramework: { what: '.NET Framework (Windows component)', none: 'The registry lists no .NET Framework 4.x.' },
  dotnet: { what: '.NET runtimes and SDKs', none: 'No .NET runtimes or SDKs were found in the registry or the dotnet folders; collection completeness is not established.' },
  sqlInstances: { what: 'SQL Server instances', none: 'No SQL Server instances were found in the registry (Instance Names\\SQL).' },
};
function listComponent(listName, e) {
  if (listName === 'dotnet') return `${e.name === 'SDK' ? '.NET SDK' : e.name} ${e.version}${e.arch ? ` (${e.arch})` : ''}`;
  if (listName === 'sqlInstances') return `SQL Server instance ${e.name} ${e.version}${e.edition ? ` (${e.edition})` : ''}`;
  return `${e.name || listName} ${e.version}`;
}
function assessList(ctx, item, identity, inv, from) {
  const L = identity.inventoryList;
  const text = LIST_TEXT[L] || { what: L, none: `No ${L} were collected.` };
  const list = listEntries(inv, L);
  if (!list) { item.category = item.status = 'missing-inventory-evidence'; item.reason = `${text.what} were not collected. Run "Scan now" (full scan).`; dropInternal(item); return; }
  if (ctx.listDone[L]) { item.category = item.status = ctx.listDone[L].category; item.reason = `See the ${text.what} assessment under "${ctx.listDone[L].name}" (all are assessed once).`; dropInternal(item); return; }
  ctx.listDone[L] = item;
  if (!list.length) { item.category = item.status = 'missing-inventory-evidence'; item.reason = text.none; dropInternal(item); return; }
  const fixKeys = [];
  let cveListAvailable = true;
  for (const e of list) {
    const cpeRe = identity.listProducts?.[e.name] || identity.listProducts?.['*'];
    const cveGroups = identity.listCveList ? identity.listCveList[e.name] || identity.listCveList['*'] || [] : identity.cveList;
    const sub = { ...identity, cpe: [], cveList: fillGroups(cveGroups, null), cpeRegex: cpeRe ? new RegExp(cpeRe) : identity.listProducts ? null : identity.cpeRegex };
    if (L === 'dotnet') sub.dotnetKind = /sdk/i.test(String(e.name)) ? 'sdk' : 'runtime'; // VC_LINE_FILTER_V135
    sub.msrc = identity.listMsrc ? identity.listMsrc[e.name] || identity.listMsrc['*'] || null : identity.msrc;
    const comp = listComponent(L, e);
    const fixKey = `${L}:${e.name}:${major(e.version)}`;
    fixKeys.push([fixKey, L === 'dotnet' ? `${e.name === 'SDK' ? '.NET SDK' : e.name} ${major(e.version)}.x` : comp]);
    const r = assessComponent(ctx, item, sub, String(e.version), [], { hostOs: inv.os || null, release: releaseOf(identity.release, e.version, null), dotnetKind: sub.dotnetKind || null }, { component: comp, installedVersion: String(e.version), fixKey }, sub.cveList.length > 0);
    if (!r.cveListAvailable) cveListAvailable = false;
  }
  item.comparisonVersion = list.map((e) => `${e.name} ${e.version}`).join(', ');
  const searched = [...(identity.listProducts ? Object.values(identity.listProducts).map((x) => `NVD /${x}/`) : []), 'CVE List names for each collected item'].join('; ');
  finish(ctx, item, identity, searched, cveListAvailable);
  item.reason = `${text.what}: ${item.comparisonVersion}. ${item.reason}`;
  for (const [k, label] of fixKeys) remediation(ctx, from, label, k);
}

function remediation(ctx, from, component, fixKey) {
  const list = ctx.findings.slice(from).filter((f) => f.fixKey === fixKey);
  if (!list.length) return;
  const fixes = [...new Set(list.map((f) => f.fixedVersion).filter((v) => v && !String(v).startsWith('>')))];
  let target = null, comparable = fixes.length > 0;
  for (const f of fixes) { if (target === null) { target = f; continue; } const d = compareSafe(f, target); if (d === null) { comparable = false; break; } if (d > 0) target = f; }
  // VC_LINE_FILTER_V135: advisories (unique CVEs) and findings (CVE x installed version) are counted separately
  const cves = new Set(list.map((f) => f.cve));
  const noFix = new Set(list.filter((f) => !f.fixedVersion).map((f) => f.cve));
  const versions = [...new Set(list.map((f) => f.installedVersion).filter(Boolean))];
  const adv = (n) => `${n} advisor${n === 1 ? 'y' : 'ies'}`;
  const counted = list.length > cves.size ? `${adv(cves.size)}; ${list.length} findings across ${versions.length} installed versions` : adv(cves.size);
  const dotnet = String(fixKey).startsWith('dotnet:');
  const sideBySide = !dotnet ? ''
    : versions.length > 1
      ? `. .NET versions install side by side: after installing ${target || 'the latest patch'}, uninstall the older versions (${versions.join(', ')}) that applications no longer need - every version that stays installed stays vulnerable`
      : '. .NET versions install side by side: uninstall the old version after installing the update if no application needs it';
  const via = list[0].viaParent;
  const action = via
    ? `Update ${via} (this component, ${component}, is updated with it)${comparable && target ? `; matched ${via} advisories are fixed in ${target} or later` : ''}`
    : comparable && target
      ? `Update ${component} to ${target} or later (highest fixed version among ${counted})${noFix.size ? `; ${adv(noFix.size)} publish no fixed version - check the vendor` : ''}${sideBySide}`
      : `Update ${component} to the vendor's current supported release and check each advisory (${counted}; fixed versions in the data cannot be ordered or are not published)${sideBySide}`;
  for (const f of list) f.fixAction = action;
}
const nameList = (identity) => [
  ...identity.cpe.map((p) => `NVD ${p.slice(2)}`), ...(identity.cpeRegex ? [`NVD /${identity.cpeRegex.source}/`] : []),
  ...identity.cveList.map((g) => `CVE List ${g.vendors.join('|')} / ${[...g.products, ...(g.productPattern ? [`/${g.productPattern}/`] : [])].join('|')}`),
];

function matchSoftware(db, software, inv = {}) {
  const rules = loadRules();
  const identities = loadIdentities();
  const ctx = {
    db, cache: cacheFor(db), findings: [], listDone: {},
    coverage: { totalSoftware: software.length, items: [], skippedRanges: [], reviewRows: [], conflictRows: [], resolvedRows: [], eolRows: [], unsupportedRanges: 0, lowConfidence: 0,
      cveListAvailable: records.available(db), method: 'Identification from naming configuration or automatic exact name/publisher match; assessment only from downloaded NVD and CVE List records.' },
  };
  for (const sw of software) {
    const item = newItem(sw);
    ctx.coverage.items.push(item);
    const identity = identify(sw, rules, identities) || autoIdentity(db, sw, ctx);
    if (!identity) {
      item.reason = 'Not identified: no naming entry matches this program, and no downloaded product name equals its name and publisher. Use the Name Finder below or a suggestion to assign one.';
      item.suggestions = records.suggest(db, sw.name, 5, sw.publisher);
      dropInternal(item);
      continue;
    }
    const own = nameList(identity);
    const parentNames = identity.parent ? nameList(identity.parent).map((n) => `parent: ${n}`) : [];
    item.identity = { recognized: true, id: identity.id, label: identity.label, auto: identity.auto, userAdded: identity.userAdded,
      sources: [...own, ...parentNames, ...(identity.inventoryList ? [`${(LIST_TEXT[identity.inventoryList] || { what: identity.inventoryList }).what} (collected)`] : []),
        ...(identity.coveredBy ? [`covered by: /${identity.coveredBy.program.source}/`] : [])] };
    item.product = identity.label;
    item.eol = eol.lookup(db, identity, javaVersion.convert(sw.version, identity.versionScheme));
    item._coveredBy = identity.coveredBy;
    const from = ctx.findings.length;
    if (identity.inventoryList) { assessList(ctx, item, identity, inv, from); continue; }

    const raw = (identity.nameRe ? (sw.name.match(identity.nameRe) || [])[1] : null) || sw.version;
    const version = javaVersion.convert(String(raw ?? ''), identity.versionScheme);
    item.comparisonVersion = version;
    if (!version.trim()) { item.category = item.status = 'missing-inventory-evidence'; item.reason = 'The installed program reports no version.'; dropInternal(item); continue; }
    const f = factsFor(identity, inv.probes);
    item.facts = Object.fromEntries(Object.entries(f.facts).map(([k, v]) => [k, `${v} (${f.source[k]})`]));
    const fixKey = `sw:${identity.id || identity.label}`;
    const baseFacts = { ...f.facts, hostOs: inv.os || null, listedAndEarlier: !!identity.listedMeansAndEarlier, majorIsProduct: !!identity.majorIsProduct, osEntries: identity.osEntries || identity.parent?.osEntries || null }; // VC_OS_ENTRIES_V16
    let r = assessComponent(ctx, item, identity, version, sw.versionEvidence || [], { ...baseFacts, release: releaseOf(identity.release, version, identity.match) }, { component: sw.name, installedVersion: sw.version, fixKey });
    let searched = own.join('; ');
    if (!item._rows && identity.parent) {
      const p = identity.parent;
      const parentIdentity = { ...identity, ...p, auto: false };
      item.viaParent = p.label;
      r = assessComponent(ctx, item, parentIdentity, version, sw.versionEvidence || [], { ...baseFacts, release: releaseOf(p.release, version, identity.match) },
        { component: sw.name, installedVersion: sw.version, fixKey: `parent:${p.label}`, viaParent: p.label });
      searched = [...own, ...parentNames].join('; ');
      if (!item._rows) item.viaParent = null;
    }
    finish(ctx, item, identity, searched, r.cveListAvailable);
    if (item.category === 'missing-advisory-data' || item.category === 'not-identified') item.suggestions = records.suggest(db, sw.name, 5, sw.publisher);
    remediation(ctx, from, sw.name, item.viaParent ? `parent:${item.viaParent}` : fixKey);
      if (identity.remediationText) for (let i = from; i < ctx.findings.length; i++) { const f = ctx.findings[i]; const t = (String(f.fixAction || '').match(/\b(?:to|in)\s+v?([0-9][^\s;,()]*)\s+or later/i) || [])[1] || f.fixedVersion || ''; f.fixAction = String(identity.remediationText).replace(/\{target\}/g, t || 'the latest release'); } // VC_REMEDIATION_TEXT_V16
  }
  // covered-by-parent: second pass, once every program has a result
  for (const it of ctx.coverage.items) {
    const cb = it._coveredBy;
    delete it._coveredBy;
    if (!cb || it.category !== 'missing-advisory-data') continue;
    const parent = ctx.coverage.items.find((x) => x !== it && cb.program.test(x.name) && ASSESSED.has(x.category) && x.category !== 'covered-by-parent');
    if (!parent) { it.reason += ` It is serviced through ${cb.label || 'its parent product'}, which was not found (or not assessed) on this host.`; continue; }
    it.category = it.status = 'covered-by-parent';
    it.coveredByProgram = parent.name;
    it.reason = `No records name this component and its version is not a ${cb.label || 'parent'} build, so it cannot be compared itself. It is installed and serviced through "${parent.name}", which was assessed (${parent.category.replace(/-/g, ' ')}). Keep that product updated. Not proof of safety.`;
  }
  for (const it of ctx.coverage.items) {
    if (!it.eol || it.eol.ended !== true) continue;
    it.reason += ` END OF SUPPORT: ${it.eol.label} ${it.eol.date ? `ended on ${it.eol.date}` : 'is no longer supported'} (endoflife.date)${it.eol.latest ? `; latest release of that line: ${it.eol.latest}` : ''}. It receives no security updates.`;
    ctx.coverage.eolRows.push({ program: it.name, installedVersion: it.installedVersion, release: it.eol.label, date: it.eol.date, latest: it.eol.latest });
  }
  const c = ctx.coverage;
  c.lowConfidence = ctx.findings.filter((x) => x.confidence === 'Low').length;
  c.accountedSoftware = c.items.length;
  c.identifiedSoftware = c.items.filter((i) => i.identity.recognized).length;
  c.autoIdentified = c.items.filter((i) => i.identity.auto).length;
  c.byCategory = {};
  for (const it of c.items) c.byCategory[it.category] = (c.byCategory[it.category] || 0) + 1;
  c.assessedSoftware = c.items.filter((i) => ASSESSED.has(i.category)).length;
  c.assessedPercent = c.items.length ? Math.round((c.assessedSoftware / c.items.length) * 100) : 0;
  c.outsideListed = c.items.reduce((n, i) => n + (i.outsideListed || 0), 0);
  c.otherRelease = c.items.reduce((n, i) => n + (i.otherRelease || 0), 0);
  c.mappedSoftware = c.identifiedSoftware;
  c.evaluatedSoftware = (c.byCategory.evaluated || 0) + (c.byCategory['evaluated-via-parent'] || 0);
  c.partialSoftware = c.byCategory.partial || 0;
  c.unmappedSoftware = c.items.filter((i) => !i.identity.recognized).map((i) => `${i.name} ${i.installedVersion}`.trim());
  return { findings: ctx.findings, coverage: c };
}

module.exports = { matchSoftware, identify, loadRules, loadIdentities, factsFor, releaseOf, envDecision, rangeDecision, inRange, splitCpe, platformDecision, compareSafe, evidenceVersions, cmpBound, ASSESSED };
