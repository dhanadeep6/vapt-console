'use strict';
/**
 * Generic comparison of EXACT version strings. Contains no product names, CVE ids or version constants.
 * A version = leading dotted numbers ("core") + optional suffix. Suffix kinds:
 *  - pre-release ("-rc0", ".beta2"): ordered before the release of the same core
 *  - other ("-1", "+1", ".windows.4", "(2)"): only the numbers every meaning agrees on are used
 * Bounds may also be "*", "4.*", "1.2.3.49/50", "Label (14.0)", "< 2.43.7", ">= 1, < 2",
 * "19.3-19.26, 21.3-21.17", or wording such as "8.0.33 and prior", "prior to 2.1", "1.0 through 1.4".
 */
const PRE_RE = /^[-._~]?(dev|alpha|beta|rc|pre|preview|snapshot|nightly|canary)[-._]?(\d*)$/i;
const PRE_ORDER = ['dev', 'alpha', 'beta', 'rc'];

function parseVersion(v) {
  const m = String(v ?? '').trim().match(/^v?(\d+(?:\.\d+)*)([0-9A-Za-z.+~_()-]*)$/i);
  if (!m) return null;
  const suffix = m[2];
  const pre = suffix ? suffix.match(PRE_RE) : null;
  return { core: m[1].split('.').map((x) => BigInt(x)), suffix, kind: !suffix ? 'none' : pre ? 'pre' : 'other',
    preTag: pre ? pre[1].toLowerCase() : null, preNum: pre ? BigInt(pre[2] || 0) : null };
}
function compareParsed(x, y) {
  const limit = Math.min(x.kind === 'other' ? x.core.length : Infinity, y.kind === 'other' ? y.core.length : Infinity);
  const n = Math.min(limit, Math.max(x.core.length, y.core.length));
  for (let i = 0; i < n; i++) { const a = x.core[i] ?? 0n, b = y.core[i] ?? 0n; if (a !== b) return a < b ? -1 : 1; }
  if (x.kind === 'other' || y.kind === 'other') return null;
  if (x.kind === 'none' && y.kind === 'none') return 0;
  if (x.kind === 'pre' && y.kind === 'none') return -1;
  if (x.kind === 'none' && y.kind === 'pre') return 1;
  if (x.preTag !== y.preTag) { const ia = PRE_ORDER.indexOf(x.preTag), ib = PRE_ORDER.indexOf(y.preTag); if (ia < 0 || ib < 0) return null; return ia < ib ? -1 : 1; }
  return x.preNum === y.preNum ? 0 : x.preNum < y.preNum ? -1 : 1;
}
function compareSafe(a, b) {
  const sa = String(a ?? '').trim(), sb = String(b ?? '').trim();
  if (sa && sa === sb) return 0;
  const x = parseVersion(sa), y = parseVersion(sb);
  return x && y ? compareParsed(x, y) : null;
}
function extractLabeled(s) {
  const t = String(s ?? '').trim();
  let m = t.match(/^(.+?)\s*\(\s*v?(\d+(?:\.\d+)+)\s*\)$/);
  if (m) return { label: m[1].trim(), version: m[2] };
  m = t.match(/^v?(\d+(?:\.\d+)+)\s*\((.+)\)$/);
  if (m) return { label: m[2].trim(), version: m[1] };
  return null;
}
function parseBound(s) {
  const t = String(s ?? '').trim();
  if (t === '*') return { kind: 'any', text: t };
  let m = t.match(/^v?(\d+(?:\.\d+)*)\.(\*|x)$/i);
  if (m) return { kind: 'wildcard', prefix: m[1].split('.').map((x) => BigInt(x)), text: t };
  m = t.match(/^(v?\d+(?:\.\d+)+)\/(\d+)$/);
  if (m) return { kind: 'alternatives', list: [m[1], [...m[1].split('.').slice(0, -1), m[2]].join('.')], text: t };
  const parts = t.split('/').map((x) => x.trim());
  if (parts.length > 1 && parts.every((p) => parseVersion(p))) return { kind: 'alternatives', list: parts, text: t };
  return { kind: 'version', text: t };
}
function prefixCompare(installed, prefix) {
  const x = parseVersion(installed);
  if (!x) return null;
  if (x.kind === 'other' && x.core.length < prefix.length) return null;
  for (let i = 0; i < prefix.length; i++) { const a = x.core[i] ?? 0n; if (a !== prefix[i]) return a < prefix[i] ? -1 : 1; }
  return 0;
}
function evidenceVersions(installed, evidence) {
  const x = parseVersion(installed);
  if (!x || x.kind === 'pre' || /[a-z]/i.test(x.suffix)) return [];
  const out = [];
  for (const e of Array.isArray(evidence) ? evidence : evidence ? [evidence] : []) {
    if (!e || /[a-z]/i.test(String(e.productVersion ?? ''))) continue;
    for (const [field, raw] of [['ProductVersion', e.productVersion], ['FileVersion', e.fileVersion]]) {
      const v = String(raw ?? '').trim();
      if (!/^\d+(\.\d+)*$/.test(v)) continue;
      const y = parseVersion(v);
      if (x.core.some((c, i) => (y.core[i] ?? 0n) !== c)) continue;
      out.push({ version: v, source: `${field} ${v} of ${e.source}` });
      break;
    }
  }
  return out;
}
const { normalizeBound } = require('./java-version'); // VC_JAVA_V12
function cmpBound(installed, bound, evidence) {
  bound = normalizeBound(bound);
  const b = parseBound(bound);
  if (b.kind === 'alternatives') {
    const rs = b.list.map((x) => cmpBound(installed, x, evidence));
    if (rs.every((r) => r.d !== null) && new Set(rs.map((r) => r.d)).size === 1) return { d: rs[0].d, how: `same result for each alternative in "${b.text}"` };
    return { d: null, why: `the alternatives in "${b.text}" give different or unknown results`, gap: rs.find((r) => r.gap)?.gap || 'evaluator-not-implemented' };
  }
  if (b.kind !== 'version') return { d: null, why: `"${b.text}" is a range marker, not a single version`, gap: 'evaluator-not-implemented' };
  let target = b.text, note = null;
  if (!parseVersion(target)) { const l = extractLabeled(target); if (l) { target = l.version; note = `version ${l.version} taken from "${b.text}"`; } }
  const d = compareSafe(installed, target);
  if (d !== null) { const x = parseVersion(installed), y = parseVersion(target); return { d, how: note || (x?.suffix || y?.suffix ? 'numeric parts decide; suffix not needed' : 'numeric'), labeled: !!note }; }
  if (!parseVersion(installed)) return { d: null, why: 'installed version is not numeric', gap: 'evaluator-not-implemented' };
  if (!parseVersion(target)) {
    return /\d/.test(target) && !/^[A-Za-z]/.test(target) && !/\s/.test(target)
      ? { d: null, why: `"${b.text}" is not a version format this scanner can order`, gap: 'evaluator-not-implemented' }
      : { d: null, why: `"${b.text}" is a release name or marker, not a version`, gap: 'missing-advisory-data' };
  }
  const ev = evidenceVersions(installed, evidence);
  if (!ev.length) return { d: null, why: 'same release numbers; the suffix decides and no executable version evidence was collected', gap: 'missing-inventory-evidence' };
  const ds = new Set(ev.map((e) => compareSafe(e.version, target)));
  if (ds.size === 1 && !ds.has(null)) return { d: [...ds][0], how: `evidence: ${[...new Set(ev.map((e) => e.source))].join(' and ')}`, labeled: !!note };
  return { d: null, why: 'same release numbers and the collected executable versions disagree', gap: 'missing-inventory-evidence' };
}
function parseExpression(text) {
  const parts = String(text ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  if (!parts.length) return null;
  const out = [];
  for (const p of parts) { const m = p.match(/^(<=|>=|==|=|<|>)\s*(\S.*)$/); if (!m) return null; out.push({ op: m[1] === '==' ? '=' : m[1], version: m[2].trim() }); }
  return out;
}
/** Wording used by some publishers. Returns constraints only when every version in it is a plain version. */
function parseNatural(text) {
  const t = String(text ?? '').trim().replace(/\s+/g, ' ');
  const V = '(v?\\d+(?:\\.\\d+)+[0-9A-Za-z.+_-]*)';
  const rules = [
    [new RegExp(`^${V} (?:and|or) (?:prior|earlier|below|older|lower)(?: versions?)?$`, 'i'), (m) => [{ op: '<=', version: m[1] }]],
    [new RegExp(`^(?:all versions )?(?:prior to|before|below|earlier than|older than|lower than) ${V}$`, 'i'), (m) => [{ op: '<', version: m[1] }]],
    [new RegExp(`^(?:up to(?: and including)?|through|until) ${V}$`, 'i'), (m) => [{ op: '<=', version: m[1] }]],
    [new RegExp(`^${V} (?:and|or) (?:later|above|newer|higher)$`, 'i'), (m) => [{ op: '>=', version: m[1] }]],
    [new RegExp(`^(?:from )?${V} (?:through|to|until|-) ${V}$`, 'i'), (m) => [{ op: '>=', version: m[1] }, { op: '<=', version: m[2] }]],
  ];
  for (const [re, fn] of rules) { const m = t.match(re); if (m) { const c = fn(m); if (c.every((x) => parseVersion(x.version))) return c; } }
  return null;
}
const OPS = { '<': (d) => d < 0, '<=': (d) => d <= 0, '>': (d) => d > 0, '>=': (d) => d >= 0, '=': (d) => d === 0 };
function evalExpression(installed, constraints, evidence) {
  let unknown = null; const hows = [];
  for (const c of constraints) {
    const r = cmpBound(installed, c.version, evidence);
    if (r.d === null) { unknown = unknown || { why: `"${c.op} ${c.version}": ${r.why}`, gap: r.gap }; continue; }
    if (r.how && r.how !== 'numeric') hows.push(r.how);
    if (!OPS[c.op](r.d)) return { result: false, hows };
  }
  return unknown ? { result: null, ...unknown } : { result: true, hows };
}
function parseRangeList(text) {
  const parts = String(text ?? '').trim().split(',').map((x) => x.trim()).filter(Boolean);
  const out = [];
  let anyRange = false;
  for (const p of parts) {
    const m = p.match(/^v?(\d+(?:\.\d+)+)\s*-\s*v?(\d+(?:\.\d+)+)$/);
    if (m && compareSafe(m[2], m[1]) === 1) { out.push({ lo: m[1], hi: m[2] }); anyRange = true; continue; }
    const v = parseVersion(p);
    if (v && v.kind === 'none') { out.push({ exact: p }); continue; }
    return null;
  }
  return out.length && (anyRange || parts.length > 1) ? out : null;
}
function evalRangeList(installed, list, evidence) {
  let unknown = null;
  for (const it of list) {
    if (it.exact) {
      const r = cmpBound(installed, it.exact, evidence);
      if (r.d === null) { unknown = unknown || { why: `"${it.exact}": ${r.why}`, gap: r.gap }; continue; }
      if (r.d === 0) return { result: true, match: it.exact };
      continue;
    }
    const lo = cmpBound(installed, it.lo, evidence), hi = cmpBound(installed, it.hi, evidence);
    if (lo.d !== null && lo.d < 0) continue;
    if (hi.d !== null && hi.d > 0) continue;
    if (lo.d === null || hi.d === null) { const u = lo.d === null ? lo : hi; unknown = unknown || { why: `range "${it.lo}-${it.hi}": ${u.why}`, gap: u.gap }; continue; }
    return { result: true, match: `${it.lo}-${it.hi}` };
  }
  return unknown ? { result: null, ...unknown } : { result: false };
}
module.exports = { parseVersion, compareSafe, extractLabeled, parseBound, prefixCompare, evidenceVersions, cmpBound, parseExpression, parseNatural, evalExpression, parseRangeList, evalRangeList };
