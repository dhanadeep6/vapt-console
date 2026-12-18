'use strict';
/*
 * VC v15 - Cisco IOS / IOS-XE / NX-OS firmware -> vulnerabilities, from the LOCAL feed snapshot only.
 *
 *   NVD      cpe_ranges rows for o:cisco:ios / o:cisco:ios_xe / o:cisco:nx-os. Cisco records are mostly exact
 *            versions (e.g. cpe ...:ios:15.2\(7\)e8), compared exactly; version ranges use Cisco train-aware
 *            comparison and are left undecided when the trains differ.
 *   CVE List Cisco (the CNA) lists every affected release per CVE (e.g. "15.2(7)E8", status "affected").
 *
 * Results are "version listed as affected". Many Cisco advisories also need a feature to be enabled (web UI,
 * SNMP, a protocol), which this scanner does not verify -> confidence Medium; the Cisco advisory decides.
 * No CVE ids, versions or product releases are hard-coded here.
 */
const names = require('../names');
const { CVE_RE } = require('../util');

const NVD_PRODUCTS = { ios: ['o:cisco:ios'], 'ios-xe': ['o:cisco:ios_xe'], 'nx-os': ['o:cisco:nx-os', 'o:cisco:nx_os'] };
const CVE5_PRODUCT = { ios: /^(cisco\s+)?ios(\s+software)?$/i, 'ios-xe': /^(cisco\s+)?ios[\s-]?xe(\s+software)?(\s+sd-wan)?$/i, 'nx-os': /^(cisco\s+)?nx-?os(\s+(system\s+)?software)?(\s+in standalone nx-os mode)?$/i };
const LABEL = { ios: 'Cisco IOS', 'ios-xe': 'Cisco IOS XE', 'nx-os': 'Cisco NX-OS' };
LABEL.cbs = 'Cisco Business switch firmware'; // VC_CBS_V29
CVE5_PRODUCT.cbs = /(small business|business)\b.*switch|catalyst 1[0-9]00|\bcbs ?[0-9]{3}|\bc1[0-9]00-/i;
const CHECKER = 'https://sec.cloudapps.cisco.com/security/center/softwarechecker.x';

/** Spellings of one release as written by NVD/CVE List: "17.09.04a" = "17.9.4a"; case-insensitive. */
function candidates(v) {
  const l = String(v || '').trim().toLowerCase();
  const out = new Set([l]);
  out.add(l.replace(/(^|\.)0+(\d)/g, '$1$2'));
  const m = l.match(/^(\d+)\.(\d+)\.(\d+)([a-z]*)$/);
  if (m) out.add(`${m[1]}.${m[2].padStart(2, '0')}.${m[3].padStart(2, '0')}${m[4]}`);
  return out;
}
/** Cisco-aware comparison: numbers numerically, letters (train) must be equal. null = not comparable. */
function cmp(a, b) {
  const ta = String(a).toLowerCase().match(/\d+|[a-z]+/g) || [], tb = String(b).toLowerCase().match(/\d+|[a-z]+/g) || [];
  const train = (t) => t.filter((x) => !/^\d+$/.test(x)).join('.');
  if (train(ta) !== train(tb)) return null; // different release trains (e.g. E vs M) cannot be ordered
  for (let i = 0; i < Math.max(ta.length, tb.length); i++) {
    const x = ta[i], y = tb[i];
    if (x === undefined || y === undefined) return x === undefined ? (y === undefined ? 0 : -1) : 1;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx !== ny) return null;
    if (nx) { if (Number(x) !== Number(y)) return Number(x) < Number(y) ? -1 : 1; } else if (x !== y) return null;
  }
  return 0;
}
function splitCpe(s) {
  const out = []; let part = '', escaped = false;
  for (const ch of String(s || '')) { if (ch === ':' && !escaped) { out.push(part); part = ''; continue; } part += ch; escaped = ch === '\\' ? !escaped : false; }
  out.push(part);
  return out;
}
const unesc = (s) => String(s || '').replace(/\\(.)/g, '$1').toLowerCase();

function nvdDecision(c, cands, version) {
  const p = splitCpe(c.criteria);
  const exact = unesc(p[5]);
  if (exact === '-') return { r: null, why: 'NVD lists the product without a version' };
  if (exact && exact !== '*') {
    if (/[*?]/.test(exact)) return { r: null, why: 'wildcard version' };
    if (!cands.has(exact)) return { r: false };
    return { r: true, why: `NVD lists ${p[3]}:${p[4]} ${exact} exactly` };
  }
  const bounds = [['vsi', (d) => d >= 0], ['vse', (d) => d > 0], ['vei', (d) => d <= 0], ['vee', (d) => d < 0]].filter(([k]) => c[k]);
  if (!bounds.length) return { r: null, why: 'NVD lists all versions without boundaries' };
  for (const [k, ok] of bounds) {
    const d = cmp(version, c[k]);
    if (d === null) return { r: null, why: `range ${k} ${c[k]} is another release train` };
    if (!ok(d)) return { r: false };
  }
  return { r: true, why: `NVD range ${bounds.map(([k]) => `${k} ${c[k]}`).join(', ')}` };
}

function cve5Decision(entry, cands, version) {
  // VC_CNA_STATUS_FIX_01: only explicit affected/unaffected are decisions.
  const decide = (status, why) => {
    if (status === 'affected') return { r: true, why };
    if (status === 'unaffected') return { r: false, explicit: true, why };
    return { r: null, why: `${why}; status is ${status || 'missing'} (undecided)` };
  };
  let listed = null, exactFound = false;
  for (const v of entry.versions || []) {
    const ver = String(v.version || '').toLowerCase();
    if (v.lessThan || v.lessThanOrEqual) {
      const lo = cmp(version, ver), hi = cmp(version, v.lessThan || v.lessThanOrEqual);
      if (lo === null || hi === null) continue;
      if (lo >= 0 && (v.lessThan ? hi < 0 : hi <= 0)) {
        return decide(v.status, `CVE List range ${v.version} - ${v.lessThan || v.lessThanOrEqual}`);
      }
      continue;
    }
    if (cands.has(ver)) { listed = v.status; exactFound = true; }
  }
  if (exactFound) return decide(listed, 'Cisco lists this exact release (CVE List)');
  if (entry.defaultStatus === 'unaffected') return { r: false };
  return { r: null, why: 'Installed release not explicitly decided by the CVE List record' };
}

function matchCisco(db, inv) {
  const notes = [], findings = [];
  const fam = inv.os?.family, version = inv.os?.version;
  const coverage = { family: fam || null, version: version || null, versionSource: inv.os?.versionSource || null, nvdRows: 0, cveListRows: 0, matched: 0, undecided: 0, cveListAvailable: false };
  if (!fam || !version) {
    notes.push('Switch firmware version unknown - vulnerability matching was skipped. Store the username/password/enable password (full scan), or add a Notes line "version: 15.2(7)E8" (and "platform: ios-xe" for IOS XE).');
    return { findings, notes, coverage };
  }
  const cands = candidates(version);
  const hits = new Map();
  const undecided = [];
  const hit = (cve, src, why) => { if (!hits.has(cve)) hits.set(cve, { sources: new Set(), why: [] }); const h = hits.get(cve); h.sources.add(src); if (why) h.why.push(why); };
  // NVD
  const q = db.prepare('SELECT cve, crit FROM cpe_ranges WHERE product = ?');
  const explicitNo = new Set();
  const nvdProducts = fam === 'cbs' ? cbsProducts(db, inv.os?.model) : NVD_PRODUCTS[fam] || []; // VC_CBS_V29
  if (fam === 'cbs') { coverage.nvdProducts = nvdProducts; if (!nvdProducts.length) notes.push(`No NVD product name found for model ${inv.os?.model || '(unknown)'} - matched against the Cisco CVE List records only.`); }
  for (const product of nvdProducts) {
    for (const row of q.all(product)) {
      coverage.nvdRows++;
      let c; try { c = JSON.parse(row.crit); } catch { continue; }
      const d = nvdDecision(c, cands, version);
      if (d.r === true) hit(row.cve, 'NVD', d.why); else if (d.r === null && !/all versions|without a version/.test(d.why)) undecided.push({ cve: row.cve, source: 'NVD', reason: d.why });
    }
  }
  // CVE List (Cisco is the CNA and lists affected releases)
  const has5 = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cve5_affected'").get();
  coverage.cveListAvailable = !!has5;
  const sevOf = has5 ? db.prepare('SELECT severity, title FROM cve5_records WHERE id = ?') : null;
  if (has5) {
    const rows = db.prepare('SELECT cve, product, entry FROM cve5_affected WHERE vendor_norm = ?').all(names.normVendor('Cisco'));
    for (const row of rows) {
      if (!CVE5_PRODUCT[fam].test(String(row.product || '').trim())) continue;
      coverage.cveListRows++;
      let e; try { e = JSON.parse(row.entry); } catch { continue; }
      const d = cve5Decision(e, cands, version);
      if (d.r === true) hit(row.cve, 'CVE List', d.why);
      else if (d.explicit) explicitNo.add(row.cve);
      else if (d.r === null) undecided.push({ cve: row.cve, source: 'CVE List', reason: d.why });
    }
  } else notes.push('CVE List data is not loaded - switch matching used NVD only (Cisco publishes its complete affected-release lists in the CVE List). Enable it under Settings > Vulnerability feeds.');
  const label = LABEL[fam];
  for (const [cve, h] of hits) {
    if (!CVE_RE.test(cve)) continue;
    const meta = sevOf ? sevOf.get(cve) : null;
    const conflict = explicitNo.has(cve) && !h.sources.has('CVE List');
    findings.push({
      cve, title: meta?.title || null, component: label, installedVersion: version, fixedVersion: null,
      vendorSeverity: meta?.severity || null, detectedBy: [...h.sources].join(' + '), confidence: conflict ? 'Low' : 'Medium',
      conflict, network: true,
      basis: `${label} ${version} is listed as affected (${[...new Set(h.why)].slice(0, 3).join('; ')}).${conflict ? ' Cisco (CVE List) lists this release as NOT affected - verify with the Cisco advisory.' : ''} Many Cisco advisories apply only when a specific feature is enabled; check the Cisco advisory and the Software Checker.`,
      fixKey: `cisco:${fam}`, fixAction: '',
      references: [CHECKER, `https://nvd.nist.gov/vuln/detail/${cve}`],
    });
  }
  const n = findings.length;
  const action = `Upgrade ${label} (installed ${version}) to the fixed/suggested release shown by the Cisco Software Checker for this model${inv.os?.model ? ` (${inv.os.model})` : ''}; ${n} advisor${n === 1 ? 'y' : 'ies'} list this release as affected. Check each advisory's workaround if an upgrade must wait (e.g. disable the affected feature).`;
  for (const f of findings) f.fixAction = action;
  coverage.matched = n;
  coverage.undecided = undecided.length;
  coverage.undecidedRows = undecided.slice(0, 200);
  notes.push(`Switch firmware ${label} ${version} (version from ${inv.os?.versionSource || 'device'}): ${n} advisories list this release as affected (${coverage.nvdRows} NVD and ${coverage.cveListRows} CVE List ${label} records checked${undecided.length ? `; ${undecided.length} could not be decided` : ''}). Feature-dependent advisories are reported with Medium confidence.`);
  return { findings, notes, coverage };
}

module.exports = { matchCisco, candidates, cmp, nvdDecision, cve5Decision };

// VC_CBS_V29: NVD names Cisco Business switch firmware per model (for example cbs350-24t-4g_firmware or
// catalyst_1300-48t-4x_firmware). The product names are looked up in the downloaded data, not hard-coded.
function cbsProducts(db, model) {
  const m = String(model || '').toLowerCase().replace(/\s+/g, '');
  if (!/^(cbs\d{3}|c1\d00)-[0-9a-z-]+$/.test(m)) return [];
  const slug = m.startsWith('c1') ? m.slice(1) : m;
  const exact = new RegExp(`(^|[:_])${slug}_firmware$`);
  try { return db.prepare('SELECT DISTINCT product FROM cpe_ranges WHERE product LIKE ?').all(`o:cisco:%${slug}%`).map((r) => r.product).filter((p) => exact.test(p)); }
  catch { return []; }
}
