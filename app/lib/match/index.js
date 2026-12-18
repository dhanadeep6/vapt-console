'use strict';
// Local-only matching entry point. Imports no network modules; everything comes from the snapshot DB.
const { matchWindowsOs } = require('./windows');
const { matchSoftware } = require('./software');
const { matchPackages } = require('./packages');
const { enrich } = require('./enrich');
const { numeric } = require('../version');

function dedupe(list) {
  const map = new Map();
  const rank = { High: 3, Medium: 2, Low: 1 };
  for (const f of list) {
    const k = JSON.stringify([f.cve, f.component].map(value => String(value).trim().toLowerCase()));
    const old = map.get(k);
    if (!old) { map.set(k, f); continue; }
    const preferred = (rank[f.confidence] || 0) > (rank[old.confidence] || 0) ? f : old;
    const references = [...new Set([...(old.references || []), ...(f.references || [])])];
    const sources = [...new Set([...(old.sources || []),old.detectedBy,f.detectedBy].filter(Boolean))];
    map.set(k, { ...preferred, references, sources, malicious: !!(f.malicious || old.malicious) });
  }
  return [...map.values()];
}

function remediationPlan(findings) {
  const groups = new Map();
  for (const f of findings) {
    const g = groups.get(f.fixKey) || { key: f.fixKey, action: f.fixAction, component: f.component, count: 0, exploited: 0, Critical: 0, High: 0, lowConfidence: 0, conflicts: 0, maxFixed: null, cves: [] };
    g.count++;
    if (f.exploited || f.malicious) g.exploited++;
    if (f.severity === 'Critical') g.Critical++;
    if (f.severity === 'High') g.High++;
    if (f.confidence === 'Low') g.lowConfidence++;
    if (f.conflict) g.conflicts++;
    if (f.fixedVersion && !String(f.fixedVersion).startsWith('>')) {
      if (!g.maxFixed || (numeric(f.fixedVersion, g.maxFixed) ?? 0) > 0) g.maxFixed = f.fixedVersion;
    }
    if (g.cves.length < 400) g.cves.push(f.cve);
    groups.set(f.fixKey, g);
  }
  return [...groups.values()].sort((a, b) => b.exploited - a.exploited || b.Critical - a.Critical || b.count - a.count);
}

function summarize(findings, checks) {
  const s = { total: findings.length, Critical: 0, High: 0, Medium: 0, Low: 0, None: 0, Unknown: 0, exploited: 0, malicious: 0, conflicts: 0, noVendorFix: 0, confidence: { High: 0, Medium: 0, Low: 0 }, configFail: 0, configReview: 0 };
  for (const f of findings) {
    s[f.severity in s ? f.severity : 'Unknown']++;
    if (f.exploited) s.exploited++;
    if (f.malicious) s.malicious++;
    if (f.conflict) s.conflicts++;
    if (f.vendorUnfixed) s.noVendorFix++; // VC_V14_LINUX
    s.confidence[f.confidence]++;
  }
  for (const c of checks || []) { if (c.state === 'fail') s.configFail++; if (c.state === 'review') s.configReview++; }
  return s;
}
const LABEL = { 'evaluated-via-parent': 'evaluated via parent', 'covered-by-parent': 'covered by parent', evaluated: 'evaluated', partial: 'partial', 'source-conflict': 'source conflict', 'missing-advisory-data': 'missing advisory data', 'missing-inventory-evidence': 'missing inventory evidence', 'evaluator-not-implemented': 'evaluator not implemented', 'not-identified': 'not identified' };

function analyze(db, inv) {
  let raw = [];
  const notes = [];
  const coverage = {};
  if (inv.platform === 'windows') {
    const w = matchWindowsOs(db, inv);
    raw = raw.concat(w.findings); notes.push(...w.notes); coverage.windows = w.coverage;
    const s = matchSoftware(db, inv.software || [], inv);
    raw = raw.concat(s.findings); coverage.software = s.coverage;
    const c = s.coverage;
    notes.push(`Installed programs: ${c.accountedSoftware} accounted, ${c.identifiedSoftware} identified, ${c.assessedPercent ?? '?'}% assessed. `
      + Object.entries(c.byCategory).map(([k, n]) => `${n} ${LABEL[k] || k}`).join(', ')
      + '. Assessment uses only downloaded NVD and CVE List records; "evaluated" is not proof of safety.');
    if (!c.cveListAvailable) notes.push('CVE List data is not loaded in this snapshot - programs without NVD product names cannot be assessed. Update feeds (Settings > CVE List must be enabled).');
    if (c.skippedRanges.length) notes.push(`${c.skippedRanges.length} advisories could not be decided; see Coverage > Undecided advisories for the exact reason of each.`);
    if (c.reviewRows.length) notes.push(`${c.reviewRows.length} findings depend on conditions that were not verified; see Coverage > Applicability review.`);
    if (c.resolvedRows?.length) notes.push(`${c.resolvedRows.length} source disagreements were counted as vulnerabilities (at least one source lists the installed version as affected); see Coverage > Resolved source conflicts.`);
    if (c.eolRows?.length) notes.push(`${c.eolRows.length} installed programs are past end of support: ${c.eolRows.map((x) => `${x.program} (${x.release})`).join(', ')}.`);
    if (c.conflictRows.length) notes.push(`${c.conflictRows.length} findings have conflicting source decisions; see Coverage > Source conflicts.`);
    if (c.outsideListed) notes.push(`${c.outsideListed} advisories were decided because the installed version is outside every listed affected range, although the record states no default status.`);
    if ((inv.sqlInstances || []).length) notes.push(`SQL Server instance(s) found (${inv.sqlInstances.map((x) => `${x.name} ${x.version}`).join(', ')}) - SQL Server instance patch level is not evaluated by this version.`);
  } else {
    // VC_V14_LINUX: Linux is assessed by OS packages (OSV). No installed-programs table; CVE List status reported truthfully.
    coverage.software = { items: [], skippedRanges: [], reviewRows: [], conflictRows: [], resolvedRows: [], eolRows: [], byCategory: {},
      accountedSoftware: 0, identifiedSoftware: 0, autoIdentified: 0, assessedSoftware: 0, assessedPercent: null, otherRelease: 0,
      cveListAvailable: require('./advisory-records').available(db), linuxPackages: inv.platform !== 'cisco', networkDevice: inv.platform === 'cisco',
      method: 'Linux servers are assessed by OS packages (distribution OSV data), not by an installed-programs list.' };
  }
  if (inv.platform === 'cisco') { const cs = require('./cisco').matchCisco(db, inv); raw = raw.concat(cs.findings); notes.push(...cs.notes); coverage.network = cs.coverage; } // VC_CISCO_V15
  const p = matchPackages(db, inv);
  raw = raw.concat(p.findings); notes.push(...p.notes); coverage.packages = p.coverage;
    try { const ad = require('./appdeps').matchAppDeps(db, inv); raw = raw.concat(ad.findings); notes.push(...ad.notes); coverage.appdeps = ad.coverage; } catch (e) { notes.push(`Python/executable dependency matching failed: ${e.message}`); } // VC_APPSCAN_V1
try { const vb = require('./vb6-coverage').run(inv); notes.push(...vb.notes); coverage.vb6Libraries = vb.coverage; } catch(e) { notes.push('VB6 coverage failed: '+e.message); } // VC_VB6_EVIDENCE_V1
try { const r = require('./dll-ocx-software').run(db, inv); raw = raw.concat(r.findings); notes.push(...r.notes); coverage.dllOcxSoftware = r.coverage; } catch(e) { notes.push('DLL/OCX software matching failed: '+e.message); } // VC_DLL_OCX_SOFTWARE_V1
    try { const r = require('./dll-ocx-match').matchLibraries(db, inv); raw = raw.concat(r.findings); notes.push(...r.notes); coverage.dllOcxMatching = r.coverage; } catch (e) { notes.push('DLL/OCX CVE matching failed: '+e.message); } // VC_DLL_OCX_MATCH_V1
try { const lr = require('./dll-ocx').assessLibraries(inv); notes.push(...lr.notes); coverage.dllOcx = lr.coverage; } catch (e) { notes.push('DLL/OCX reporting failed: '+e.message); } // VC_DLL_OCX_V1
    try { const nl = require('./native-libs').matchNative(db, inv); raw = raw.concat(nl.findings); notes.push(...nl.notes); coverage.nativeLibs = nl.coverage; } catch (e) { notes.push('Embedded native library matching failed: ' + e.message); } // VC_NATIVELIBS_V1
    try { const oc = require('./ocx-versions').matchOcx(db, inv); raw = raw.concat(oc.findings); notes.push(...oc.notes); coverage.ocx = oc.coverage; } catch (e) { notes.push('ActiveX control version check failed: ' + e.message); } // VC_OCXVER_V1
  const { findings, rejected } = enrich(db, dedupe(raw));
  try { const n = require('../regional/regional').annotate(findings); if (n) notes.push(`${n} findings are also published by CERT-In, JVN or JPCERT/CC (links added).`); } catch (e) { notes.push(`Regional advisories not added: ${e.message}`); } // VC_REGIONAL_V20
  if (rejected) notes.push(`${rejected} matches were dropped because NVD marks the CVE as REJECTED.`);
  return { findings, notes, coverage, summary: summarize(findings, inv.checks), remediation: remediationPlan(findings) };
}
module.exports = { analyze, remediationPlan, summarize, dedupe };
