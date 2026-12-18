'use strict';
// Adds NVD record data, score provenance, CISA KEV, EPSS, then assigns priority.
const { CVE_RE, severityOf, SEV_RANK } = require('../util');

const NIST = 'nvd@nist.gov';

function pickScore(list) {
  if (!list || !list.length) return null;
  const pref = ['3.1', '4.0', '3.0', '2.0'];
  const sorted = [...list].sort((a, b) => pref.indexOf(a.version) - pref.indexOf(b.version));
  return sorted.find((m) => m.source === NIST) || sorted.find((m) => m.type === 'Primary') || sorted[0];
}

function priority(f) {
  if (f.confidence === 'Low') return 'P5 - Verify applicability';
  if (f.malicious) return 'P1 - Malicious package';
  if (f.exploited) return 'P1 - Known exploited';
  if (f.vendorUnfixed) return 'P4 - No vendor fix yet'; // VC_V14_LINUX
  if (f.severity === 'Critical' || (f.epss && f.epss.score >= 0.1)) return 'P2 - Critical';
  if (f.severity === 'High') return 'P3 - High';
  return 'P4 - Planned';
}
function enrich(db, findings) {
  const qCve = db.prepare('SELECT * FROM cves WHERE id = ?');
  const qKev = db.prepare('SELECT body FROM kev WHERE id = ?');
  const qEpss = db.prepare('SELECT score, percentile FROM epss WHERE id = ?');
  const out = [];
  let rejected = 0;
  for (const f of findings) {
    const isCve = CVE_RE.test(f.cve);
    const n = isCve ? qCve.get(f.cve) : null;
    if (n && /^Rejected$/i.test(n.status || '')) { rejected++; continue; }
    const scores = n ? JSON.parse(n.cvss || '[]') : [];
    const best = pickScore(scores);
    const sources = [f.detectedBy];
    if (n) sources.push('NVD');
    let score = null, scoreSource = null;
    if (f.detectedBy === 'MSRC' && f.vendorCvss != null) { score = f.vendorCvss; scoreSource = 'Microsoft (vendor)'; }
    else if (best) { score = best.score; scoreSource = best.source === NIST ? `NVD (NIST), CVSS ${best.version}` : `${best.source || 'CNA'} via NVD, CVSS ${best.version}`; }
    const nvdIndependent = scores.some((m) => m.source === NIST);
    const kevRow = isCve ? qKev.get(f.cve) : null;
    const kev = kevRow ? JSON.parse(kevRow.body) : null;
    if (kev) sources.push('CISA KEV');
    const epss = isCve ? qEpss.get(f.cve) || null : null;
    if (epss) sources.push('EPSS');
    const vendorLabel = typeof f.vendorSeverity === 'string' ? f.vendorSeverity : null;
    const e = {
      ...f,
      vendorSeverity: vendorLabel,
      title: f.title || (n ? n.description.slice(0, 300) : f.cve),
      description: n ? n.description : null,
      nvdStatus: n ? n.status : isCve ? 'Not in local NVD data' : 'No CVE id',
      cvss: score, scoreSource,
      allScores: scores.map((m) => ({ version: m.version, score: m.score, source: m.source, type: m.type, vector: m.vector })),
      cwe: n ? JSON.parse(n.cwe || '[]') : [],
      kev, epss, exploited: !!kev || !!f.msrcExploited,
      sources: [...new Set(sources)],
      evidence: f.detectedBy === 'MSRC' && n && !nvdIndependent ? 'NVD record republishes Microsoft data (not an independent assessment)' : null,
      references: [...new Set([...(f.references || []), ...(n ? JSON.parse(n.refs || '[]').slice(0, 5) : [])])],
    };
    // VC_V14_LINUX: distribution packages use the distribution's own priority (it reflects backports and default configuration).
    const distro = f.distroSeverity && vendorLabel ? severityOf(null, vendorLabel) : 'Unknown';
    if (f.malicious) e.severity = 'Critical';
    else if (distro !== 'Unknown') { e.severity = distro; e.severitySource = `Distribution priority "${vendorLabel}"`; }
    else { e.severity = severityOf(score, vendorLabel || best?.severity); e.severitySource = score != null ? scoreSource : vendorLabel ? 'Vendor label' : null; }
    e.priority = priority(e);
    out.push(e);
  }
  out.sort((a, b) => (a.priority.localeCompare(b.priority)) || (SEV_RANK[b.severity] - SEV_RANK[a.severity]) || ((b.cvss || 0) - (a.cvss || 0)));
  return { findings: out, rejected };
}
module.exports = { enrich, pickScore, priority };
