'use strict';
// Windows OS: compare the host's exact build (version.UBR) with Microsoft's fixed build for each CVE.
// Only same build family (first three parts) is compared. No "missing KB" guessing - superseded KBs
// caused false positives in the first version.
const { numeric } = require('../version');

function msrcProductNames(os = {}) {
  const cap = String(os.caption || '');
  const core = /Server Core/i.test(os.installationType || '');
  const arch = /ARM/i.test(os.arch || '') ? 'ARM64-based Systems' : /64/.test(os.arch || '') ? 'x64-based Systems' : '32-bit Systems';
  const srv = cap.match(/Windows Server (\d{4})( R2)?/i);
  if (srv) {
    const base = `Windows Server ${srv[1]}${srv[2] ? ' R2' : ''}`;
    return core ? [`${base} (Server Core installation)`, base] : [base];
  }
  const cli = cap.match(/Windows (1[01])\b/);
  if (cli && os.displayVersion) return [`Windows ${cli[1]} Version ${os.displayVersion} for ${arch}`];
  return [];
}

const family = (b) => String(b).split('.').slice(0, 3).join('.');

function matchWindowsOs(db, inv) {
  const notes = [], findings = [];
  const os = inv.os || {};
  const build = os.ubr !== undefined && os.ubr !== null && os.ubr !== '' ? `${os.version}.${os.ubr}` : null;
  const coverage = { os: 'not evaluated', product: null, build, latestKnownBuild: null };
  const candidates = msrcProductNames(os);
  if (!candidates.length || !build) {
    notes.push(`Windows OS "${os.caption || 'unknown'}" could not be mapped to a Microsoft product/build - OS vulnerabilities not evaluated.`);
    return { findings, notes, coverage };
  }
  let product = null, rows = [];
  for (const name of candidates) {
    rows = db.prepare('SELECT * FROM msrc WHERE product = ?').all(name);
    if (rows.length) { product = name; break; }
  }
  if (!product) {
    notes.push(`No Microsoft bulletin rows for "${candidates[0]}" in the loaded months - OS vulnerabilities not evaluated.`);
    return { findings, notes, coverage };
  }
  coverage.product = product;
  coverage.os = 'evaluated';
  const fam = family(build);
  const byCve = new Map();
  let latest = null;
  for (const r of rows) {
    if (!r.fixed_build || family(r.fixed_build) !== fam || numeric(r.fixed_build, build) === null) continue;
    if (!latest || numeric(r.fixed_build, latest.fixed_build) > 0) latest = r;
    if (!byCve.has(r.cve)) byCve.set(r.cve, []);
    byCve.get(r.cve).push(r);
  }
  coverage.latestKnownBuild = latest ? { build: latest.fixed_build, kb: latest.kb, release: latest.release } : null;
  const noFamily = new Set(rows.map((r) => r.cve)).size - byCve.size;
  if (noFamily > 0) notes.push(`${noFamily} Microsoft CVEs for ${product} had no fixed build in this build family (${fam}); they were not reported (no guessing).`);

  for (const [cve, list] of byCve) {
    const minFixed = list.map((r) => r.fixed_build).sort(numeric)[0];
    if (numeric(build, minFixed) >= 0) continue; // patched
    const r = list.find((x) => x.fixed_build === minFixed) || list[0];
    findings.push({
      cve, title: r.title, component: product, installedVersion: build, fixedVersion: minFixed,
      kb: [...new Set(list.map((x) => x.kb).filter(Boolean))].join(', '),
      vendorSeverity: r.severity, vendorCvss: r.cvss, msrcExploited: list.some((x) => x.exploited === 1),
      detectedBy: 'MSRC', confidence: 'High',
      basis: `Installed build ${build} is lower than Microsoft's fixed build ${minFixed} (same build family ${fam}).`,
      fixKey: 'windows-cu',
      fixAction: latest ? `Install the latest cumulative update for ${product} (${latest.kb || 'see Microsoft'}, build ${latest.fixed_build} or later)` : `Install the cumulative update with build ${minFixed} or later`,
      references: [...new Set([`https://msrc.microsoft.com/update-guide/vulnerability/${cve}`, r.url].filter(Boolean))], // advisory first, KB/catalog page second
    });
  }
  return { findings, notes, coverage };
}

module.exports = { matchWindowsOs, msrcProductNames };
