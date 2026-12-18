'use strict';
/*
 * VC v13 - professional report exports (generated on this computer; nothing is sent anywhere).
 *
 *   One server  + PDF   -> one detailed PDF
 *   One server  + CSV   -> ZIP with every dataset as a CSV file
 *   Several/all servers -> ZIP:
 *       All_Servers_Complete_Report.pdf      every server's complete details in one PDF (with contents + bookmarks)
 *       All_Servers_CSV/*.csv                every dataset for all servers (Server column first)
 *       Servers/<server>/<server>-Report.pdf one detailed PDF per server
 *       Servers/<server>/CSV/*.csv           every dataset for that server
 *       Export_Summary.txt                   what is included, scan status per server, notes
 *
 * Data: each asset's latest SUCCESSFUL scan (the same data the console shows), plus the last attempt status,
 * scan history and changes. Credentials, usernames, key paths and API tokens are never written to a report.
 */
const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { fork } = require('node:child_process');
const paths = require('./paths');
const store = require('./store');
const snap = require('./feeds/snapshot');
const { Pdf, C } = require('./pdf');
const { ZipWriter, safeName } = require('./zip-writer');

let pkgVersion = '';
try { pkgVersion = require('../../package.json').version; } catch { pkgVersion = ''; }

const MAX_SERVERS = 500;
const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low', 'None', 'Unknown'];
const SEV_COLOR = {
  Critical: [C.crit, C.critSoft], High: [C.high, C.highSoft], Medium: [C.med, C.medSoft], Low: [C.low, C.lowSoft],
};
const CAT_LABEL = {
  evaluated: 'Evaluated', 'evaluated-via-parent': 'Evaluated via parent', 'covered-by-parent': 'Covered by parent', partial: 'Partial',
  'source-conflict': 'Source conflict', 'missing-advisory-data': 'Missing advisory data', 'missing-inventory-evidence': 'Missing inventory evidence',
  'evaluator-not-implemented': 'Evaluator not implemented', 'not-identified': 'Not identified',
};
const GAP_LABEL = { 'missing-advisory-data': 'Missing advisory data', 'missing-inventory-evidence': 'Missing inventory evidence', 'evaluator-not-implemented': 'Evaluator not implemented' };

// ---------------------------------------------------------------- helpers
const has = (v) => v !== null && v !== undefined && v !== '';
const val = (v, d = '-') => (has(v) ? String(v) : d);
function fmtDate(s) {
  if (!s) return '-';
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return String(s);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
const stamp = (d = new Date()) => `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}-${String(d.getHours()).padStart(2, '0')}${String(d.getMinutes()).padStart(2, '0')}`;
const score = (v) => (has(v) && Number.isFinite(Number(v)) ? (Math.round(Number(v) * 10) / 10).toFixed(1) : val(v, ''));
const pct = (n) => (has(n) ? `${n}%` : '-');
const catLabel = (c) => CAT_LABEL[c] || val(c);
const advisoryLink = (id) => {
  const s = String(id || '');
  if (/^CVE-\d{4}-\d{4,}$/i.test(s)) return `https://nvd.nist.gov/vuln/detail/${s.toUpperCase()}`;
  if (/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/i.test(s)) return `https://github.com/advisories/${s}`;
  return null;
};
const firstRef = (f) => (f.references || []).find((u) => /^https:\/\//.test(u)) || advisoryLink(f.cve);
const sevCell = (s) => {
  const [fg, bg] = SEV_COLOR[s] || [C.muted, '#F1F4F8'];
  return { text: val(s, 'Unknown'), bold: true, color: fg, fill: bg };
};
const stateCell = (s) => {
  const m = { fail: [C.crit, C.critSoft], review: [C.warn, C.warnSoft], pass: [C.low, C.lowSoft] }[s] || [C.muted, null];
  return { text: String(s || '-').toUpperCase(), bold: true, color: m[0], fill: m[1] };
};
const statusCell = (s) => {
  const m = s === 'ok' ? [C.low, C.lowSoft] : /error|fail|cancel/i.test(s || '') ? [C.crit, C.critSoft] : [C.muted, null];
  return { text: val(s, 'never'), bold: true, color: m[0], fill: m[1] };
};
const scalar = (v) => (v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v));
const kevText = (f) => {
  if (f.malicious) return 'MALICIOUS PACKAGE';
  const parts = [];
  if (f.kev) parts.push(`CISA KEV (added ${val(f.kev.dateAdded)}${f.kev.dueDate ? `, due ${f.kev.dueDate}` : ''}${f.kev.ransomware === 'Known' ? ', known ransomware use' : ''})`);
  if (f.msrcExploited) parts.push('Microsoft: exploited');
  if (!parts.length && f.exploited) parts.push('Yes');
  return parts.join('; ');
};
const epssText = (f) => (f.epss && Number.isFinite(Number(f.epss.score)) ? `${(Number(f.epss.score) * 100).toFixed(2)}% (percentile ${Math.round(Number(f.epss.percentile) * 100)})` : '');
const connection = (a) => (a.os === 'windows' ? `WinRM over ${a.useSsl ? 'HTTPS (5986)' : 'HTTP (5985)'}` : `SSH (port ${a.sshPort || 22})`);
const credentialMode = (a) => (a.hasCredential ? 'Stored credential (encrypted, not shown)' : a.os === 'windows' ? 'Account running the console' : 'SSH key (path not shown)');
const osText = (a, s) => {
  const o = s?.inventory?.os || {};
  return [o.caption || o.PRETTY_NAME || '', o.version ? `version ${o.version}${has(o.ubr) ? `.${o.ubr}` : ''}` : o.VERSION_ID ? `version ${o.VERSION_ID}` : '', o.kernel ? `kernel ${o.kernel}` : ''].filter(Boolean).join(', ') || (a.os === 'windows' ? 'Windows' : 'Linux');
};

/** Union of keys over objects (for inventory lists whose fields depend on the collector). */
function columnsOf(list, preferred = []) {
  const seen = new Set();
  for (const r of list || []) if (r && typeof r === 'object') for (const k of Object.keys(r)) if (!k.startsWith('_')) seen.add(k);
  const head = preferred.filter((k) => seen.has(k));
  return [...head, ...[...seen].filter((k) => !head.includes(k))];
}
const titleCase = (k) => String(k).replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').replace(/^./, (c) => c.toUpperCase());

// ---------------------------------------------------------------- data
function gather(asset) {
  const latest = store.scans.latest(asset.id);
  const s = store.scans.latest(asset.id, true);
  const findings = s ? store.latestFindings({ assetId: asset.id, limit: 10000000, offset: 0 }).items : [];
  const history = store.scans.history(asset.id);
  let packages = null;
  if (s) {
    try {
      const st = store.scans.storedInventory(asset.id);
      if (st && st.scanId === s.id && Array.isArray(st.inventory?.packages)) packages = st.inventory.packages;
    } catch { packages = null; }
  }
  let changes = null;
  if (s?.comparison?.baselineScanId) {
    const base = store.scans.get(s.comparison.baselineScanId);
    if (base) {
      const now = store.scans.findingKeys(s.id), old = store.scans.findingKeys(base.id);
      changes = { available: true, baselineAt: s.comparison.baselineAt, added: [...now].filter((k) => !old.has(k)).sort(), removed: [...old].filter((k) => !now.has(k)).sort() };
    } else changes = { available: false, baselineAt: s.comparison.baselineAt };
  }
  const sw = s?.coverage?.software || {};
  return { asset, latest, s, findings, history, packages, changes, sw, pk: s?.coverage?.packages || {}, inv: s?.inventory || {} };
}

const cnt = (d) => d.counts || sevCounts(d.findings);
function sevCounts(findings) {
  const c = { total: findings.length, Critical: 0, High: 0, Medium: 0, Low: 0, Other: 0, exploited: 0, malicious: 0, lowConf: 0 };
  for (const f of findings) {
    if (['Critical', 'High', 'Medium', 'Low'].includes(f.severity)) c[f.severity]++; else c.Other++;
    if (f.exploited) c.exploited++;
    if (f.malicious) c.malicious++;
    if (f.confidence === 'Low') c.lowConf++;
  }
  return c;
}

// ---------------------------------------------------------------- CSV datasets
const DATASETS = [
  ['01-Server-summary', 'One row per server: scan status, totals, coverage'],
  ['02-Findings', 'Every finding with all details (scores, exploitation, evidence, review, references)'],
  ['03-Remediation-plan', 'Fix actions and the findings each one resolves'],
  ['04-Configuration-checks', 'Every security configuration check (fail, review and pass)'],
  ['05-Installed-programs-coverage', 'Every installed program: identification and assessment'],
  ['06-Undecided-advisories', 'Advisories that could not be decided, with the reason'],
  ['07-Applicability-reviews', 'Findings that need a condition verified manually'],
  ['08-Source-conflicts', 'Records where the data sources disagree'],
  ['09-Resolved-source-conflicts', 'Source conflicts and how they were decided'],
  ['10-End-of-support', 'Installed software that no longer receives security updates'],
  ['11-Installed-software', 'Installed software inventory'],
  ['12-Installed-updates', 'Installed updates / hotfixes'],
  ['13-Listening-ports', 'Listening ports collected from the server'],
  ['14-OS-packages', 'Operating system packages (Linux)'],
  ['15-SQL-Server-instances', 'SQL Server instances'],
  ['16-npm-lockfiles', 'Node.js lockfile collection results'],
  ['17-Scan-history', 'Scan history (last scans kept)'],
  ['18-Changes-since-previous-scan', 'Findings added or no longer detected since the previous scan'],
  ['19-Scan-notes', 'Notes and limitations recorded by the scanner'],
];

function genericRows(items, preferred) {
  const cols = columnsOf(items.flatMap((x) => x.items), preferred);
  return [['Server', ...cols.map(titleCase)], items.flatMap((x) => x.items.map((r) => [x.name, ...cols.map((k) => scalar(r?.[k]))]))];
}

function datasets(list) {
  const out = {};
  out['01-Server-summary'] = [['Server', 'Host', 'Operating system', 'Connection', 'Tags', 'Last attempt', 'Last attempt status', 'Last attempt error', 'Last successful scan', 'Scan type', 'Inventory collected', 'Feed snapshot',
    'Total findings', 'Critical', 'High', 'Medium', 'Low', 'Known exploited', 'Malicious', 'Low confidence', 'Config fail', 'Config review', 'Programs', 'Programs assessed %', 'End of support', 'Undecided advisories'],
  list.map((d) => {
    const m = d.s?.summary || {}, c = sevCounts(d.findings);
    return [d.asset.name, d.asset.host, osText(d.asset, d.s), connection(d.asset), d.asset.tags, fmtDate(d.latest?.startedAt), d.latest?.status || 'never', d.latest?.status !== 'ok' ? d.latest?.error || '' : '',
      fmtDate(d.s?.startedAt), d.s ? (d.s.mode === 'reverify' ? 'Re-verification (stored inventory)' : 'Full scan') : '', fmtDate(d.s?.inventoryAt), d.s?.feedSnapshot || '',
      c.total, c.Critical, c.High, c.Medium, c.Low, c.exploited, c.malicious, c.lowConf, m.configFail ?? '', m.configReview ?? '',
      (d.sw.items || []).length, d.sw.assessedPercent ?? '', (d.sw.eolRows || []).length, (d.sw.skippedRanges || []).length];
  })];
  out['02-Findings'] = [['Server', 'Host', 'Priority', 'Severity', 'CVSS', 'Score source', 'All scores', 'Confidence', 'CVE / Advisory', 'Title', 'Description', 'Component', 'Installed version', 'Fixed in', 'KB',
    'Recommended action', 'Detection basis', 'Detected by', 'Sources', 'Evidence', 'NVD status', 'CWE', 'Known exploited', 'KEV date added', 'KEV due date', 'KEV required action', 'KEV ransomware use',
    'Microsoft exploited', 'EPSS %', 'EPSS percentile', 'Malicious', 'Review status', 'Review note', 'Review updated', 'Advisory link', 'References', 'Scanned at'],
  list.flatMap((d) => d.findings.map((f) => [d.asset.name, d.asset.host, f.priority, f.severity, score(f.cvss), f.scoreSource, (f.allScores || []).map((x) => `${x.score} ${x.source || ''} v${x.version}${x.vector ? ` ${x.vector}` : ''}`).join(' | '),
    f.confidence, f.cve, f.title, f.description, f.component, f.installedVersion, f.fixedVersion, f.kb, f.fixAction, f.basis, f.detectedBy, (f.sources || []).join(' + '), f.evidence, f.nvdStatus,
    (f.cwe || []).join(' '), f.malicious ? 'MALICIOUS PACKAGE' : f.exploited ? 'YES' : '', f.kev?.dateAdded, f.kev?.dueDate, f.kev?.requiredAction, f.kev?.ransomware, f.msrcExploited ? 'YES' : '',
    f.epss ? (Number(f.epss.score) * 100).toFixed(2) : '', f.epss ? Math.round(Number(f.epss.percentile) * 100) : '', f.malicious ? 'YES' : '',
    f.review?.status, f.review?.note, fmtDate(f.review?.updatedAt), firstRef(f), (f.references || []).join(' '), fmtDate(f.scannedAt)]))];
  out['03-Remediation-plan'] = [['Server', 'Fix action', 'Resolves (findings)', 'Critical', 'High', 'Known exploited', 'Low confidence', 'Source conflicts', 'Highest fixed version', 'Component', 'CVEs / advisories'],
    list.flatMap((d) => (d.s?.coverage?.remediation || []).map((g) => [d.asset.name, g.action, g.count, g.Critical, g.High, g.exploited, g.lowConfidence || 0, g.conflicts || 0, g.maxFixed || '', g.component || '', (g.cves || []).join(' ')]))];
  out['04-Configuration-checks'] = [['Server', 'Result', 'Severity', 'Check ID', 'Check', 'Detail', 'Advice'],
    list.flatMap((d) => (d.s?.checks || []).map((c) => [d.asset.name, String(c.state || '').toUpperCase(), c.severity, c.id, c.title, c.detail, c.advice]))];
  out['05-Installed-programs-coverage'] = [['Server', 'Program', 'Installed version', 'Publisher', 'Identified as', 'Identification', 'Assessment', 'Advisories decided', 'Undecided', 'Applicability reviews',
    'Other-release records set aside', 'Resolved conflicts', 'End of support', 'Reason', 'Executable evidence', 'Install folder'],
  list.flatMap((d) => (d.sw.items || []).map((x) => [d.asset.name, x.name, x.installedVersion, x.publisher, x.identity?.label || '', x.identity?.recognized ? (x.identity.auto ? 'automatic' : x.identity.userAdded ? 'added by user' : 'configured') : 'not identified',
    catLabel(x.category || x.status), x.comparedAdvisories ?? '', x.skippedRanges ?? '', x.reviewCount ?? '', x.otherRelease ?? '', x.resolvedConflicts ?? '',
    x.eol?.ended ? `${x.eol.label || ''}${x.eol.date ? ` (ended ${x.eol.date})` : ''}` : '', x.reason, x.evidenceSummary, x.installLocation]))];
  out['06-Undecided-advisories'] = [['Server', 'Program', 'CVE', 'Sources', 'Gap', 'Record', 'Reason'],
    list.flatMap((d) => (d.sw.skippedRanges || []).map((x) => [d.asset.name, x.program, x.cve, x.source || 'NVD', GAP_LABEL[x.gap] || x.gap, x.criteria, x.reason]))];
  out['07-Applicability-reviews'] = [['Server', 'Program', 'Installed version', 'CVE', 'Source', 'Condition to verify'],
    list.flatMap((d) => (d.sw.reviewRows || []).map((x) => [d.asset.name, x.program, x.installedVersion, x.cve, x.source, x.reason]))];
  out['08-Source-conflicts'] = [['Server', 'Program', 'CVE', 'Detail'], list.flatMap((d) => (d.sw.conflictRows || []).map((x) => [d.asset.name, x.program, x.cve, x.detail]))];
  out['09-Resolved-source-conflicts'] = [['Server', 'Program', 'Installed version', 'CVE', 'Decision', 'Why'],
    list.flatMap((d) => (d.sw.resolvedRows || []).map((x) => [d.asset.name, x.program, x.installedVersion, x.cve, x.decision, x.detail]))];
  out['10-End-of-support'] = [['Server', 'Program', 'Installed version', 'Release', 'Support ended', 'Latest release of that line'],
    list.flatMap((d) => (d.sw.eolRows || []).map((x) => [d.asset.name, x.program, x.installedVersion, x.release, x.date || 'yes', x.latest || '']))];
  const g = (pick) => list.map((d) => ({ name: d.asset.name, items: pick(d) || [] }));
  out['11-Installed-software'] = genericRows(g((d) => d.inv.software), ['name', 'version', 'publisher']);
  out['12-Installed-updates'] = genericRows(g((d) => d.inv.hotfixes), ['id', 'installedOn']);
  out['13-Listening-ports'] = genericRows(g((d) => d.inv.ports), ['port', 'protocol', 'address', 'process']);
  out['14-OS-packages'] = genericRows(g((d) => d.packages), ['name', 'version', 'source', 'sourceVersion']);
  out['15-SQL-Server-instances'] = genericRows(g((d) => d.inv.sqlInstances), ['name', 'version', 'edition']);
  out['16-npm-lockfiles'] = genericRows(g((d) => d.pk.lockfiles), ['app', 'status', 'packages', 'error']);
  out['17-Scan-history'] = [['Server', 'Checked', 'Type', 'Status', 'Error', 'Duration (s)', 'Inventory collected', 'Total', 'Critical', 'High', 'Medium', 'Known exploited', 'New vs previous', 'No longer detected', 'Newly exploited'],
    list.flatMap((d) => d.history.map((h) => [d.asset.name, fmtDate(h.startedAt), h.mode === 'reverify' ? 'Re-verification' : 'Full scan', h.status, h.error || '', h.durationSec ?? '', fmtDate(h.inventoryAt),
      h.summary?.total ?? '', h.summary?.Critical ?? '', h.summary?.High ?? '', h.summary?.Medium ?? '', h.summary?.exploited ?? '', h.comparison?.new ?? '', h.comparison?.noLongerDetected ?? '', h.comparison?.newlyExploited?.length ?? '']))];
  out['18-Changes-since-previous-scan'] = [['Server', 'Change', 'CVE / Advisory', 'Component', 'Compared with scan of'],
    list.flatMap((d) => {
      if (!d.changes?.available) return [];
      const row = (kind) => (k) => { const i = k.indexOf('|'); return [d.asset.name, kind, k.slice(0, i), k.slice(i + 1), fmtDate(d.changes.baselineAt)]; };
      const nx = (d.s?.comparison?.newlyExploited || []).map(row('Newly known-exploited'));
      return [...d.changes.added.map(row('Added (new)')), ...d.changes.removed.map(row('No longer detected')), ...nx];
    })];
  out['19-Scan-notes'] = [['Server', 'Note'], list.flatMap((d) => (d.s?.notes || []).map((n) => [d.asset.name, n]))];
  return out;
}

function toCsv([head, rows]) {
  const cell = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const lines = (head ? [head, ...rows] : rows).map((r) => r.map(cell).join(','));
  if (!lines.length) return head ? '\ufeff' : '';
  return `${head ? '\ufeff' : ''}${lines.join('\r\n')}\r\n`;
}

// ---------------------------------------------------------------- PDF sections
function coverPage(pdf, { title, subtitle, details, counts, meta }) {
  pdf.addPage({ cover: true });
  pdf.rect(0, 0, pdf.W, 250, C.navy);
  pdf.rect(0, 250, pdf.W, 5, C.pri);
  pdf.text(pdf.M, 64, 'VC', 13, true, '#9DB8F0');
  pdf.text(pdf.M + 40, 64, 'Vulnerability Console', 10, false, '#B9C7DD');
  const tl = pdf.wrap(title, pdf.cw, 25, true);
  tl.slice(0, 2).forEach((ln, i) => pdf.textRaw(pdf.M, 128 + i * 30, ln, 25, true, C.white));
  pdf.text(pdf.M, 128 + Math.min(tl.length, 2) * 30 + 6, subtitle, 11.5, false, '#D6E0F0');
  pdf.y = 286;
  pdf.kpis([
    { label: 'Total findings', value: counts.total, color: C.navy }, { label: 'Critical', value: counts.Critical, color: C.crit },
    { label: 'High', value: counts.High, color: C.high }, { label: 'Medium', value: counts.Medium, color: C.med },
    { label: 'Known exploited', value: counts.exploited, color: C.crit },
  ]);
  pdf.y += 4;
  pdf.h2('Report information');
  pdf.kv(details, { labelW: 0.3, size: 8.4 });
  pdf.y += 6;
  pdf.callout('Findings are version and configuration matches against public vulnerability data (NVD, CVE List, Microsoft, CISA KEV, FIRST EPSS, OSV, endoflife.date) processed on the console computer. '
    + 'They are not exploit-validated. Zero findings does not prove a server is secure. Low-confidence findings need manual verification against the vendor advisory.', 'info', 'How to read this report');
  pdf.text(pdf.M, pdf.H - 40, `CONFIDENTIAL - contains internal server details. Share according to policy.  |  Report ${meta.reportId}`, 7.5, true, C.crit);
}

function serverSection(pdf, d, { standalone, meta }) {
  const a = d.asset, s = d.s;
  const c = sevCounts(d.findings);
  pdf.setHeader(standalone ? 'Vulnerability Assessment Report' : 'All Servers - Vulnerability Assessment', `${a.name}  |  ${a.host}`);
  pdf.addPage();
  pdf.bookmark(`${a.name} (${a.host})`, 0);
  const n = (() => { let i = 0; return (t) => `${++i}. ${t}`; })();
  const H1 = (t) => pdf.h1(n(t), { level: 1 });

  // server banner
  pdf.rect(pdf.M, pdf.y, pdf.cw, 46, C.priSoft);
  pdf.rect(pdf.M, pdf.y, 4, 46, C.pri);
  pdf.text(pdf.M + 12, pdf.y + 20, a.name, 16, true, C.navy);
  pdf.text(pdf.M + 12, pdf.y + 35, `${a.host}  -  ${osText(a, s)}`, 8.6, false, C.muted);
  pdf.y += 58;

  // 1. Server details
  H1('Server details');
  const w = s?.coverage?.windows;
  pdf.kv([
    ['Server name', a.name], ['Host', a.host], ['Platform', a.os === 'windows' ? 'Windows' : 'Linux'], ['Operating system', osText(a, s)],
    w?.build ? ['Windows build', `${w.build}${w.latestKnownBuild ? `  (latest known in data: ${w.latestKnownBuild.build}${w.latestKnownBuild.kb ? `, ${w.latestKnownBuild.kb}` : ''}${w.latestKnownBuild.release ? `, ${w.latestKnownBuild.release}` : ''})` : ''}`] : null,
    w ? ['Windows OS assessment', `${val(w.os)}${w.product ? ` - ${w.product}` : ''}`] : null,
    ['Collected hostname', val(d.inv.hostname)], ['Connection', connection(a)], ['Credential', credentialMode(a)],
    ['Tags', val(a.tags)], ['Notes', val(a.notes)], ['Node.js app folders checked', (a.nodeAppPaths || []).join('; ') || '-'],
    ['Asset added / updated', `${fmtDate(a.createdAt)} / ${fmtDate(a.updatedAt)}`],
    ['Last scan attempt', d.latest ? `${fmtDate(d.latest.startedAt)} - ${d.latest.status}${d.latest.status !== 'ok' && d.latest.error ? ` - ${d.latest.error}` : ''}` : 'Never scanned'],
    ['Last successful scan', s ? `${fmtDate(s.startedAt)} (${s.mode === 'reverify' ? 're-verification with stored inventory' : 'full scan'}), duration ${val(s.durationSec)} s` : 'None'],
    ['Inventory collected', s ? fmtDate(s.inventoryAt) : '-'], ['Feed snapshot used', val(s?.feedSnapshot)],
  ]);
  if (d.latest && d.latest.status !== 'ok') pdf.callout(`The most recent scan attempt (${fmtDate(d.latest.startedAt)}) did not complete: ${val(d.latest.error)}. This report uses the last successful scan${s ? ` from ${fmtDate(s.startedAt)}` : ' - none exists'}.`, 'warn', 'Last scan attempt failed');
  if (s && Date.now() - Date.parse(s.inventoryAt) > 7 * 86400e3) pdf.callout(`The installed-software inventory was collected ${fmtDate(s.inventoryAt)} (older than 7 days). Changes made on the server since then are not reflected. Run a full scan to refresh it.`, 'warn', 'Inventory older than 7 days');
  if (!s) {
    pdf.callout('No successful scan exists for this server, so no findings, inventory or coverage are available. Test the connection and run a scan, then generate the report again.', 'crit', 'No results available');
    historySection(pdf, d, H1);
    return;
  }

  // 2. Executive summary
  H1('Executive summary');
  const m = s.summary || {};
  pdf.kpis([
    { label: 'Total findings', value: c.total, color: C.navy }, { label: 'Critical', value: c.Critical, color: C.crit }, { label: 'High', value: c.High, color: C.high },
    { label: 'Medium', value: c.Medium, color: C.med }, { label: 'Low', value: c.Low, color: C.low },
    { label: 'Known exploited', value: c.exploited, color: C.crit }, { label: 'Malicious packages', value: c.malicious, color: c.malicious ? C.crit : C.muted },
    { label: 'Low confidence (verify)', value: c.lowConf, color: C.warn }, { label: 'Config checks failed', value: val(m.configFail, 0), color: C.crit },
    { label: 'Config checks to review', value: val(m.configReview, 0), color: C.warn },
  ]);
  const items = d.sw.items || [];
  const sumLines = [
    `${c.total} finding(s) from the scan of ${fmtDate(s.startedAt)}: ${c.Critical} critical, ${c.High} high, ${c.Medium} medium, ${c.Low} low${c.Other ? `, ${c.Other} other/unknown severity` : ''}.`,
    `${c.exploited} finding(s) are known to be exploited (CISA KEV or Microsoft)${c.malicious ? `; ${c.malicious} malicious package(s)` : ''}.`,
    `${(s.coverage?.remediation || []).length} remediation action(s) resolve all findings (see the Remediation plan).`,
    `Installed programs: ${items.length}; identified ${val(d.sw.identifiedSoftware, 0)} (${val(d.sw.autoIdentified, 0)} automatically); assessed ${pct(d.sw.assessedPercent ?? 0)}.`,
    `${(d.sw.eolRows || []).length} installed program(s) past end of support; ${(d.sw.skippedRanges || []).length} undecided advisory record(s).`,
  ];
  if (s.comparison) sumLines.push(`Compared with the previous scan (${fmtDate(s.comparison.baselineAt)}): ${s.comparison.new} new, ${s.comparison.noLongerDetected} no longer detected${s.comparison.newlyExploited?.length ? `, ${s.comparison.newlyExploited.length} newly known-exploited` : ''}${s.comparison.feedChanged ? ' (vulnerability data changed between the scans)' : ''}.`);
  else sumLines.push('First successful scan of this server - nothing to compare with.');
  pdf.bullets(sumLines);
  const rem = s.coverage?.remediation || [];
  if (rem.length) {
    pdf.h2('Top remediation actions');
    pdf.table([{ title: '#', w: 0.04, align: 'right' }, { title: 'Action', w: 0.6 }, { title: 'Resolves', w: 0.09, align: 'right' }, { title: 'Critical', w: 0.09, align: 'right' }, { title: 'High', w: 0.08, align: 'right' }, { title: 'Exploited', w: 0.1, align: 'right' }],
      rem.slice(0, 10).map((g, i) => [i + 1, g.action, g.count, g.Critical, g.High, g.exploited ? { text: g.exploited, bold: true, color: C.crit } : 0]));
  }

  // 3. Remediation plan
  H1('Remediation plan');
  pdf.para('One action usually fixes many advisories. Work from the top: known-exploited and critical first. Re-scan after patching to confirm.', { color: C.muted });
  pdf.table([{ title: '#', w: 0.035, align: 'right' }, { title: 'Fix action', w: 0.3 }, { title: 'Resolves', w: 0.08, align: 'right' }, { title: 'Crit.', w: 0.055, align: 'right' }, { title: 'High', w: 0.055, align: 'right' },
    { title: 'KEV', w: 0.05, align: 'right' }, { title: 'Low conf.', w: 0.065, align: 'right' }, { title: 'Fixed version', w: 0.1 }, { title: 'CVEs / advisories resolved', w: 0.26 }],
  rem.map((g, i) => [i + 1, g.action, g.count, g.Critical, g.High, g.exploited ? { text: g.exploited, bold: true, color: C.crit } : 0, g.lowConfidence || 0, g.maxFixed || '-', (g.cves || []).join(', ') + ((g.cves || []).length < g.count ? ` (+${g.count - g.cves.length} more, see Findings)` : '')]),
  { empty: 'No findings - no remediation needed for the evaluated software.' });

  // 4. Findings summary
  H1(`Findings summary (${d.findings.length})`);
  pdf.para('Every finding of the latest successful scan, ordered by priority and severity. Click an advisory ID to open it. Full details for each finding follow in the next section.', { color: C.muted });
  pdf.table([{ title: '#', w: 0.04, align: 'right' }, { title: 'Priority', w: 0.1 }, { title: 'Severity', w: 0.075 }, { title: 'CVSS', w: 0.05, align: 'right' }, { title: 'CVE / advisory', w: 0.13 },
    { title: 'KEV', w: 0.065 }, { title: 'Component', w: 0.15 }, { title: 'Installed', w: 0.09 }, { title: 'Fixed in / KB', w: 0.115 }, { title: 'Conf.', w: 0.06 }, { title: 'Review', w: 0.08 }],
  d.findings.map((f, i) => [i + 1, f.priority, sevCell(f.severity), score(f.cvss), { text: f.cve, link: firstRef(f), color: C.pri }, f.malicious ? { text: 'MALICIOUS', bold: true, color: C.crit } : f.exploited ? { text: 'KEV', bold: true, color: C.crit } : '',
    f.component, f.installedVersion, [f.fixedVersion, f.kb].filter(Boolean).join('\n'), f.confidence, f.review?.status || 'Open']), { size: 7.1, empty: 'No findings in the latest successful scan.' });

  // 5. Finding details
  if (d.findings.length) {
    H1('Finding details');
    const KNOWN = new Set(['cve', 'title', 'description', 'component', 'installedVersion', 'fixedVersion', 'kb', 'fixAction', 'basis', 'detectedBy', 'sources', 'evidence', 'priority', 'confidence', 'severity', 'cvss',
      'scoreSource', 'allScores', 'cwe', 'nvdStatus', 'kev', 'epss', 'exploited', 'msrcExploited', 'malicious', 'references', 'review', 'assetId', 'assetName', 'scannedAt', 'fixKey', 'vendorSeverity', 'vendorCvss']);
    d.findings.forEach((f, i) => {
      pdf.ensure(90);
      const [fg, bg] = SEV_COLOR[f.severity] || [C.muted, '#F1F4F8'];
      pdf.rect(pdf.M, pdf.y, pdf.cw, 20, bg);
      pdf.rect(pdf.M, pdf.y, 3, 20, fg);
      const head = `${i + 1}. ${f.cve}`;
      pdf.text(pdf.M + 9, pdf.y + 13.5, head, 9.5, true, C.navy);
      const ref = firstRef(f);
      if (ref) pdf.link(pdf.M + 9, pdf.y + 3, pdf.width(head, 9.5, true), 14, ref);
      const right = `${f.severity || 'Unknown'}${has(f.cvss) ? ` ${score(f.cvss)}` : ''}  |  ${f.priority || ''}  |  ${f.confidence || ''} confidence`;
      pdf.text(pdf.W - pdf.M - 8 - pdf.width(right, 8, true), pdf.y + 13.5, right, 8, true, fg);
      pdf.y += 22;
      const scores = (f.allScores || []).map((x) => `${x.score} by ${x.source || 'unknown'} (CVSS ${x.version}${x.type ? `, ${x.type}` : ''})${x.vector ? ` ${x.vector}` : ''}`).join('\n');
      const extra = Object.entries(f).filter(([k, v]) => !KNOWN.has(k) && has(v) && !(Array.isArray(v) && !v.length) && !(typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length));
      pdf.kv([
        ['Title', val(f.title)], f.description && f.description !== f.title ? ['Description', f.description] : null,
        ['Component', `${val(f.component)}  (installed ${val(f.installedVersion)})`], ['Fixed in', [f.fixedVersion, f.kb].filter(Boolean).join('  /  ') || '-'],
        ['Recommended action', { text: val(f.fixAction), bold: true }], ['How it was detected', val(f.basis)],
        ['Detected by / sources', `${val(f.detectedBy)}  -  ${(f.sources || []).join(', ') || '-'}`], f.evidence ? ['Evidence note', f.evidence] : null,
        ['Score', `${has(f.cvss) ? score(f.cvss) : 'n/a'}${f.scoreSource ? ` (${f.scoreSource})` : ''}`], scores ? ['All scores', scores] : null,
        has(f.vendorSeverity) || has(f.vendorCvss) ? ['Vendor rating', `${val(f.vendorSeverity, '')} ${has(f.vendorCvss) ? `CVSS ${f.vendorCvss}` : ''}`.trim()] : null,
        (f.cwe || []).length ? ['Weakness (CWE)', f.cwe.join(', ')] : null, ['NVD status', val(f.nvdStatus)],
        ['Known exploited', kevText(f) ? { text: kevText(f), bold: true, color: C.crit } : 'Not listed (absence is not proof of safety)'],
        f.kev?.requiredAction ? ['KEV required action', f.kev.requiredAction] : null, ['EPSS', epssText(f) || 'n/a'],
        ['Review', `${f.review?.status || 'Open'}${f.review?.updatedAt ? ` (updated ${fmtDate(f.review.updatedAt)})` : ''}${f.review?.note ? ` - ${f.review.note}` : ''}`],
        ...extra.map(([k, v]) => [titleCase(k), Array.isArray(v) ? v.map(scalar).join(', ') : scalar(v)]),
        ...(f.references || []).map((r, j) => [j ? '' : 'References', /^https?:\/\//.test(r) ? { text: r, link: r, color: C.pri } : r]),
      ], { labelW: 0.22, size: 7.6, after: 12 });
    });
  }

  // 6. Configuration
  H1('Security configuration checks');
  pdf.para('FAIL = confirmed misconfiguration. REVIEW = could not be decided automatically (for example an OS default or third-party antivirus) - check manually. PASS = compliant.', { color: C.muted });
  const checks = (s.checks || []).slice().sort((x, y) => ({ fail: 0, review: 1, pass: 2 }[x.state] ?? 3) - ({ fail: 0, review: 1, pass: 2 }[y.state] ?? 3));
  pdf.table([{ title: 'Result', w: 0.08 }, { title: 'Severity', w: 0.08 }, { title: 'Check', w: 0.22 }, { title: 'Detail', w: 0.32 }, { title: 'Advice', w: 0.3 }],
    checks.map((x) => [stateCell(x.state), x.severity ? sevCell(x.severity) : '', `${val(x.title)}${x.id ? `\n${x.id}` : ''}`, val(x.detail, ''), val(x.advice, '')]), { empty: 'No configuration checks were collected.' });

  // 7. Coverage
  H1('Software coverage');
  pdf.para('Assessed = evaluated, evaluated via parent product, covered by parent, partial or source conflict. Assessment uses only downloaded NVD and CVE List records; installed versions are compared exactly as collected. "Assessed" is not proof of safety.', { color: C.muted });
  pdf.kv([
    ['Programs assessed', `${pct(d.sw.assessedPercent ?? 0)} (${val(d.sw.assessedSoftware, 0)} of ${items.length}) - target 80%`],
    ['Identified', `${val(d.sw.identifiedSoftware, 0)} (${val(d.sw.autoIdentified, 0)} automatically)`],
    ['Undecided advisories', (d.sw.skippedRanges || []).length], ['Applicability reviews', (d.sw.reviewRows || []).length],
    ['Source conflicts / resolved', `${(d.sw.conflictRows || []).length} / ${(d.sw.resolvedRows || []).length}`], ['Other-release records set aside', val(d.sw.otherRelease, 0)],
    ['CVE List data', d.sw.cveListAvailable ? 'Loaded' : 'Not loaded'],
    ['Packages', `${val(d.pk.osPackages, 0)} OS packages; ${val(d.pk.npmPackages, 0)} npm dependency entries; npm advisory data ${d.pk.npmFeedAvailable === true ? 'present' : d.pk.npmFeedAvailable === false ? 'missing' : 'unknown'}`],
  ]);
  const by = d.sw.byCategory || {};
  if (Object.keys(by).length) {
    pdf.h2('Programs by assessment result');
    pdf.table([{ title: 'Assessment', w: 0.7 }, { title: 'Programs', w: 0.3, align: 'right' }], Object.entries(by).sort((x, y) => y[1] - x[1]).map(([k, v]) => [catLabel(k), v]));
  }
  pdf.h2(`Installed programs (${items.length})`);
  pdf.table([{ title: 'Program', w: 0.17 }, { title: 'Installed', w: 0.08 }, { title: 'Publisher', w: 0.1 }, { title: 'Identified as', w: 0.12 }, { title: 'Assessment', w: 0.1 },
    { title: 'Dec.', w: 0.045, align: 'right' }, { title: 'Und.', w: 0.045, align: 'right' }, { title: 'Rev.', w: 0.045, align: 'right' }, { title: 'Reason and evidence', w: 0.295 }],
  items.map((x) => [x.name, x.installedVersion, x.publisher, x.identity?.recognized ? `${x.identity.label}${x.identity.auto ? ' (auto)' : x.identity.userAdded ? ' (added)' : ''}` : 'not identified',
    catLabel(x.category || x.status), val(x.comparedAdvisories, 0), val(x.skippedRanges, 0), val(x.reviewCount, 0),
    [x.reason, x.eol?.ended ? `End of support: ${x.eol.label || ''}${x.eol.date ? ` (${x.eol.date})` : ''}` : '', x.evidenceSummary ? `Executable versions: ${x.evidenceSummary}` : '', x.installLocation ? `Install folder: ${x.installLocation}` : ''].filter(Boolean).join('\n')]),
  { size: 7, empty: 'No installed programs were assessed (for example a Linux server, which is assessed by OS packages).' });

  // 8. Undecided / reviews / conflicts / EOL
  H1('Advisories needing attention');
  pdf.h2(`Undecided advisories (${(d.sw.skippedRanges || []).length})`);
  pdf.para('Missing inventory evidence: run a full scan or configure the host fact. Missing advisory data: the publisher did not state a usable version. Evaluator not implemented: the record uses a format this scanner cannot evaluate.', { color: C.muted, size: 8 });
  pdf.table([{ title: 'Program', w: 0.17 }, { title: 'CVE', w: 0.12 }, { title: 'Sources', w: 0.09 }, { title: 'Gap', w: 0.12 }, { title: 'Record', w: 0.2 }, { title: 'Reason', w: 0.3 }],
    (d.sw.skippedRanges || []).map((x) => [x.program, { text: x.cve, link: advisoryLink(x.cve), color: C.pri }, x.source || 'NVD', GAP_LABEL[x.gap] || val(x.gap, ''), val(x.criteria, ''), val(x.reason, '')]),
    { size: 7, empty: 'No undecided advisories.' });
  pdf.h2(`Applicability reviews (${(d.sw.reviewRows || []).length})`);
  pdf.table([{ title: 'Program', w: 0.22 }, { title: 'Installed', w: 0.1 }, { title: 'CVE', w: 0.14 }, { title: 'Source', w: 0.08 }, { title: 'Condition to verify', w: 0.46 }],
    (d.sw.reviewRows || []).map((x) => [x.program, val(x.installedVersion, ''), { text: x.cve, link: advisoryLink(x.cve), color: C.pri }, x.source, x.reason]), { size: 7, empty: 'No findings need an applicability review.' });
  pdf.h2(`Source conflicts (${(d.sw.conflictRows || []).length})`);
  pdf.table([{ title: 'Program', w: 0.25 }, { title: 'CVE', w: 0.15 }, { title: 'Detail', w: 0.6 }],
    (d.sw.conflictRows || []).map((x) => [x.program, { text: x.cve, link: advisoryLink(x.cve), color: C.pri }, x.detail]), { size: 7, empty: 'No open source conflicts.' });
  pdf.h2(`Resolved source conflicts (${(d.sw.resolvedRows || []).length})`);
  pdf.para('Rule: if any source (NVD, the CVE List or Microsoft security update data) lists the installed version as affected, it is counted as a vulnerability and appears in Findings and Remediation.', { color: C.muted, size: 8 });
  pdf.table([{ title: 'Program', w: 0.2 }, { title: 'Installed', w: 0.1 }, { title: 'CVE', w: 0.13 }, { title: 'Decision', w: 0.14 }, { title: 'Why', w: 0.43 }],
    (d.sw.resolvedRows || []).map((x) => [x.program, val(x.installedVersion, ''), { text: x.cve, link: advisoryLink(x.cve), color: C.pri }, x.decision, x.detail]), { size: 7, empty: 'No source conflicts.' });
  pdf.h2(`End of support (${(d.sw.eolRows || []).length})`);
  pdf.para('From endoflife.date. These no longer receive security updates; "no findings" for them does not mean safe.', { color: C.muted, size: 8 });
  pdf.table([{ title: 'Program', w: 0.32 }, { title: 'Installed', w: 0.14 }, { title: 'Release', w: 0.2 }, { title: 'Support ended', w: 0.14 }, { title: 'Latest of that line', w: 0.2 }],
    (d.sw.eolRows || []).map((x) => [x.program, x.installedVersion, x.release, x.date || 'yes', val(x.latest, '')]), { empty: 'No installed program is known to be past end of support.' });

  // 9. Inventory
  H1('Collected inventory');
  const generic = (title, list, preferred, empty) => {
    pdf.h2(`${title} (${(list || []).length})`);
    const cols = columnsOf(list, preferred);
    const show = cols.slice(0, 7), rest = cols.slice(7);
    const heads = [...show.map((k) => ({ title: titleCase(k), w: 1 })), ...(rest.length ? [{ title: 'Other details', w: 1.6 }] : [])];
    if (!cols.length) { pdf.table([{ title: 'Details', w: 1 }], [], { empty }); return; }
    pdf.table(heads, (list || []).map((r) => [...show.map((k) => scalar(r?.[k])), ...(rest.length ? [rest.filter((k) => has(r?.[k])).map((k) => `${titleCase(k)}: ${scalar(r[k])}`).join('\n')] : [])]), { size: 7, empty });
  };
  generic('Listening ports', d.inv.ports, ['port', 'protocol', 'address', 'process'], 'No listening ports were collected.');
  generic('SQL Server instances', d.inv.sqlInstances, ['name', 'version', 'edition'], 'No SQL Server instances.');
  generic('Installed software', d.inv.software, ['name', 'version', 'publisher'], 'No installed software list (Linux servers are inventoried by OS packages).');
  generic('Installed updates', d.inv.hotfixes, ['id', 'installedOn'], 'No installed updates were collected.');
  if (d.packages) generic('OS packages', d.packages, ['name', 'version', 'source', 'sourceVersion'], 'No OS packages.');
  else if (d.inv.packageCount) pdf.callout(`${d.inv.packageCount} OS packages were collected, but the detailed package list is not stored for this scan.`, 'info');
  generic('npm lockfile collection', d.pk.lockfiles, ['app', 'status', 'packages', 'error'], 'No lockfile diagnostics in this scan.');

  historySection(pdf, d, H1);

  // 11. Notes
  H1('Scanner notes and limitations');
  if ((s.notes || []).length) pdf.bullets(s.notes); else pdf.para('No notes were recorded for this scan.', { color: C.muted });
  pdf.bullets([
    'Version and configuration matching only - no exploit testing and no automatic patching.',
    'Third-party software is assessed only when it can be identified (see Software coverage). Linux packages: Debian/Ubuntu via OSV; npm needs lockfile v2/v3.',
    `Vulnerability data snapshot: ${val(s.feedSnapshot)}${meta.feed ? ` (current snapshot published ${fmtDate(meta.feed.publishedAt)}, origin ${val(meta.feed.origin)})` : ''}.`,
    'Credentials, usernames, key paths and API tokens are never included in this report.',
  ], { color: C.muted });
}

function historySection(pdf, d, H1) {
  H1('Scan history and changes');
  pdf.table([{ title: 'Checked', w: 0.12 }, { title: 'Type', w: 0.1 }, { title: 'Status', w: 0.08 }, { title: 'Dur. (s)', w: 0.06, align: 'right' }, { title: 'Total', w: 0.06, align: 'right' },
    { title: 'Crit.', w: 0.05, align: 'right' }, { title: 'High', w: 0.05, align: 'right' }, { title: 'KEV', w: 0.05, align: 'right' }, { title: 'Change vs previous', w: 0.15 }, { title: 'Error', w: 0.28 }],
  d.history.map((h) => [fmtDate(h.startedAt), h.mode === 'reverify' ? 'Re-verify' : 'Full scan', statusCell(h.status), val(h.durationSec, ''), val(h.summary?.total, ''), val(h.summary?.Critical, ''), val(h.summary?.High, ''), val(h.summary?.exploited, ''),
    h.comparison ? `+${h.comparison.new} / -${h.comparison.noLongerDetected}${h.comparison.newlyExploited?.length ? `, ${h.comparison.newlyExploited.length} newly exploited` : ''}` : 'baseline', val(h.error, '')]),
  { size: 7, empty: 'No scans yet.' });
  if (!d.s) return;
  const ch = d.changes;
  if (!ch) { pdf.para('First successful scan - no previous scan to compare with.', { color: C.muted }); return; }
  if (!ch.available) { pdf.para(`The previous scan (${fmtDate(ch.baselineAt)}) is no longer stored, so the individual changes cannot be listed. Totals: ${d.s.comparison.new} new, ${d.s.comparison.noLongerDetected} no longer detected.`, { color: C.muted }); return; }
  const split = (k) => { const i = k.indexOf('|'); return [k.slice(0, i), k.slice(i + 1)]; };
  pdf.h2(`Added since ${fmtDate(ch.baselineAt)} (${ch.added.length})`);
  pdf.table([{ title: 'CVE / advisory', w: 0.25 }, { title: 'Component', w: 0.75 }], ch.added.map((k) => { const [id, comp] = split(k); return [{ text: id, link: advisoryLink(id), color: C.pri }, comp]; }), { size: 7, empty: 'Nothing new.' });
  pdf.h2(`No longer detected (${ch.removed.length})`);
  pdf.table([{ title: 'CVE / advisory', w: 0.25 }, { title: 'Component', w: 0.75 }], ch.removed.map((k) => { const [id, comp] = split(k); return [{ text: id, link: advisoryLink(id), color: C.pri }, comp]; }), { size: 7, empty: 'Nothing removed.' });
  const nx = d.s.comparison?.newlyExploited || [];
  if (nx.length) {
    pdf.h2(`Newly known-exploited (${nx.length})`);
    pdf.table([{ title: 'CVE / advisory', w: 0.25 }, { title: 'Component', w: 0.75 }], nx.map((k) => { const [id, comp] = split(k); return [{ text: id, link: advisoryLink(id), color: C.crit, bold: true }, comp]; }), { size: 7 });
  }
}

function portfolioSection(pdf, list) {
  pdf.setHeader('All Servers - Vulnerability Assessment', 'Portfolio summary');
  pdf.addPage();
  pdf.h1('Portfolio summary', { level: 0 });
  const tot = list.reduce((t, d) => { const c = cnt(d); for (const k of Object.keys(c)) t[k] = (t[k] || 0) + c[k]; return t; }, {});
  const scanned = list.filter((d) => d.s).length, failed = list.filter((d) => d.latest && d.latest.status !== 'ok').length;
  pdf.kpis([
    { label: 'Servers in report', value: list.length, color: C.navy }, { label: 'With a successful scan', value: scanned, color: C.low }, { label: 'Last attempt failed', value: failed, color: failed ? C.crit : C.muted },
    { label: 'Total findings', value: tot.total || 0, color: C.navy }, { label: 'Known exploited', value: tot.exploited || 0, color: C.crit },
    { label: 'Critical', value: tot.Critical || 0, color: C.crit }, { label: 'High', value: tot.High || 0, color: C.high }, { label: 'Medium', value: tot.Medium || 0, color: C.med },
    { label: 'Low', value: tot.Low || 0, color: C.low }, { label: 'Low confidence (verify)', value: tot.lowConf || 0, color: C.warn },
  ]);
  pdf.h2('Servers');
  pdf.table([{ title: 'Server', w: 0.15 }, { title: 'OS', w: 0.12 }, { title: 'Last successful scan', w: 0.11 }, { title: 'Last attempt', w: 0.08 }, { title: 'Total', w: 0.055, align: 'right' },
    { title: 'Crit.', w: 0.05, align: 'right' }, { title: 'High', w: 0.05, align: 'right' }, { title: 'Med.', w: 0.05, align: 'right' }, { title: 'Low', w: 0.045, align: 'right' }, { title: 'KEV', w: 0.045, align: 'right' },
    { title: 'Cfg fail', w: 0.055, align: 'right' }, { title: 'Assessed', w: 0.075, align: 'right' }, { title: 'EOL', w: 0.045, align: 'right' }],
  list.map((d) => {
    const c = cnt(d);
    return [{ text: `${d.asset.name}\n${d.asset.host}`, bold: true, link: d.mark || null }, osText(d.asset, d.s), d.s ? fmtDate(d.s.startedAt) : 'never', statusCell(d.latest?.status),
      d.s ? c.total : '-', d.s ? { text: c.Critical, bold: !!c.Critical, color: c.Critical ? C.crit : C.ink } : '-', d.s ? c.High : '-', d.s ? c.Medium : '-', d.s ? c.Low : '-',
      d.s ? { text: c.exploited, bold: !!c.exploited, color: c.exploited ? C.crit : C.ink } : '-', d.s ? val(d.s.summary?.configFail, 0) : '-', d.s ? pct(d.sw.assessedPercent ?? 0) : '-', d.s ? (d.sw.eolRows || []).length : '-'];
  }), { size: 7 });
  const problems = list.filter((d) => !d.s || (d.latest && d.latest.status !== 'ok'));
  if (problems.length) {
    pdf.h2('Servers needing attention (scan problems)');
    pdf.table([{ title: 'Server', w: 0.2 }, { title: 'Last attempt', w: 0.15 }, { title: 'Status', w: 0.1 }, { title: 'Error / note', w: 0.55 }],
      problems.map((d) => [d.asset.name, fmtDate(d.latest?.startedAt), statusCell(d.latest?.status), d.latest?.error || (d.s ? '' : 'No successful scan yet')]), { size: 7 });
  }
  // consolidated remediation
  const acts = new Map();
  for (const d of list) for (const g of d.s?.coverage?.remediation || []) {
    const key = String(g.key || '').startsWith('windows-cu') ? 'Install the latest Windows cumulative update' : g.action;
    const x = acts.get(key) || { action: key, servers: new Set(), count: 0, Critical: 0, High: 0, exploited: 0 };
    x.servers.add(d.asset.name); x.count += g.count || 0; x.Critical += g.Critical || 0; x.High += g.High || 0; x.exploited += g.exploited || 0;
    acts.set(key, x);
  }
  const all = [...acts.values()].sort((a, b) => b.exploited - a.exploited || b.Critical - a.Critical || b.count - a.count);
  pdf.h2(`Consolidated remediation plan (${all.length} actions)`);
  pdf.table([{ title: '#', w: 0.04, align: 'right' }, { title: 'Fix action', w: 0.42 }, { title: 'Servers', w: 0.26 }, { title: 'Resolves', w: 0.075, align: 'right' }, { title: 'Crit.', w: 0.06, align: 'right' },
    { title: 'High', w: 0.06, align: 'right' }, { title: 'KEV', w: 0.06, align: 'right' }],
  all.map((x, i) => [i + 1, x.action, [...x.servers].join(', '), x.count, x.Critical, x.High, x.exploited ? { text: x.exploited, bold: true, color: C.crit } : 0]), { size: 7, empty: 'No findings on any server.' });
  const kev = list.flatMap((d) => d.findings.filter((f) => f.exploited || f.malicious).map((f) => ({ d, f })));
  pdf.h2(`Known-exploited findings across all servers (${kev.length})`);
  pdf.table([{ title: 'Server', w: 0.14 }, { title: 'CVE / advisory', w: 0.14 }, { title: 'Severity', w: 0.08 }, { title: 'Component', w: 0.22 }, { title: 'Installed', w: 0.1 }, { title: 'Recommended action', w: 0.32 }],
    kev.map(({ d, f }) => [d.asset.name, { text: f.cve, link: firstRef(f), color: C.crit, bold: true }, sevCell(f.severity), f.component, f.installedVersion, f.fixAction]), { size: 7, empty: 'No known-exploited findings.' });
}

function meta() {
  const m = snap.manifest();
  return { reportId: crypto.randomBytes(4).toString('hex').toUpperCase(), generatedAt: new Date(), feed: m ? { file: m.file, publishedAt: m.publishedAt, origin: m.origin } : null };
}

function detailsRows(mt, scope, list) {
  return [
    ['Report ID', mt.reportId], ['Generated', fmtDate(mt.generatedAt)], ['Scope', scope],
    ['Servers', list.length <= 12 ? list.map((d) => d.asset.name).join(', ') : `${list.length} servers (see Portfolio summary)`],
    ['Vulnerability data', mt.feed ? `${mt.feed.file} - published ${fmtDate(mt.feed.publishedAt)} (${val(mt.feed.origin)})` : 'No snapshot published'],
    ['Data used', 'Latest successful scan of each server, scan history and review status'], ['Generated by', `VAPT Console${pkgVersion ? ` ${pkgVersion}` : ''}`],
  ];
}

/** Small summary of one server kept for the portfolio and the export summary after its details are written. */
function lite(d) {
  return {
    asset: d.asset, latest: d.latest, counts: sevCounts(d.findings), mark: null,
    findings: d.findings.filter((f) => f.exploited || f.malicious),
    s: d.s ? { startedAt: d.s.startedAt, summary: d.s.summary, coverage: { remediation: d.s.coverage?.remediation || [] }, inventory: { os: d.s.inventory?.os } } : null,
    sw: { assessedPercent: d.sw.assessedPercent, eolRows: d.sw.eolRows || [] },
  };
}

function serverPdf(d, mt, file) {
  const pdf = new Pdf({ title: `Vulnerability Assessment - ${d.asset.name}`, subject: `Server ${d.asset.host}`, author: 'VAPT Console', footer: `VAPT Console  |  ${d.asset.name}  |  Confidential - internal use only  |  Report ${mt.reportId}` }, file);
  try {
    coverPage(pdf, { title: 'Vulnerability Assessment Report', subtitle: `${d.asset.name}  -  ${d.asset.host}`, details: detailsRows(mt, 'Single server', [d]), counts: sevCounts(d.findings), meta: mt });
    serverSection(pdf, d, { standalone: true, meta: mt });
    return pdf.finish();
  } catch (e) { pdf.abort(); throw e; }
}

/** All-servers PDF written while the servers are processed one by one. */
class CombinedPdf {
  constructor(mt, scope, count, file) {
    this.mt = mt; this.scope = scope; this.lites = [];
    this.pdf = new Pdf({ title: 'Vulnerability Assessment - All servers', subject: `${count} servers`, author: 'VAPT Console', footer: `VAPT Console  |  All servers  |  Confidential - internal use only  |  Report ${mt.reportId}` }, file);
    this.pdf.setHeader('All Servers - Vulnerability Assessment', 'Contents');
    this.toc = [];
    for (let i = 0; i < Math.max(1, Math.ceil((count + 2) / 40)); i++) this.toc.push(this.pdf.addPage({ reserved: true }));
  }
  addServer(d, li) {
    serverSection(this.pdf, d, { standalone: false, meta: this.mt });
    const m = this.pdf.marks.filter((x) => x.level === 0).pop();
    li.mark = { page: m.page, y: m.y };
    this.lites.push(li);
  }
  finish() {
    const pdf = this.pdf, list = this.lites;
    try {
      const tot = list.reduce((t, d) => { for (const k of Object.keys(d.counts)) t[k] = (t[k] || 0) + d.counts[k]; return t; }, { total: 0, Critical: 0, High: 0, Medium: 0, exploited: 0 });
      // cover + portfolio are written last (they need every server's totals) and moved to the front
      const start = pdf.pages.length;
      coverPage(pdf, { title: 'Vulnerability Assessment Report', subtitle: `${this.scope}  -  ${list.length} server(s)`, details: detailsRows(this.mt, this.scope, list), counts: tot, meta: this.mt });
      const portStart = pdf.pages.length;
      portfolioSection(pdf, list);
      const portfolioMark = { page: pdf.pages[portStart], y: pdf.top };
      const end = pdf.pages.length;
      pdf.movePages(portStart, end, this.toc.length);        // [toc][portfolio][servers][cover]
      pdf.movePages(end - (portStart - start), end, 0);        // [cover][toc][portfolio][servers]
      const index = new Map(pdf.pages.map((p, i) => [p, i]));
      const entries = [['Portfolio summary', portfolioMark], ...list.map((d) => [`${d.asset.name}  (${d.asset.host})`, d.mark])];
      let e = 0;
      this.toc.forEach((pg, pi) => {
        pdf.onPage(pg, () => {
          if (pi === 0) { pdf.h1('Contents', { mark: false }); pdf.y += 2; }
          while (e < entries.length && pdf.y + 16 <= pdf.bottom) {
            const [label, target] = entries[e];
            const num = String(index.get(target.page) + 1);
            const y = pdf.y + 11;
            pdf.text(pdf.M + (e ? 12 : 0), y, label, 9.5, !e, e ? C.ink : C.navy);
            const nw = pdf.width(num, 9.5, true);
            pdf.text(pdf.W - pdf.M - nw, y, num, 9.5, true, C.pri);
            const lw = pdf.width(label, 9.5, !e) + (e ? 12 : 0);
            pdf.line(pdf.M + lw + 6, y, pdf.W - pdf.M - nw - 6, y, C.grid, 0.5);
            pdf.link(pdf.M, pdf.y, pdf.cw, 15, target);
            pdf.y += 16; e++;
          }
        });
      });
      return pdf.finish();
    } catch (err) { pdf.abort(); throw err; }
  }
  abort() { this.pdf.abort(); }
}

// ---------------------------------------------------------------- temp files
const TMP = path.join(paths.data, 'report-temp');
function tempDir() {
  fs.mkdirSync(TMP, { recursive: true });
  // remove leftovers older than 2 hours (for example after a restart during an export)
  for (const n of fs.readdirSync(TMP)) {
    const f = path.join(TMP, n);
    try { if (Date.now() - fs.statSync(f).mtimeMs > 2 * 3600e3) fs.rmSync(f, { recursive: true, force: true }); } catch { /* in use */ }
  }
  const dir = path.join(TMP, `${Date.now()}-${crypto.randomBytes(4).toString('hex')}`);
  fs.mkdirSync(dir);
  return dir;
}

// ---------------------------------------------------------------- entry point
function selectAssets(assets) {
  let selected;
  if (assets === 'all') selected = store.assets.list();
  else {
    const ids = [...new Set(String(assets).split(',').map((x) => x.trim()).filter(Boolean))];
    if (!ids.length) throw new Error('Select at least one server');
    if (ids.some((x) => !/^[A-Za-z0-9_-]{1,64}$/.test(x))) throw new Error('Invalid server id');
    selected = ids.map((id) => { const a = store.assets.get(id); if (!a) throw new Error(`Server not found: ${id}`); return a; });
  }
  if (!selected.length) throw new Error('No servers to report on - add servers on the Assets page first');
  if (selected.length > MAX_SERVERS) throw new Error(`Too many servers for one export (max ${MAX_SERVERS})`);
  return selected;
}

/**
 * Builds the export into a file. Servers are processed one at a time (each server's data is released before
 * the next is loaded); PDFs and the ZIP are written to disk as they are produced.
 * @returns {Promise<{ file, dir, type, filename, servers, format }>}  file is inside dir (a temp folder the caller deletes)
 */
async function exportReport({ assets = 'all', format = 'pdf', progress = () => {} } = {}) {
  if (!['pdf', 'csv', 'both'].includes(format)) throw new Error('Format must be pdf, csv or both');
  const selected = selectAssets(assets);
  const mt = meta();
  const when = stamp(mt.generatedAt);
  const dir = tempDir();
  try {
    if (selected.length === 1 && format === 'pdf') {
      const d = gather(selected[0]);
      const file = path.join(dir, 'report.pdf');
      serverPdf(d, mt, file);
      return { file, dir, type: 'application/pdf', filename: `${safeName(d.asset.name, 'server').replace(/\s+/g, '_')}-Vulnerability-Report-${when}.pdf`, servers: 1, format };
    }

    const zipFile = path.join(dir, 'report.zip');
    const zip = new ZipWriter(zipFile);
    const root = `VC-Vulnerability-Report-${when}`;
    const scope = assets === 'all' ? 'All servers' : selected.length === 1 ? 'Single server' : 'Selected servers';
    const wantPdf = format !== 'csv', wantCsv = format !== 'pdf', multi = selected.length > 1;
    const failures = [];
    const used = new Set();
    const folderOf = (a) => {
      let f = safeName(a.name, 'server'), i = 2;
      while (used.has(f.toLowerCase())) f = `${safeName(a.name, 'server')}_${i++}`;
      used.add(f.toLowerCase());
      return f;
    };
    let combined = null;
    if (multi && wantPdf) combined = new CombinedPdf(mt, scope, selected.length, path.join(dir, 'combined.pdf'));
    const allCsv = new Map(); // dataset name -> temp file (all servers)
    const lites = [];
    try {
      let n = 0;
      for (const asset of selected) {
        progress(`Server ${++n} of ${selected.length}: ${asset.name}`);
        let d = gather(asset);
        const folder = multi ? `${root}/Servers/${folderOf(asset)}` : root;
        const base = safeName(asset.name, 'server');
        if (wantPdf) {
          const f = path.join(dir, `server-${n}.pdf`);
          try { serverPdf(d, mt, f); await zip.addFile(`${folder}/${base}-Report.pdf`, f); }
          catch (e) { failures.push(`${asset.name} PDF: ${e.message}`); }
          finally { fs.rmSync(f, { force: true }); }
        }
        if (wantCsv) {
          for (const [name, data] of Object.entries(datasets([d]))) {
            zip.addBuffer(`${folder}/CSV/${name}.csv`, toCsv(data));
            if (multi) {
              const f = allCsv.get(name) || path.join(dir, `all-${name}.csv`);
              if (!allCsv.has(name)) { allCsv.set(name, f); fs.writeFileSync(f, toCsv([data[0], []])); }
              if (data[1].length) fs.appendFileSync(f, toCsv([null, data[1]]));
            }
          }
        }
        const li = lite(d);
        if (combined) {
          try { combined.addServer(d, li); } catch (e) { failures.push(`Combined PDF (${asset.name}): ${e.message}`); }
        }
        lites.push(li);
        d = null; // release this server's data before the next one
      }
      if (combined) {
        progress('Finishing the all-servers PDF');
        try {
          combined.finish();
          await zip.addFile(`${root}/All_Servers_Complete_Report.pdf`, path.join(dir, 'combined.pdf'));
        } catch (e) { failures.push(`Combined PDF: ${e.message}`); }
        fs.rmSync(path.join(dir, 'combined.pdf'), { force: true });
      }
      for (const [name, f] of allCsv) { await zip.addFile(`${root}/All_Servers_CSV/${name}.csv`, f); fs.rmSync(f, { force: true }); }

      const lines = [
        'VAPT Console - report export', '='.repeat(44), '',
        `Report ID      : ${mt.reportId}`, `Generated      : ${fmtDate(mt.generatedAt)}`, `Scope          : ${scope}`, `Format         : ${format.toUpperCase()}`,
        `Servers        : ${lites.length}`, `Vulnerability data: ${mt.feed ? `${mt.feed.file} (published ${fmtDate(mt.feed.publishedAt)})` : 'no snapshot published'}`, '',
        'Contents', '--------',
        ...(multi && wantPdf ? ['All_Servers_Complete_Report.pdf   every server\'s complete details in one PDF (contents page and bookmarks)'] : []),
        ...(multi && wantCsv ? ['All_Servers_CSV\\                  every dataset for all servers (first column = Server)'] : []),
        ...(multi ? ['Servers\\<server>\\                 one folder per server: detailed PDF and/or CSV datasets'] : []),
        ...(wantCsv ? ['', 'CSV datasets (open in Excel; UTF-8):', ...DATASETS.map(([nm, t]) => `  ${nm}.csv  - ${t}`)] : []),
        '', 'Servers', '-------',
        ...lites.map((d) => {
          const c = d.counts;
          return `${d.asset.name} (${d.asset.host}): ${d.s ? `last successful scan ${fmtDate(d.s.startedAt)}, ${c.total} findings (${c.Critical} critical, ${c.High} high, ${c.exploited} known exploited)` : 'NO successful scan - no findings available'}`
            + `${d.latest && d.latest.status !== 'ok' ? `; last attempt ${d.latest.status}: ${d.latest.error || ''}` : ''}`;
        }),
        ...(failures.length ? ['', 'Problems while generating', '-------------------------', ...failures] : []),
        '', 'Notes', '-----',
        'Findings are version and configuration matches against public vulnerability data processed locally. They are not exploit-validated.',
        'Zero findings does not prove a server is secure. Credentials, usernames, key paths and API tokens are never included.',
        'Contains internal server details - share according to policy.', '',
      ];
      zip.addBuffer(`${root}/Export_Summary.txt`, `\ufeff${lines.join('\r\n')}`);
      zip.finish();
    } catch (e) { zip.abort(); if (combined) combined.abort(); throw e; }
    const label = selected.length === 1 ? safeName(selected[0].name, 'server').replace(/\s+/g, '_') : assets === 'all' ? 'All-Servers' : `${selected.length}-Servers`;
    return { file: zipFile, dir, type: 'application/zip', filename: `${label}-Vulnerability-Report-${format.toUpperCase()}-${when}.zip`, servers: selected.length, format };
  } catch (e) {
    fs.rmSync(dir, { recursive: true, force: true });
    throw e;
  }
}

/**
 * Runs exportReport in a separate Node.js process with a 4 GB heap limit (like the feed updater), so a large
 * report can never run the console itself out of memory. Resolves with the finished file (caller streams and deletes it).
 * At most 2 exports at the same time; each is stopped after 30 minutes.
 */
let running = 0;
const MAX_PARALLEL = 2, MAX_MS = 30 * 60 * 1000, HEAP_MB = 4096;
function exportReportAsync(params) {
  if (running >= MAX_PARALLEL) return Promise.reject(Object.assign(new Error('Two reports are already being generated - try again when they finish'), { code: 429 }));
  running++;
  return new Promise((resolve, reject) => {
    let settled = false, lastStep = '';
    const child = fork(path.join(__dirname, 'report-worker.js'), [], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'], execArgv: ['--disable-warning=ExperimentalWarning', `--max-old-space-size=${HEAP_MB}`] });
    let stderr = '';
    child.stderr.on('data', (b) => { stderr = (stderr + b.toString()).slice(-4000); });
    const finish = (fn, v) => { if (!settled) { settled = true; clearTimeout(timer); fn(v); } };
    const timer = setTimeout(() => { child.kill(); finish(reject, Object.assign(new Error(`Report generation took longer than 30 minutes and was stopped (${lastStep}). Select fewer servers or use CSV.`), { code: 500 })); }, MAX_MS);
    child.on('message', (m) => {
      if (m.type === 'progress') { lastStep = m.message; return; }
      if (m.ok) finish(resolve, m);
      else finish(reject, Object.assign(new Error(m.error), { code: m.code || 400 }));
    });
    child.on('error', (e) => finish(reject, Object.assign(new Error(`Report generation failed: ${e.message}`), { code: 500 })));
    child.on('exit', (code) => {
      running--;
      const oom = /heap out of memory|allocation failed/i.test(stderr);
      finish(reject, Object.assign(new Error(oom ? `Report generation ran out of memory (${lastStep || 'starting'}). Select fewer servers or use CSV.` : `Report generation stopped unexpectedly (exit ${code}${lastStep ? `, ${lastStep}` : ''})`), { code: 500 }));
    });
    child.send({ assets: params.assets, format: params.format });
  });
}

module.exports = { exportReport, exportReportAsync, datasets, toCsv, DATASETS, _test: { gather, serverPdf, CombinedPdf, sevCounts, lite } };
