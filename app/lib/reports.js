'use strict';
const store = require('./store');
const { open } = require('./db');

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// Prevent CSV/Excel formula injection.
const cell = (v) => `"${String(v ?? '').replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;

function csv(assetId, allowed) { // VC_V53_SCOPE: allowed = Set of asset ids the caller may see (null = all)
  const { items } = store.latestFindings({ assetId, assetIds: allowed || undefined, limit: 1000000 });
  const head = ['Server', 'Priority', 'Severity', 'CVSS', 'Score source', 'Confidence', 'CVE / Advisory', 'Component', 'Installed', 'Fixed in', 'KB', 'Known exploited (KEV/Microsoft)', 'EPSS %', 'Detected by', 'Sources', 'Evidence', 'Recommended action', 'Review status', 'Review note', 'Scanned at'];
  const rows = items.map((f) => [f.assetName, f.priority, f.severity, f.cvss, f.scoreSource, f.confidence, f.cve, f.component, f.installedVersion, f.fixedVersion, f.kb,
    f.malicious ? 'MALICIOUS PACKAGE' : f.exploited ? 'YES' : '', f.epss ? (f.epss.score * 100).toFixed(2) : '', f.detectedBy, (f.sources || []).join(' + '),
    f.basis, f.fixAction, f.review.status, f.review.note, f.scannedAt]);
  const list = (assetId ? [store.assets.get(assetId)].filter(Boolean) : store.assets.list()).filter((a) => !allowed || allowed.has(a.id));
  for (const a of list) {
    const s = store.scans.latest(a.id, true);
    for (const c of (s?.checks || []).filter((x) => x.state !== 'pass')) rows.push([a.name, c.state === 'fail' ? 'Config - fail' : 'Config - review', c.severity, '', '', '', c.id, c.title, '', '', '', '', '', 'Local check', '', c.detail, c.advice, '', '', s.startedAt]);
  }
  return '\ufeff' + [head, ...rows].map((r) => r.map(cell).join(',')).join('\r\n');
}

function htmlReport(assetId) {
  const a = store.assets.get(assetId);
  if (!a) throw new Error('Asset not found');
  const s = store.scans.latest(assetId, true);
  if (!s) throw new Error('No successful scan for this asset yet');
  const { items } = store.latestFindings({ assetId, limit: 300 });
  const m = s.summary;
  const rem = (s.coverage?.remediation || []).slice(0, 25);
  const os = s.inventory?.os || {};
  return `<!doctype html><html><head><meta charset="utf-8"><title>Vulnerability report - ${esc(a.name)}</title>
<style>body{font:13px/1.45 Segoe UI,Arial,sans-serif;color:#1b2a3d;margin:28px}h1{font-size:22px;margin:0}h2{font-size:16px;margin:24px 0 8px;border-bottom:2px solid #1f4e9c;padding-bottom:3px}
table{border-collapse:collapse;width:100%;margin:6px 0}td,th{border:1px solid #cfd8e3;padding:5px 7px;text-align:left;vertical-align:top}th{background:#eef3f9}
.k{display:inline-block;border:1px solid #cfd8e3;border-radius:6px;padding:8px 14px;margin:4px 6px 4px 0}.k b{display:block;font-size:20px}.muted{color:#5b6b80}.c{color:#a4001d;font-weight:600}
@media print{body{margin:10mm}h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body>
<h1>Vulnerability assessment - ${esc(a.name)}</h1>
<p class="muted">Host ${esc(a.host)} | ${esc(os.caption || os.PRETTY_NAME || '')} ${s.coverage?.windows?.build ? 'build ' + esc(s.coverage.windows.build) : ''} | Scanned ${esc(new Date(s.startedAt).toLocaleString())} | Feed snapshot ${esc(s.feedSnapshot)}</p>
<p class="muted">Findings are version/configuration matches against public vulnerability data processed locally. They are not exploit-validated. Low-confidence items need manual verification.</p>
<div>${[['Critical', m.Critical], ['High', m.High], ['Medium', m.Medium], ['Known exploited', m.exploited], ['Low confidence', m.confidence.Low], ['Config fails', m.configFail]].map(([k, v]) => `<span class="k"><b>${v}</b>${k}</span>`).join('')}</div>
<h2>Remediation plan (grouped by fix)</h2>
<table><tr><th>Action</th><th>Resolves</th><th>Critical</th><th>High</th><th>Exploited</th></tr>${rem.map((g) => `<tr><td>${esc(g.action)}</td><td>${g.count}</td><td>${g.Critical}</td><td>${g.High}</td><td>${g.exploited ? `<span class="c">${g.exploited}</span>` : 0}</td></tr>`).join('')}</table>
<h2>Configuration</h2>
<table><tr><th>Result</th><th>Check</th><th>Detail</th><th>Advice</th></tr>${(s.checks || []).filter((c) => c.state !== 'pass').map((c) => `<tr><td>${esc(c.state.toUpperCase())}</td><td>${esc(c.title)}</td><td>${esc(c.detail)}</td><td>${esc(c.advice)}</td></tr>`).join('') || '<tr><td colspan="4">All checks passed</td></tr>'}</table>
<h2>Findings (top ${items.length} by priority)</h2>
<table><tr><th>Priority</th><th>CVE</th><th>Severity</th><th>Conf.</th><th>Component</th><th>Installed</th><th>Fix</th><th>Review</th></tr>${items.map((f) => `<tr><td>${esc(f.priority)}</td><td>${esc(f.cve)}${f.exploited ? ' <span class="c">KEV</span>' : ''}</td><td>${esc(f.severity)} ${f.cvss ?? ''}</td><td>${esc(f.confidence)}</td><td>${esc(f.component)}</td><td>${esc(f.installedVersion)}</td><td>${esc(f.fixedVersion || '')} ${esc(f.kb || '')}</td><td>${esc(f.review.status)}</td></tr>`).join('')}</table>
<h2>Installed-program coverage</h2>
<p>Identification uses product names only; assessment uses only downloaded NVD and CVE List records. "Evaluated" is not proof of safety.</p>
<table><tr><th>Program</th><th>Version</th><th>Identified as</th><th>Assessment</th><th>Reason</th></tr>${(s.coverage?.software?.items || []).map((x) => `<tr><td>${esc(x.name)}</td><td>${esc(x.installedVersion)}</td><td>${esc(x.identity?.label || '-')}</td><td>${esc(x.category || x.status)}</td><td>${esc(x.reason)}</td></tr>`).join('')}</table>
<h2>Undecided advisory rows</h2>
<table><tr><th>Program</th><th>Source</th><th>CVE</th><th>Gap</th><th>Reason</th></tr>${(s.coverage?.software?.skippedRanges || []).slice(0, 300).map((x) => `<tr><td>${esc(x.program)}</td><td>${esc(x.source || 'NVD')}</td><td>${esc(x.cve)}</td><td>${esc(x.gap || '')}</td><td>${esc(x.reason)}</td></tr>`).join('')}</table>
<h2>Coverage and notes</h2><ul>${(s.notes || []).map((n) => `<li>${esc(n)}</li>`).join('')}</ul>
</body></html>`;
}

function metrics() {
  const lines = ['# HELP vulnscan_findings Open vulnerability findings by severity (latest successful scan)', '# TYPE vulnscan_findings gauge'];
  const ex = [], ok = [], ts = [], cf = [], nx = [];
  const lbl = (s) => String(s).replace(/[^A-Za-z0-9._-]/g, '_');
  for (const a of store.assets.list()) {
    const s = store.scans.latest(a.id);
    if (!s) continue;
    const l = `server="${lbl(a.name)}",platform="${a.os}"`;
    const okScan = s.status === 'ok' ? s : store.scans.latest(a.id, true);
    if (okScan?.summary) {
      for (const sev of ['Critical', 'High', 'Medium', 'Low']) lines.push(`vulnscan_findings{${l},severity="${sev}"} ${okScan.summary[sev] || 0}`);
      ex.push(`vulnscan_exploited_findings{${l}} ${okScan.summary.exploited || 0}`);
      nx.push(`vulnscan_newly_exploited_findings{${l}} ${okScan.comparison?.newlyExploited?.length || 0}`);
      cf.push(`vulnscan_config_failures{${l}} ${okScan.summary.configFail || 0}`);
    }
    ok.push(`vulnscan_last_scan_success{${l}} ${s.status === 'ok' ? 1 : 0}`);
    ts.push(`vulnscan_last_scan_timestamp_seconds{${l}} ${Math.floor(Date.parse(s.finishedAt || s.startedAt) / 1000)}`);
  }
  const m = require('./feeds/snapshot').manifest();
  return [...lines,
    '# TYPE vulnscan_exploited_findings gauge', ...ex,
    '# HELP vulnscan_newly_exploited_findings Findings that became known-exploited since the previous check (e.g. after a daily feed update)',
    '# TYPE vulnscan_newly_exploited_findings gauge', ...nx,
    '# TYPE vulnscan_config_failures gauge', ...cf,
    '# TYPE vulnscan_last_scan_success gauge', ...ok,
    '# TYPE vulnscan_last_scan_timestamp_seconds gauge', ...ts,
    '# TYPE vulnscan_feed_snapshot_timestamp_seconds gauge', `vulnscan_feed_snapshot_timestamp_seconds ${m ? Math.floor(Date.parse(m.publishedAt) / 1000) : 0}`,
  ].join('\n') + '\n';
}

function dashboard(allowed) { // VC_V53_SCOPE: allowed = Set of asset ids on the chosen dashboard (null = all)
  const list = store.assets.list().filter((a) => !allowed || allowed.has(a.id));
  const t = { assets: list.length, newlyExploited: 0, oldInventory: 0, scanned: 0, Critical: 0, High: 0, Medium: 0, exploited: 0, malicious: 0, lowConfidence: 0, configFail: 0, failedLastScan: 0, stale: 0 };
  const rows = [];
  const actions = new Map();
  for (const a of list) {
    const last = store.scans.latest(a.id);
    const s = store.scans.latest(a.id, true);
    if (last && last.status !== 'ok') t.failedLastScan++;
    if (!s || Date.now() - Date.parse(s.inventoryAt || s.startedAt) > 7 * 86400e3) t.stale++;
    if (s) {
      t.scanned++;
      t.newlyExploited += s.comparison?.newlyExploited?.length || 0;
      if (Date.now() - Date.parse(s.inventoryAt) > 7 * 86400e3) t.oldInventory++;
      for (const k of ['Critical', 'High', 'Medium', 'exploited', 'malicious', 'configFail']) t[k] += s.summary[k] || 0;
      t.lowConfidence += s.summary.confidence?.Low || 0;
      for (const g of s.coverage?.remediation || []) {
        const key = g.key.startsWith('windows-cu') ? 'Windows cumulative update' : g.action;
        const x = actions.get(key) || { action: key, assets: new Set(), count: 0, Critical: 0, exploited: 0 };
        x.assets.add(a.name); x.count += g.count; x.Critical += g.Critical; x.exploited += g.exploited;
        actions.set(key, x);
      }
    }
    rows.push({ id: a.id, name: a.name, os: a.os, host: a.host, mode: s?.mode || null, inventoryAt: s?.inventoryAt || null, lastStatus: last?.status || null, lastError: last?.error || null, lastAt: last?.startedAt || null, summary: s?.summary || null });
  }
  const top = [...actions.values()].map((x) => ({ ...x, assets: [...x.assets] })).sort((a, b) => b.exploited - a.exploited || b.Critical - a.Critical || b.count - a.count).slice(0, 8);
  const recentJobs = allowed
    ? open().prepare('SELECT id, status, trigger, total, done, started_at, asset_ids FROM jobs ORDER BY started_at DESC LIMIT 200').all()
      .filter((j) => { try { const ids = JSON.parse(j.asset_ids || '[]'); return Array.isArray(ids) && ids.some((x) => allowed.has(x)); } catch { return false; } })
      .slice(0, 5).map(({ asset_ids, ...j }) => j)
    : open().prepare('SELECT id, status, trigger, total, done, started_at FROM jobs ORDER BY started_at DESC LIMIT 5').all();
  return { totals: t, assets: rows, topActions: top, recentJobs };
}

module.exports = { csv, htmlReport, metrics, dashboard, esc };
