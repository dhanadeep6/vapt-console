'use strict';
/*
 * VC VAPT update 34 - dashboard "what changed" lists (VC_DAY_CHANGES_V34). Read-only.
 *   day(date)         every finding ADDED / NO LONGER DETECTED by the scans of that day, on all servers
 *                     (each scan compared with the scan before it - same numbers as the chart bar)
 *   compare(from, to) state at the END of day "from" vs state at the END of day "to", per server
 *                     (latest successful scan up to each day)
 * Days are calendar days in the server's time zone. Never returns a field named "file" (router = download).
 */
const { open } = require('./db');

const SEV_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const MAX_ROWS = 20000;
const J = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
const err = (m) => Object.assign(new Error(m), { code: 400 });
const key = (cve, comp) => `${cve}|${comp}`;
function parseDay(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(s || ''));
  if (!m) throw err('Date must be YYYY-MM-DD');
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  if (Number.isNaN(d.getTime()) || d.getDate() !== Number(m[3])) throw err('Invalid date');
  return d;
}
const nextDay = (d) => { const x = new Date(d); x.setDate(x.getDate() + 1); return x; };
const keysOf = (scanId) => open().prepare('SELECT cve, component FROM findings WHERE scan_id = ?').all(scanId);
function rowsFor(scanId, wanted) {
  const out = [];
  for (const r of open().prepare('SELECT cve, component, severity, data FROM findings WHERE scan_id = ?').all(scanId)) {
    if (!wanted.has(key(r.cve, r.component))) continue;
    const d = J(r.data, {});
    out.push({ cve: r.cve, component: r.component, severity: d.severity || r.severity || '', cvss: d.cvss ?? null, installed: d.installedVersion || '', fixed: [d.fixedVersion, d.kb].filter(Boolean).join(' / '),
      exploited: !!(d.exploited || d.malicious), title: d.title || '', action: d.fixAction || '' });
  }
  return out;
}
function diff(oldScan, newScan) {
  const o = keysOf(oldScan), n = keysOf(newScan);
  const ok = new Set(o.map((r) => key(r.cve, r.component))), nk = new Set(n.map((r) => key(r.cve, r.component)));
  const addK = new Set(n.filter((r) => !ok.has(key(r.cve, r.component))).map((r) => key(r.cve, r.component)));
  const remK = new Set(o.filter((r) => !nk.has(key(r.cve, r.component))).map((r) => key(r.cve, r.component)));
  return { added: addK.size ? rowsFor(newScan, addK) : [], removed: remK.size ? rowsFor(oldScan, remK) : [], totalNow: n.length, totalBefore: o.length };
}
const sortF = (a, b) => (b.exploited ? 1 : 0) - (a.exploited ? 1 : 0) || (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || (Number(b.cvss) || 0) - (Number(a.cvss) || 0) || String(a.cve).localeCompare(String(b.cve));

function finish(servers, meta) {
  const added = [], removed = [];
  for (const s of servers) {
    for (const f of s.added) added.push({ ...f, asset: s.name, assetId: s.assetId, at: s.at });
    for (const f of s.removed) removed.push({ ...f, asset: s.name, assetId: s.assetId, at: s.at });
    s.addedCount = s.added.length; s.removedCount = s.removed.length; delete s.added; delete s.removed;
  }
  added.sort(sortF); removed.sort(sortF);
  const sev = (l) => Object.fromEntries(['Critical', 'High', 'Medium', 'Low'].map((k) => [k, l.filter((f) => f.severity === k).length]));
  return { ...meta, totals: { added: added.length, removed: removed.length, exploitedAdded: added.filter((f) => f.exploited).length, addedBySeverity: sev(added), removedBySeverity: sev(removed), servers: servers.length },
    truncated: added.length > MAX_ROWS || removed.length > MAX_ROWS, servers, added: added.slice(0, MAX_ROWS), removed: removed.slice(0, MAX_ROWS) };
}

/** Findings added / removed by the scans that ran on one day. */
function day(date, allowed = null) { // VC_V53_SCOPE
  const d0 = parseDay(date), d1 = nextDay(d0);
  const scans = open().prepare(`SELECT s.id, s.asset_id, s.status, s.error, s.started_at, s.mode, s.comparison, a.name, a.host FROM scans s JOIN assets a ON a.id = s.asset_id
    WHERE s.started_at >= ? AND s.started_at < ? ORDER BY a.name COLLATE NOCASE, s.started_at`).all(d0.toISOString(), d1.toISOString());
  const prevOk = open().prepare("SELECT id, started_at FROM scans WHERE asset_id = ? AND status = 'ok' AND started_at < ? ORDER BY started_at DESC LIMIT 1");
  const servers = [];
  for (const s of scans) {
    if (allowed && !allowed.has(s.asset_id)) continue;
    const srv = { assetId: s.asset_id, name: s.name, host: s.host, scanId: s.id, at: s.started_at, kind: s.mode === 'reverify' ? 'Re-verify' : 'Scan', status: s.status, note: '', added: [], removed: [] };
    servers.push(srv);
    if (s.status !== 'ok') { srv.note = s.error || 'Scan failed'; continue; }
    const c = J(s.comparison, null);
    let baseId = c && c.baselineScanId;
    if (!baseId || !open().prepare("SELECT 1 FROM scans WHERE id = ? AND status = 'ok'").get(baseId)) baseId = prevOk.get(s.asset_id, s.started_at)?.id || null;
    if (!baseId) { srv.note = 'First scan of this server (baseline - nothing listed)'; continue; }
    srv.baselineAt = open().prepare('SELECT started_at FROM scans WHERE id = ?').get(baseId)?.started_at || null;
    const r = diff(baseId, s.id);
    srv.added = r.added; srv.removed = r.removed; srv.totalNow = r.totalNow;
  }
  return finish(servers, { mode: 'day', date, from: d0.toISOString(), to: d1.toISOString(), scans: servers.length });
}

/** State at the end of day "from" compared with the state at the end of day "to". */
function compare(from, to, allowed = null) { // VC_V53_SCOPE
  let a = parseDay(from), b = parseDay(to);
  let swapped = false;
  if (a > b) { [a, b] = [b, a]; [from, to] = [to, from]; swapped = true; }
  const aEnd = nextDay(a).toISOString(), bEnd = nextDay(b).toISOString();
  const latest = open().prepare("SELECT id, started_at FROM scans WHERE asset_id = ? AND status = 'ok' AND started_at < ? ORDER BY started_at DESC LIMIT 1");
  const servers = [];
  for (const as of open().prepare('SELECT id, name, host FROM assets ORDER BY name COLLATE NOCASE').all()) {
    if (allowed && !allowed.has(as.id)) continue;
    const sa = latest.get(as.id, aEnd), sb = latest.get(as.id, bEnd);
    if (!sa && !sb) continue;
    const srv = { assetId: as.id, name: as.name, host: as.host, at: sb?.started_at || null, fromScanAt: sa?.started_at || null, toScanAt: sb?.started_at || null, status: 'ok', note: '', added: [], removed: [] };
    servers.push(srv);
    if (!sa) { srv.note = `Not scanned yet on ${from} - first scan later (nothing listed)`; continue; }
    if (sa.id === sb.id) { srv.note = 'Same scan on both days - no change'; continue; }
    const r = diff(sa.id, sb.id);
    srv.added = r.added; srv.removed = r.removed; srv.totalNow = r.totalNow; srv.totalBefore = r.totalBefore;
  }
  return finish(servers, { mode: 'compare', fromDate: from, toDate: to, swapped });
}

module.exports = { day, compare, _test: { parseDay } };
