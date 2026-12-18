'use strict';
/*
 * VC VAPT update 30 - activity history for the dashboard chart (VC_ADMIN_V30). Read-only.
 *
 * Built from the history the console already stores:
 *   scans.comparison  -> incoming   = findings new compared with the asset's previous scan  ("new")
 *                        resolved   = findings no longer detected by a later scan          ("noLongerDetected")
 *                        newly known-exploited findings
 *   scans (no comparison, status ok) -> first scan of an asset = baseline (kept apart so it does not look like a spike)
 *   scans.status       -> successful / failed scan runs per day
 *   reviews.updated_at -> resolution by review: False positive, Accepted risk, Remediated - awaiting rescan,
 *                         Investigating (the latest status of each finding, on the day it was last changed)
 *   latest successful scan of every asset + reviews -> status of the open findings right now
 * Days are calendar days in the server's time zone. Only the newest 30 scans per asset are kept by the console,
 * so very old days can be incomplete for assets that are scanned many times a day.
 */
const { open } = require('./db');

const J = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
const p2 = (n) => String(n).padStart(2, '0');
const dayKey = (d) => `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
const REVIEW_METHODS = ['False positive', 'Accepted risk', 'Remediated - awaiting rescan', 'Investigating'];

function history(daysIn = 30, allowed = null) { // VC_V53_SCOPE: allowed = Set of asset ids (null = all)
  const days = Math.min(180, Math.max(7, Math.round(Number(daysIn) || 30)));
  const start = new Date(); start.setHours(0, 0, 0, 0); start.setDate(start.getDate() - (days - 1));
  const since = start.toISOString();
  const d = open();

  const series = [];
  const byDay = new Map();
  for (let i = 0; i < days; i++) {
    const x = new Date(start); x.setDate(start.getDate() + i);
    const row = { date: dayKey(x), incoming: 0, resolvedScan: 0, resolvedReview: 0, newlyExploited: 0, baseline: 0, scansOk: 0, scansFailed: 0, reverify: 0, reviews: {} };
    series.push(row); byDay.set(row.date, row);
  }

  const rows = d.prepare(`SELECT s.id, s.asset_id, a.name, s.status, s.error, s.started_at, s.mode, s.comparison, s.summary
    FROM scans s LEFT JOIN assets a ON a.id = s.asset_id WHERE s.started_at >= ? ORDER BY s.started_at`).all(since);
  const recent = [];
  const t = { incoming: 0, resolvedScan: 0, resolvedReview: 0, newlyExploited: 0, baseline: 0, scansOk: 0, scansFailed: 0, reverify: 0, assetsScanned: new Set() };
  for (const r of rows) {
    if (allowed && !allowed.has(r.asset_id)) continue;
    const b = byDay.get(dayKey(new Date(r.started_at)));
    if (!b) continue;
    if (r.status === 'ok') {
      b.scansOk++; t.scansOk++; t.assetsScanned.add(r.asset_id);
      if (r.mode === 'reverify') { b.reverify++; t.reverify++; }
      const c = J(r.comparison, null);
      if (c) {
        const n = Number(c.new) || 0, g = Number(c.noLongerDetected) || 0, x = (c.newlyExploited || []).length;
        b.incoming += n; b.resolvedScan += g; b.newlyExploited += x;
        t.incoming += n; t.resolvedScan += g; t.newlyExploited += x;
        if (n || g || x) recent.push({ at: r.started_at, asset: r.name || r.asset_id, assetId: r.asset_id, kind: r.mode === 'reverify' ? 'Re-verify' : 'Scan', added: n, removed: g, exploited: x, status: 'ok' });
      } else {
        const tot = Number(J(r.summary, {})?.total) || 0;
        b.baseline += tot; t.baseline += tot;
        recent.push({ at: r.started_at, asset: r.name || r.asset_id, assetId: r.asset_id, kind: 'First scan', added: 0, removed: 0, baseline: tot, status: 'ok' });
      }
    } else {
      b.scansFailed++; t.scansFailed++;
      recent.push({ at: r.started_at, asset: r.name || r.asset_id, assetId: r.asset_id, kind: r.mode === 'reverify' ? 'Re-verify' : 'Scan', added: 0, removed: 0, status: r.status || 'failed', error: String(r.error || '').slice(0, 200) });
    }
  }

  const methods = Object.fromEntries(REVIEW_METHODS.map((m) => [m, 0]));
  for (const r of d.prepare("SELECT asset_id, status, updated_at FROM reviews WHERE updated_at >= ? AND status <> 'Open'").all(since)) {
    if (allowed && !allowed.has(r.asset_id)) continue;
    const b = byDay.get(dayKey(new Date(r.updated_at)));
    if (!b) continue;
    b.reviews[r.status] = (b.reviews[r.status] || 0) + 1;
    if (r.status !== 'Investigating') { b.resolvedReview++; t.resolvedReview++; }
    if (r.status in methods) methods[r.status]++;
  }

  const statusRows = d.prepare(`WITH lt AS (SELECT asset_id, max(started_at) m FROM scans WHERE status = 'ok' GROUP BY asset_id),
      ls AS (SELECT s.id FROM lt JOIN scans s ON s.asset_id = lt.asset_id AND s.status = 'ok' AND s.started_at = lt.m)
    SELECT f.asset_id, COALESCE(r.status, 'Open') status, count(*) n FROM ls JOIN findings f ON f.scan_id = ls.id
      LEFT JOIN reviews r ON r.asset_id = f.asset_id AND r.cve = f.cve AND r.component = f.component
    GROUP BY f.asset_id, COALESCE(r.status, 'Open')`).all();
  const sn = new Map();
  for (const r of statusRows) if (!allowed || allowed.has(r.asset_id)) sn.set(r.status, (sn.get(r.status) || 0) + r.n);
  const statusNow = [...sn].map(([status, n]) => ({ status, n })).sort((a, b) => b.n - a.n);

  recent.sort((a, b) => String(b.at).localeCompare(String(a.at)));
  return {
    days, from: series[0].date, to: series[series.length - 1].date, generatedAt: new Date().toISOString(),
    series,
    totals: { ...t, assetsScanned: t.assetsScanned.size, resolved: t.resolvedScan + t.resolvedReview },
    methods: { 'No longer detected (scan)': t.resolvedScan, ...methods },
    statusNow,
    recent: recent.slice(0, 40),
  };
}

module.exports = { history };
