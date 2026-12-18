'use strict';
const { open, tx } = require('./db');
const { newId, nowIso, SAFE_HOST, SAFE_NAME, SAFE_PATH } = require('./util');

const zlib = require('node:zlib');
const net = require('node:net'); // VC_V53_IP
const J = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
const pj = (v, ins) => (v === undefined ? (ins ? '[]' : null) : JSON.stringify(v)); // VC_APPSCAN_V1

function toAsset(r, withSecret = false) {
  if (!r) return null;
  const a = { id: r.id, name: r.name, host: r.host, ip: r.ip || '', os: r.os, username: r.username || '', hasCredential: !!r.secret_blob, useSsl: !!r.use_ssl,
    sshKeyPath: r.ssh_key_path || '', sshPort: r.ssh_port || 22, nodeAppPaths: J(r.node_app_paths, []), pythonPaths: J(r.python_paths, []), exePaths: J(r.exe_paths, []), tags: r.tags || '', notes: r.notes || '', createdAt: r.created_at, updatedAt: r.updated_at };
  if (withSecret) a.secretBlob = r.secret_blob || '';
  return a;
}

function validateAsset(b) {
  const a = {
    name: String(b.name || '').trim(), host: String(b.host || '').trim(), os: String(b.os || '').toLowerCase(),
    username: String(b.username || '').trim(), useSsl: !!b.useSsl, sshKeyPath: String(b.sshKeyPath || '').trim(),
    sshPort: b.sshPort ? Number(b.sshPort) : 22, tags: String(b.tags || '').trim().slice(0, 200), notes: String(b.notes || '').slice(0, 4000),
    nodeAppPaths: (Array.isArray(b.nodeAppPaths) ? b.nodeAppPaths : String(b.nodeAppPaths || '').split(/[;\n]/)).map((x) => x.trim()).filter(Boolean),
  };
  if (!SAFE_NAME.test(a.name)) throw new Error('Name: letters, digits, space . _ - ( ) only');
  // VC_V53_IP: host name, IP address, or both. With only an IP, the IP is also used as the host.
  a.ip = b.ip === undefined ? undefined : String(b.ip || '').trim(); // undefined = not sent (keep the stored IP)
  if (a.ip && !net.isIP(a.ip)) throw new Error('IP address is not valid (e.g. 192.0.2.14)');
  if (!a.host && a.ip) a.host = a.ip;
  if (!a.host) throw new Error('Enter a host name or an IP address');
  if (!SAFE_HOST.test(a.host) && !net.isIP(a.host)) throw new Error('Host must be a hostname or IP address');
  if (!['windows', 'linux', 'cisco'].includes(a.os)) throw new Error('OS must be Windows, Linux or Cisco switch'); // VC_CISCO_V15
  if (a.username && !/^[A-Za-z0-9._@\\-]{1,128}$/.test(a.username)) throw new Error('Invalid username');
  if (a.sshKeyPath && !SAFE_PATH.test(a.sshKeyPath)) throw new Error('Invalid SSH key path');
  if (!Number.isInteger(a.sshPort) || a.sshPort < 1 || a.sshPort > 65535) throw new Error('Invalid SSH port');
  for (const p of a.nodeAppPaths) if (!SAFE_PATH.test(p)) throw new Error(`Invalid app folder: ${p}`);
  const listOf = (v) => (Array.isArray(v) ? v : String(v || '').split(/[;\n]/)).map((x) => String(x).trim()).filter(Boolean);
  if (b.pythonPaths !== undefined) a.pythonPaths = listOf(b.pythonPaths);
  if (b.exePaths !== undefined) a.exePaths = listOf(b.exePaths);
  for (const p of a.pythonPaths || []) if (!SAFE_PATH.test(p)) throw new Error(`Invalid Python folder: ${p}`);
  for (const p of a.exePaths || []) if (!SAFE_PATH.test(p)) throw new Error(`Invalid executable folder: ${p}`);
  if ((a.pythonPaths || []).length > 50 || (a.exePaths || []).length > 50) throw new Error('At most 50 folders per list');
  return a;
}

const assets = {
  list: () => open().prepare('SELECT * FROM assets ORDER BY name').all().map((r) => toAsset(r)),
  get: (id, withSecret) => toAsset(open().prepare('SELECT * FROM assets WHERE id = ?').get(id), withSecret),
  save(input, id) {
    const a = validateAsset(input);
    const d = open();
    const t = nowIso();
    if (id) {
      if (!d.prepare('SELECT 1 FROM assets WHERE id = ?').get(id)) throw new Error('Asset not found');
      if (a.ip && d.prepare('SELECT 1 FROM assets WHERE id <> ? AND (ip = ? OR host = ?)').get(id, a.ip, a.ip)) throw new Error(`Another asset already uses ${a.ip}`); // VC_V53_IP
      if (a.ip !== undefined) d.prepare('UPDATE assets SET ip = ? WHERE id = ?').run(a.ip || null, id); // VC_V53_IP
      d.prepare(`UPDATE assets SET name=?, host=?, os=?, username=?, use_ssl=?, ssh_key_path=?, ssh_port=?, node_app_paths=?, python_paths=COALESCE(?, python_paths), exe_paths=COALESCE(?, exe_paths), tags=?, notes=?, updated_at=? WHERE id=?`)
        .run(a.name, a.host, a.os, a.username, a.useSsl ? 1 : 0, a.sshKeyPath, a.sshPort, JSON.stringify(a.nodeAppPaths), pj(a.pythonPaths), pj(a.exePaths), a.tags, a.notes, t, id);
      return assets.get(id);
    }
    const nid = newId(6);
    if (a.ip && d.prepare('SELECT 1 FROM assets WHERE ip = ? OR host = ?').get(a.ip, a.ip)) throw new Error(`Another asset already uses ${a.ip}`); // VC_V53_IP
    d.prepare(`INSERT INTO assets (id, name, host, os, username, use_ssl, ssh_key_path, ssh_port, node_app_paths, python_paths, exe_paths, tags, notes, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(nid, a.name, a.host, a.os, a.username, a.useSsl ? 1 : 0, a.sshKeyPath, a.sshPort, JSON.stringify(a.nodeAppPaths), pj(a.pythonPaths, true), pj(a.exePaths, true), a.tags, a.notes, t, t);
    d.prepare('UPDATE assets SET ip = ? WHERE id = ?').run(a.ip || null, nid); // VC_V53_IP
    return assets.get(nid);
  },
  setSecret: (id, blob) => open().prepare('UPDATE assets SET secret_blob = ?, updated_at = ? WHERE id = ?').run(blob, nowIso(), id),
  remove: (id) => open().prepare('DELETE FROM assets WHERE id = ?').run(id).changes > 0,
};

function toScan(r) {
  if (!r) return null;
  return { id: r.id, assetId: r.asset_id, jobId: r.job_id, status: r.status, error: r.error, startedAt: r.started_at, finishedAt: r.finished_at,
    durationSec: r.duration_sec, feedSnapshot: r.feed_snapshot, summary: J(r.summary, null), coverage: J(r.coverage, null), notes: J(r.notes, []),
    inventory: J(r.inventory, null), checks: J(r.checks, []), comparison: J(r.comparison, null), mode: r.mode || 'scan', inventoryAt: r.inventory_at || r.started_at };
}

const scans = {
  latest: (assetId, okOnly = false) => toScan(open().prepare(`SELECT * FROM scans WHERE asset_id = ? ${okOnly ? "AND status = 'ok'" : ''} ORDER BY started_at DESC LIMIT 1`).get(assetId)),
  get: (id) => toScan(open().prepare('SELECT * FROM scans WHERE id = ?').get(id)),
  history: (assetId) => open().prepare('SELECT id, status, error, started_at, duration_sec, summary, comparison, mode, inventory_at FROM scans WHERE asset_id = ? ORDER BY started_at DESC LIMIT 50').all(assetId)
    .map((r) => ({ id: r.id, status: r.status, error: r.error, startedAt: r.started_at, durationSec: r.duration_sec, summary: J(r.summary, null), comparison: J(r.comparison, null), mode: r.mode || 'scan', inventoryAt: r.inventory_at || r.started_at })),
  save(s, findings) {
    return tx((d) => {
      const raw = s.rawInventory ? zlib.gzipSync(JSON.stringify(s.rawInventory)) : null;
      d.prepare(`INSERT INTO scans (id, asset_id, job_id, status, error, started_at, finished_at, duration_sec, feed_snapshot, summary, coverage, notes, inventory, checks, comparison, mode, inventory_at, raw_inventory)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(s.id, s.assetId, s.jobId, s.status, s.error || null, s.startedAt, s.finishedAt, s.durationSec, s.feedSnapshot || null,
        JSON.stringify(s.summary || null), JSON.stringify(s.coverage || null), JSON.stringify(s.notes || []), JSON.stringify(s.inventory || null), JSON.stringify(s.checks || []), JSON.stringify(s.comparison || null),
        s.mode || 'scan', s.inventoryAt || s.startedAt, raw);
      // only the newest stored inventory is needed for re-verification
      if (raw) d.prepare('UPDATE scans SET raw_inventory = NULL WHERE asset_id = ? AND id <> ?').run(s.assetId, s.id);
      const ins = d.prepare('INSERT INTO findings (scan_id, asset_id, cve, component, severity, confidence, priority, exploited, fix_key, data) VALUES (?,?,?,?,?,?,?,?,?,?)');
      for (const f of findings || []) ins.run(s.id, s.assetId, f.cve, f.component, f.severity, f.confidence, f.priority, f.exploited || f.malicious ? 1 : 0, f.fixKey, JSON.stringify(f));
      // retention: keep the newest 30 scans per asset
      d.prepare(`DELETE FROM scans WHERE asset_id = ? AND id NOT IN (SELECT id FROM scans WHERE asset_id = ? ORDER BY started_at DESC LIMIT 30)`).run(s.assetId, s.assetId);
    });
  },
  /** Latest stored inventory of an asset (for re-verification without contacting the server). */
  storedInventory(assetId) {
    const r = open().prepare("SELECT id, inventory_at, started_at, raw_inventory FROM scans WHERE asset_id = ? AND status = 'ok' AND raw_inventory IS NOT NULL ORDER BY started_at DESC LIMIT 1").get(assetId);
    if (!r) return null;
    return { scanId: r.id, collectedAt: r.inventory_at || r.started_at, inventory: JSON.parse(zlib.gunzipSync(Buffer.from(r.raw_inventory)).toString('utf8')) };
  },
  exploitedKeys: (scanId) => new Set(open().prepare('SELECT cve, component FROM findings WHERE scan_id = ? AND exploited = 1').all(scanId).map((r) => `${r.cve}|${r.component}`)),
  findingKeys: (scanId) => new Set(open().prepare('SELECT cve, component FROM findings WHERE scan_id = ?').all(scanId).map((r) => `${r.cve}|${r.component}`)),
};

/** Findings of the latest successful scan of each asset (or one asset), joined with reviews.
 *  VC_PERF_V17: same filters, same ordering and same output as before, executed in two steps:
 *  1. find the latest successful scan per asset once, then rank only the small sort columns of its findings;
 *  2. read the full finding data for the requested page only (previously every row's JSON was carried through the sort). */
const reviewState = "CASE WHEN r.expires_on < date('now') THEN 'Reopened' ELSE COALESCE(r.status,'Open') END";
function latestFindings({ assetId, assetIds, severity, confidence, exploited, review, q, priority, type, limit = 50, offset = 0 } = {}) { // VC_FINDING_TYPES_V1
  const where = [];
  const args = [];
  if (assetId) { where.push('f.asset_id = ?'); args.push(assetId); }
  if (assetIds) { const ids = [...assetIds].map(String); if (!ids.length) return { total: 0, items: [] }; where.push(`f.asset_id IN (${ids.map(() => '?').join(',')})`); args.push(...ids); } // VC_V53_SCOPE: groups / dashboards
 if (type && ['exe','python','node','dotnet','other'].includes(type)) { where.push('(' + require('./finding-types').SQL + ') = ?'); args.push(type); } // VC_FINDING_TYPES_V1
  if (severity) { where.push('f.severity = ?'); args.push(severity); }
  if (confidence) { where.push('f.confidence = ?'); args.push(confidence); }
  if (priority) { where.push('f.priority LIKE ?'); args.push(`${priority}%`); }
  if (exploited) where.push('f.exploited = 1');
  if (review) { where.push(reviewState + " = ?"); args.push(review); }
  if (q) { where.push('(f.cve LIKE ? OR f.component LIKE ? OR a.name LIKE ?)'); args.push(`%${q}%`, `%${q}%`, `%${q}%`); }
  const latest = `WITH lt AS (SELECT asset_id, max(started_at) m FROM scans WHERE status = 'ok' GROUP BY asset_id),
    ls AS (SELECT s.id, s.started_at FROM lt JOIN scans s ON s.asset_id = lt.asset_id AND s.status = 'ok' AND s.started_at = lt.m)`;
  const base = `FROM ls s JOIN findings f ON f.scan_id = s.id JOIN assets a ON a.id = f.asset_id
    LEFT JOIN reviews r ON r.asset_id = f.asset_id AND r.cve = f.cve AND r.component = f.component${where.length ? ` WHERE ${where.join(' AND ')}` : ''}`;
  const d = open();
  const total = d.prepare(`${latest} SELECT count(*) n ${base}`).get(...args).n;
  const page = d.prepare(`${latest} SELECT f.rowid rid, a.id asset_id, a.name asset_name, s.started_at, ${reviewState} review_status, r.owner, r.due_date, r.expires_on, r.note review_note, r.updated_at review_at ${base}
    ORDER BY f.priority, CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, f.cve, f.rowid LIMIT ? OFFSET ?`).all(...args, limit, offset);
  const getData = d.prepare('SELECT data FROM findings WHERE rowid = ?');
  return { total, items: page.map((r) => ({ ...J(getData.get(r.rid)?.data, {}), assetId: r.asset_id, assetName: r.asset_name, scannedAt: r.started_at, review: { overdue: !!r.due_date && r.due_date < nowIso().slice(0,10) && !["Accepted risk","False positive"].includes(r.review_status), owner: r.owner, dueDate: r.due_date, expiresOn: r.expires_on, status: r.review_status || 'Open', note: r.review_note || '', updatedAt: r.review_at } })) };
}
/** VC_V53_HISTORY: findings of ONE stored scan (any scan in the history, not only the latest), with filters and paging. */
function scanFindings(scanId, { severity, q, exploited, limit = 50, offset = 0 } = {}) {
  const d = open();
  const s = d.prepare('SELECT id, asset_id, started_at, status, mode FROM scans WHERE id = ?').get(scanId);
  if (!s) return null;
  const where = ['f.scan_id = ?']; const args = [scanId];
  if (severity) { where.push('f.severity = ?'); args.push(severity); }
  if (exploited) where.push('f.exploited = 1');
  if (q) { where.push('(f.cve LIKE ? OR f.component LIKE ?)'); args.push(`%${q}%`, `%${q}%`); }
  const w = where.join(' AND ');
  const total = d.prepare(`SELECT count(*) n FROM findings f WHERE ${w}`).get(...args).n;
  const sev = d.prepare('SELECT severity, count(*) n FROM findings WHERE scan_id = ? GROUP BY severity').all(scanId);
  const rows = d.prepare(`SELECT f.data, f.cve, f.component, f.severity FROM findings f WHERE ${w}
    ORDER BY f.priority, CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, f.cve, f.rowid LIMIT ? OFFSET ?`).all(...args, limit, offset);
  return { scan: { id: s.id, assetId: s.asset_id, startedAt: s.started_at, status: s.status, mode: s.mode || 'scan' }, total, bySeverity: Object.fromEntries(sev.map((r) => [r.severity || 'Unknown', r.n])),
    items: rows.map((r) => { const x = J(r.data, {}); return { ...x, cve: x.cve || r.cve, component: x.component || r.component, severity: x.severity || r.severity }; }) };
}
const REVIEW_STATES = ['Open', 'Assigned', 'Investigating', 'In progress', 'Reopened', 'Accepted risk', 'False positive', 'Remediated - awaiting rescan'];
function saveReview({ assetId, cve, component, status, note, owner='', dueDate='', expiresOn='' }) {
  const exception = ['Accepted risk','False positive'].includes(status);
  if (!exception) expiresOn = '';
  for (const date of [dueDate,expiresOn]) {
    if (date && (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(Date.parse(date)) ||
        new Date(date).toISOString().slice(0,10) !== date)) throw Error('Invalid calendar date');
  }
  if (exception && (!String(note || '').trim() || !expiresOn || expiresOn < nowIso().slice(0,10))) {
    throw Error('Exceptions require a reason and a current or future expiry date');
  }
  if (status === 'Assigned' && !String(owner).trim()) throw Error('Specify an owner');
  if (!cve || !component) throw Error('Select a finding');
  if (!REVIEW_STATES.includes(status)) throw new Error('Invalid review status');
  if (!assets.get(assetId)) throw new Error('Unknown asset');
  open().prepare(`INSERT INTO reviews (asset_id, cve, component, status, note, updated_at, owner, due_date, expires_on) VALUES (?,?,?,?,?,?,?,?,?)
    ON CONFLICT(asset_id, cve, component) DO UPDATE SET owner=excluded.owner, due_date=excluded.due_date, expires_on=excluded.expires_on, status = excluded.status, note = excluded.note, updated_at = excluded.updated_at`)
    .run(assetId, String(cve).slice(0, 80), String(component).slice(0, 300), status, String(note || '').slice(0, 4000), nowIso(), String(owner).trim().slice(0,120), dueDate || null, expiresOn || null);
}

module.exports = { assets, scans, latestFindings, scanFindings, saveReview, REVIEW_STATES, J };
