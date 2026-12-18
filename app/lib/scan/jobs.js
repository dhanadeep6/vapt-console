'use strict';
// Persistent scan jobs. Logs are written to the database as they happen, so they survive
// browser refreshes and application restarts. Unfinished jobs become "interrupted" on restart.
const { fork } = require('node:child_process');
const path = require('node:path');
const { open, audit } = require('../db');
const store = require('../store');
const snap = require('../feeds/snapshot');
const settings = require('../settings');
const { newId, nowIso } = require('../util');

const live = new Map(); // jobId -> { children:Set, cancelled:boolean }

function log(jobId, message) {
  open().prepare('INSERT INTO job_logs (job_id, ts, message) VALUES (?, ?, ?)').run(jobId, nowIso(), String(message).slice(0, 4000));
}

function recoverOnStartup() {
  const d = open();
  for (const j of d.prepare("SELECT id FROM jobs WHERE status IN ('running','queued')").all()) {
    d.prepare("UPDATE jobs SET status = 'interrupted', finished_at = ? WHERE id = ?").run(nowIso(), j.id);
    log(j.id, 'Application stopped while this job was running - job marked interrupted (not resumed). Start a new scan.');
  }
}

function runningJob() { return open().prepare("SELECT id FROM jobs WHERE status = 'running' LIMIT 1").get(); }

function compare(assetId, prevScan, findings) {
  if (!prevScan) return null;
  const old = store.scans.findingKeys(prevScan.id);
  const oldExploited = store.scans.exploitedKeys(prevScan.id);
  const key = (f) => `${f.cve}|${f.component}`;
  const now = new Set(findings.map(key));
  return { baselineScanId: prevScan.id, baselineAt: prevScan.startedAt,
    new: [...now].filter((k) => !old.has(k)).length, noLongerDetected: [...old].filter((k) => !now.has(k)).length,
    newlyExploited: findings.filter((f) => (f.exploited || f.malicious) && !oldExploited.has(key(f))).map(key).slice(0, 200) };
}

// function scanOne(jobId, asset, manifest, cfg, state, reverify) {
//   return new Promise((resolve) => {
//     const startedAt = nowIso();
//     const full = store.assets.get(asset.id, true);
//     const stored = reverify ? store.scans.storedInventory(asset.id) : null;
//     if (reverify && !stored) {
//       log(jobId, `[${asset.name}] Skipped - no stored inventory yet. Run a normal scan once first.`);
//       open().prepare('UPDATE jobs SET done = done + 1 WHERE id = ?').run(jobId);
//       return resolve('skipped');
//     }
//     const child = fork(path.join(__dirname, 'worker.js'), [], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'], execArgv: ['--disable-warning=ExperimentalWarning'] });
//     state.children.add(child);
//     let result = null;
//     const timeoutMs = cfg.scan.timeoutMinutes * 60000;
//     const killer = setTimeout(() => { log(jobId, `[${asset.name}] Timed out after ${cfg.scan.timeoutMinutes} min - stopped.`); child.kill(); }, timeoutMs + 30000);
//     child.stderr.on('data', (d) => log(jobId, `[${asset.name}] ${String(d).trim()}`));
//     child.on('message', (m) => {
//       if (m.type === 'log') log(jobId, `[${asset.name}] ${m.message}`);
//       if (m.type === 'result') result = m;
//     });
//     child.on('exit', () => {
//       clearTimeout(killer);
//       state.children.delete(child);
//       const prev = store.scans.latest(asset.id, true);
//       const ok = result && result.ok;
//       const scan = {
//         id: newId(), assetId: asset.id, jobId, status: ok ? 'ok' : state.cancelled ? 'cancelled' : 'error',
//         error: ok ? null : (result?.error || (state.cancelled ? 'Cancelled by user' : 'Worker stopped without a result')),
//         startedAt, finishedAt: nowIso(), durationSec: result?.durationSec ?? Math.round((Date.now() - Date.parse(startedAt)) / 1000),
//         feedSnapshot: manifest.file, mode: reverify ? 'reverify' : 'scan',
//         inventoryAt: reverify ? stored.collectedAt : startedAt,
//       };
//       if (ok) {
//         scan.rawInventory = result.raw;
//         if (reverify) result.notes = [`Re-verified on ${startedAt} using the inventory collected ${stored.collectedAt}. Changes installed on the server since then are not reflected - run a full scan to refresh.`, ...result.notes];
//         Object.assign(scan, { summary: result.summary, coverage: { ...result.coverage, remediation: result.remediation }, notes: result.notes, inventory: result.inventory, checks: result.checks });
//         scan.comparison = compare(asset.id, prev, result.findings);
//         if (scan.comparison) {
//           scan.comparison.feedChanged = prev.feedSnapshot !== manifest.file;
//           if (scan.comparison.newlyExploited.length) log(jobId, `[${asset.name}] ALERT: ${scan.comparison.newlyExploited.length} finding(s) are newly known-exploited: ${scan.comparison.newlyExploited.slice(0, 10).join(', ')}`);
//         }
//       }
//       try { store.scans.save(scan, ok ? result.findings : []); } catch (e) { log(jobId, `[${asset.name}] Could not save results: ${e.message}`); }
//       log(jobId, `[${asset.name}] Finished in ${scan.durationSec}s - ${scan.status}${scan.error ? ': ' + scan.error : ''}${ok && scan.comparison ? ` (${scan.comparison.new} new, ${scan.comparison.noLongerDetected} no longer detected)` : ''}`);
//       open().prepare('UPDATE jobs SET done = done + 1, heartbeat_at = ? WHERE id = ?').run(nowIso(), jobId);
//       resolve(scan.status);
//     });
//     child.send({ asset: full, snapshotFile: manifest.file, timeoutMs, stored });
//   });
// }









function scanOne(jobId, asset, manifest, cfg, state, reverify) {
  return new Promise((resolve) => {
    const startedAt = nowIso();
    const full = store.assets.get(asset.id, true);
    const stored = reverify ? store.scans.storedInventory(asset.id) : null;
    if (reverify && !stored) {
      log(jobId, `[${asset.name}] Skipped - no stored inventory yet. Run a normal scan once first.`);
      open().prepare('UPDATE jobs SET done = done + 1 WHERE id = ?').run(jobId);
      return resolve('skipped');
    }
    const child = fork(path.join(__dirname, 'worker.js'), [], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'], execArgv: ['--disable-warning=ExperimentalWarning'] });
    state.children.add(child);
    let result = null;
    const timeoutMs = cfg.scan.timeoutMinutes * 60000;
    const killer = setTimeout(() => { log(jobId, `[${asset.name}] Timed out after ${cfg.scan.timeoutMinutes} min - stopped.`); child.kill(); }, timeoutMs + 30000);
    child.stderr.on('data', (d) => log(jobId, `[${asset.name}] ${String(d).trim()}`));
    child.on('message', (m) => {
      if (m.type === 'log') log(jobId, `[${asset.name}] ${m.message}`);
      if (m.type === 'result') result = m;
    });
    child.on('exit', async () => {
      clearTimeout(killer);
      state.children.delete(child);
      const prev = store.scans.latest(asset.id, true);
      const ok = result && result.ok;
      const scan = {
        id: newId(), assetId: asset.id, jobId, status: ok ? 'ok' : state.cancelled ? 'cancelled' : 'error',
        error: ok ? null : (result?.error || (state.cancelled ? 'Cancelled by user' : 'Worker stopped without a result')),
        startedAt, finishedAt: nowIso(), durationSec: result?.durationSec ?? Math.round((Date.now() - Date.parse(startedAt)) / 1000),
        feedSnapshot: manifest.file, mode: reverify ? 'reverify' : 'scan',
        inventoryAt: reverify ? stored.collectedAt : startedAt,
      };
      if (ok) {

        scan.rawInventory = result.raw;
        if (reverify) result.notes = [`Re-verified on ${startedAt} using the inventory collected ${stored.collectedAt}. Changes installed on the server since then are not reflected - run a full scan to refresh.`, ...result.notes];
        Object.assign(scan, { summary: result.summary, coverage: { ...result.coverage, remediation: result.remediation }, notes: result.notes, inventory: result.inventory, checks: result.checks });
        scan.comparison = compare(asset.id, prev, result.findings);
        if (scan.comparison) {
          scan.comparison.feedChanged = prev.feedSnapshot !== manifest.file;
          if (scan.comparison.newlyExploited.length) log(jobId, `[${asset.name}] ALERT: ${scan.comparison.newlyExploited.length} finding(s) are newly known-exploited: ${scan.comparison.newlyExploited.slice(0, 10).join(', ')}`);
        }
      }
      try { store.scans.save(scan, ok ? result.findings : []); } catch (e) { log(jobId, `[${asset.name}] Could not save results: ${e.message}`); }
      log(jobId, `[${asset.name}] Finished in ${scan.durationSec}s - ${scan.status}${scan.error ? ': ' + scan.error : ''}${ok && scan.comparison ? ` (${scan.comparison.new} new, ${scan.comparison.noLongerDetected} no longer detected)` : ''}`);
      open().prepare('UPDATE jobs SET done = done + 1, heartbeat_at = ? WHERE id = ?').run(nowIso(), jobId);
      resolve(scan.status);
    });
    // VC_V53_IP: host name, or the IP address when the host name does not resolve (not needed for re-verify)
    const vcSend = (asset) => { try { child.send({ asset, snapshotFile: manifest.file, timeoutMs, stored }); } catch (e) { log(jobId, `[${asset.name}] Could not start the scan worker: ${e.message}`); } };
    if (reverify || !full || !full.ip) vcSend(full);
    else require('../dashboards/host-pick').pick(full).then((r) => { if (r.note) log(jobId, `[${full.name}] ${r.note}`); vcSend(r.asset); }, () => vcSend(full));
  });
}









function start(assetIds, trigger = 'manual', { reverify = false, notify = null } = {}) { /* VC_DAILY_MAIL_V133 */
  if (runningJob()) throw new Error('A scan job is already running. Open "Scans" to watch it.');
  const manifest = snap.manifest();
  if (!manifest) throw new Error('No vulnerability feed snapshot yet. Open "Feeds" and update or import feeds first.');
  const list = assetIds === 'all' ? store.assets.list() : assetIds.map((id) => store.assets.get(id)).filter(Boolean);
  if (!list.length) throw new Error('Select at least one asset');
  const cfg = settings.load();
  const id = newId();
  open().prepare("INSERT INTO jobs (id, status, trigger, total, done, asset_ids, started_at, heartbeat_at) VALUES (?, 'running', ?, ?, 0, ?, ?, ?)")
    .run(id, trigger, list.length, JSON.stringify(list.map((a) => a.id)), nowIso(), nowIso());
  log(id, reverify
    ? `Re-verification started (${trigger}) for ${list.length} asset(s) against feed snapshot ${manifest.file}. Uses each asset's last collected inventory - no server is contacted, no network is used.`
    : `Job started (${trigger}) for ${list.length} asset(s) using feed snapshot ${manifest.file}. Matching runs locally with network disabled.`);
  audit('scan.start', `${id} ${trigger} ${list.map((a) => a.name).join(',')}`);
  const state = { children: new Set(), cancelled: false };
  live.set(id, state);
  const hb = setInterval(() => open().prepare('UPDATE jobs SET heartbeat_at = ? WHERE id = ?').run(nowIso(), id), 10000);
  (async () => {
    const queue = [...list];
    const statuses = [];
    const workers = Array.from({ length: Math.min(cfg.scan.concurrency, queue.length) }, async () => {
      while (queue.length && !state.cancelled) statuses.push(await scanOne(id, queue.shift(), manifest, cfg, state, reverify));
    });
    await Promise.all(workers);
    clearInterval(hb);
    live.delete(id);
    const final = state.cancelled ? 'cancelled' : statuses.every((s) => s === 'ok' || s === 'skipped') ? 'finished' : 'finished-with-errors';
    open().prepare('UPDATE jobs SET status = ?, finished_at = ? WHERE id = ?').run(final, nowIso(), id);
    log(id, `Job ${final}.`); { const mg = require('../mail-groups'); const nt = final !== 'cancelled' ? mg.notifyFor(notify, trigger, reverify) : null; if (nt) mg.sendForJob(id, nt, (m) => log(id, m)); } /* VC_MAIL_GROUPS_V136 */
  })().catch((e) => { clearInterval(hb); log(id, `Job error: ${e.message}`); open().prepare("UPDATE jobs SET status = 'error', finished_at = ? WHERE id = ?").run(nowIso(), id); });
  return id;
}

function cancel(id) {
  const st = live.get(id);
  if (!st) throw new Error('Job is not running');
  st.cancelled = true;
  for (const c of st.children) c.kill();
  log(id, 'Cancel requested by user.');
  audit('scan.cancel', id);
}

const list = () => open().prepare('SELECT * FROM jobs ORDER BY started_at DESC LIMIT 100').all();
const get = (id) => open().prepare('SELECT * FROM jobs WHERE id = ?').get(id);
const logs = (id, after = 0) => open().prepare('SELECT id, ts, message FROM job_logs WHERE job_id = ? AND id > ? ORDER BY id LIMIT 2000').all(id, after);
const isRunning = () => !!runningJob();

/**
 * Called after new vulnerability data is published (daily update or bundle import).
 * Re-checks every asset's stored inventory against the new data. If a scan is running,
 * the request is queued and the scheduler starts it as soon as the app is idle.
 */
function autoReverify(reason) {
  const cfg = settings.load();
  if (!cfg.feeds.reverifyAfterUpdate) return null;
  const kv = (v) => open().prepare("INSERT INTO kv (k, v) VALUES ('reverify.pending', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").run(v);
  if (!store.assets.list().length) return null;
  if (runningJob()) { kv(reason); return null; }
  try {
    open().prepare("DELETE FROM kv WHERE k = 'reverify.pending'").run();
    return start('all', `re-verify after ${reason}`, { reverify: true });
  } catch (e) { console.error('[reverify]', e.message); return null; }
}
function pendingReverify() { const r = open().prepare("SELECT v FROM kv WHERE k = 'reverify.pending'").get(); return r ? r.v : null; }

module.exports = { start, cancel, list, get, logs, recoverOnStartup, isRunning, autoReverify, pendingReverify };
