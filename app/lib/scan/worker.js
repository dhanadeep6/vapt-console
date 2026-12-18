'use strict';
// One scan = one worker process. Collects inventory (read-only), then matches locally against the
// pinned feed snapshot with all network APIs disabled in this process.
require('./netguard').install();
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const paths = require('../paths');
const { analyze } = require('../match');

const send = (m, cb) => (process.send ? process.send(m, cb) : (cb && cb())); // VC_WORKER_FLUSH_V16
const log = (message) => send({ type: 'log', message });
process.on('disconnect', () => process.exit(2));

async function collect(asset, timeoutMs) {
  if (process.env.VC_FAKE_INVENTORY_DIR) { // test hook
    return JSON.parse(fs.readFileSync(path.join(process.env.VC_FAKE_INVENTORY_DIR, `${asset.name}.json`), 'utf8'));
  }
  if (asset.os === 'cisco') return require('../collectors/cisco').collectCisco(asset, timeoutMs); // VC_CISCO_V15
  if (asset.os === 'windows') return require('../collectors/windows').collectWindows(asset, timeoutMs);
  return require('../collectors/linux').collectLinux(asset, timeoutMs);
}

process.once('message', async ({ asset, snapshotFile, timeoutMs, stored }) => {
  const t0 = Date.now();
  let db = null;
  try {
    if (!/^snapshot-[A-Za-z0-9-]+\.sqlite$/.test(snapshotFile)) throw new Error('Invalid snapshot');
    db = new DatabaseSync(path.join(paths.feeds, snapshotFile), { readOnly: true });
    let inv;
    if (stored) {
      inv = stored.inventory;
      log(`Re-verifying the inventory collected ${stored.collectedAt} against new vulnerability data (no connection to the server).`);
    } else {
      log(`Collecting inventory from ${asset.host} (read-only)...`);
      inv = await collect(asset, timeoutMs);
    }
    log(`Inventory OK: ${inv.os?.caption || inv.os?.PRETTY_NAME || inv.platform}; ${inv.software?.length ?? inv.packages?.length ?? 0} items. Matching locally (no network)...`);
    const r = analyze(db, inv);
    const warnings = require('./coverage')(inv, r.coverage);
    r.notes = [...warnings, ...(r.notes || [])];
    for (const warning of warnings) log(warning);
    log(`Matched: ${r.summary.total} findings (${r.summary.Critical} critical, ${r.summary.exploited} known-exploited, ${r.summary.confidence.Low} low-confidence).`);
    send({
      type: 'result', ok: true, durationSec: Math.round((Date.now() - t0) / 1000),
      inventory: { hostname: inv.hostname, os: inv.os, ports: inv.ports || [], software: inv.software || [], hotfixes: inv.hotfixes || [], sqlInstances: inv.sqlInstances || [], packageCount: (inv.packages || []).length },
      checks: inv.checks || [], raw: inv, ...r,
    });
  } catch (e) {
    log(`ERROR: ${e.message}`);
    send({ type: 'result', ok: false, error: e.message, durationSec: Math.round((Date.now() - t0) / 1000) });
  } finally {
    if (db) db.close();
    // VC_WORKER_FLUSH_V16: exit only after the (possibly very large) result message has been handed to the parent.
      const done = () => process.exit(0);
      if (process.send && process.connected) { setTimeout(done, 10 * 60000).unref(); process.send({ type: 'flush' }, () => setTimeout(done, 20)); }
      else setTimeout(done, 50);
  }
});
