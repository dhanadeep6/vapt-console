'use strict';
/*
 * VC VAPT update 17 - database tuning for the main process (VC_PERF_V17).
 * Read performance only: larger page cache, in-memory temp sorting, memory-mapped reads, two extra indexes and
 * SQLite's own statistics refresh. No data, table or column is changed; durability settings are left as they are.
 */
function apply(db) {
  if (!db || typeof db.exec !== 'function') return { applied: false, reason: 'no database handle' };
  const t0 = Date.now();
  const done = [];
  const tryExec = (label, sql) => { try { db.exec(sql); done.push(label); } catch (e) { console.warn(`[perf] ${label} skipped: ${e.message}`); } };
  tryExec('cache 64 MB', 'PRAGMA cache_size = -65536');
  tryExec('temp in memory', 'PRAGMA temp_store = MEMORY');
  tryExec('mmap 256 MB', 'PRAGMA mmap_size = 268435456');
  // "latest successful scan of each asset" lookups (findings page, dashboard, reports, e-mail)
  tryExec('index scans(asset_id, status, started_at)', 'CREATE INDEX IF NOT EXISTS scans_asset_status ON scans(asset_id, status, started_at)');
  // e-mail / job pages: scans of one job
  tryExec('index scans(job_id)', 'CREATE INDEX IF NOT EXISTS scans_job ON scans(job_id)');
  tryExec('statistics', 'PRAGMA analysis_limit = 1000; PRAGMA optimize');
  console.log(`[perf] database tuned in ${Date.now() - t0} ms: ${done.join(', ')}`);
  return { applied: true, done };
}
module.exports = { apply };
