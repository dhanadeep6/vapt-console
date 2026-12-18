'use strict';
// Application database (assets, jobs, logs, scans, findings, reviews, schedules, audit).
// Only the main process writes to it; workers report back over IPC.
const { DatabaseSync } = require('node:sqlite');
const paths = require('./paths');

let db = null;
let engine = 'sqlite';

function initialize(file = paths.appDb) {

  const config = file === paths.appDb ? require('./storage/config')() : null;
  const db = new DatabaseSync(config ? ':memory:' : file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS assets (
      id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, host TEXT NOT NULL, os TEXT NOT NULL,
      username TEXT, secret_blob TEXT, use_ssl INTEGER DEFAULT 0, ssh_key_path TEXT, ssh_port INTEGER,
      node_app_paths TEXT DEFAULT '[]', tags TEXT DEFAULT '', notes TEXT DEFAULT '',
      created_at TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS jobs (
      id TEXT PRIMARY KEY, status TEXT, trigger TEXT, total INTEGER, done INTEGER DEFAULT 0,
      asset_ids TEXT, started_at TEXT, finished_at TEXT, heartbeat_at TEXT);
    CREATE TABLE IF NOT EXISTS job_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT REFERENCES jobs(id) ON DELETE CASCADE, ts TEXT, message TEXT);
    CREATE INDEX IF NOT EXISTS job_logs_job ON job_logs(job_id, id);
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY, asset_id TEXT REFERENCES assets(id) ON DELETE CASCADE, job_id TEXT, status TEXT, error TEXT,
      started_at TEXT, finished_at TEXT, duration_sec INTEGER, feed_snapshot TEXT,
      summary TEXT, coverage TEXT, notes TEXT, inventory TEXT, checks TEXT, comparison TEXT);
    CREATE INDEX IF NOT EXISTS scans_asset ON scans(asset_id, started_at);
    CREATE TABLE IF NOT EXISTS findings (
      scan_id TEXT REFERENCES scans(id) ON DELETE CASCADE, asset_id TEXT, cve TEXT, component TEXT,
      severity TEXT, confidence TEXT, priority TEXT, exploited INTEGER, fix_key TEXT, data TEXT);
    CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
    CREATE TABLE IF NOT EXISTS reviews (
      asset_id TEXT REFERENCES assets(id) ON DELETE CASCADE, cve TEXT, component TEXT, status TEXT, note TEXT,
      updated_at TEXT, PRIMARY KEY (asset_id, cve, component));
    CREATE TABLE IF NOT EXISTS schedules (
      id TEXT PRIMARY KEY, name TEXT, frequency TEXT, time TEXT, weekday INTEGER, asset_ids TEXT,
      enabled INTEGER DEFAULT 1, last_slot TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS feed_runs (
      id TEXT PRIMARY KEY, kind TEXT, status TEXT, started_at TEXT, finished_at TEXT, message TEXT, snapshot TEXT);
    CREATE TABLE IF NOT EXISTS feed_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, ts TEXT, message TEXT);
    CREATE TABLE IF NOT EXISTS outbound_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, run_id TEXT, method TEXT, host TEXT, path TEXT, status INTEGER, bytes INTEGER);
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, action TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
  `);
  for (const col of ['mode TEXT', 'inventory_at TEXT', 'raw_inventory BLOB']) {
    try { db.exec(`ALTER TABLE scans ADD COLUMN ${col}`); } catch { /* already exists */ }
  }
  for (const col of ['python_paths TEXT', 'exe_paths TEXT', 'ip TEXT' /* VC_V53_IP */]) { // VC_APPSCAN_V1
    try { db.exec(`ALTER TABLE assets ADD COLUMN ${col}`); } catch { /* already exists */ }
  }
  engine = config ? 'mssql' : 'sqlite';
  if (!config) return db;
  const storage = require('./storage/records');
  return storage.attach(db, storage.connect(config));
}

function open(file) {
  return db ||= initialize(file);
}
function backend() { open(); return engine; }
function readDocument(key) {
  const row = open().prepare('SELECT v FROM kv WHERE k=?').get(key);
  return row ? JSON.parse(row.v) : null;
}
function writeDocument(key,value) {
  open().prepare('INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(key, JSON.stringify(value));
}

function audit(action, detail) {
  open().prepare('INSERT INTO audit (ts, action, detail) VALUES (?, ?, ?)').run(new Date().toISOString(), action, String(detail ?? '').slice(0, 2000));
}

function tx(fn) {
  const d = open();
  d.exec('BEGIN');
  try { const r = fn(d); d.exec('COMMIT'); return r; } catch (e) { d.exec('ROLLBACK'); throw e; }
}

function close() { if (db) { db.close(); db = null; } }

module.exports = { backend, readDocument, writeDocument, open, audit, tx, close };
