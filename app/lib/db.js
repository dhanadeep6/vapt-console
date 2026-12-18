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
  `);
  try {
    require('./storage/migrate').migrate(db);
    engine = config ? 'mssql' : 'sqlite';
    if (!config) return db;
    const storage = require('./storage/records');
    const remote = storage.connect(config);
    try { return storage.attach(db, remote); }
    catch (error) { remote.close(); throw error; }
  } catch (error) {
    db.close();
    throw error;
  }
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
