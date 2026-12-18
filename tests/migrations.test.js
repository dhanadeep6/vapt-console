'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {DatabaseSync}=require('node:sqlite');
const {migrate,version}=require('../app/lib/storage/migrate');

test('legacy records survive repeated migration',t=>{
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  db.exec("CREATE TABLE assets(id TEXT PRIMARY KEY, ip TEXT); INSERT INTO assets VALUES('sample','192.0.2.10')");
  migrate(db);
  migrate(db);
  assert.equal(db.prepare('PRAGMA user_version').get().user_version,version);
  assert.equal(db.prepare('SELECT ip FROM assets').get().ip,'192.0.2.10');
  assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
});

test('failed migration rolls back and future versions are refused',t=>{
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  db.exec('CREATE TABLE scans(id TEXT)');
  assert.throws(()=>migrate(db),/column/);
  assert.equal(db.prepare('PRAGMA user_version').get().user_version,0);
  assert.equal(db.prepare("SELECT count(*) n FROM sqlite_master WHERE name='assets'").get().n,0);
  db.exec('PRAGMA user_version=9999');
  assert.throws(()=>migrate(db),/Unsupported/);
});
