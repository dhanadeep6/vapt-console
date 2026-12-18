'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {DatabaseSync}=require('node:sqlite');
const {migrate}=require('../app/lib/storage/migrate');
const {copyRecords}=require('../scripts/records');
test('SQLite backup restores records without overwriting existing files',async t=>{
  const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'records-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const [source,backup,restored]=['source','backup','restored'].map(f=>path.join(dir,f+'.sqlite'));
  const db=new DatabaseSync(source);
  db.exec('PRAGMA journal_mode=WAL');
  migrate(db);
  db.exec("INSERT INTO kv VALUES('example','retained')");
  try {await copyRecords(source,backup);} finally {db.close();}
  await copyRecords(backup,restored);
  await assert.rejects(copyRecords(backup,restored),/EEXIST/);
  const result=new DatabaseSync(restored,{readOnly:true});
  try {assert.equal(result.prepare('SELECT v FROM kv').get().v,'retained');}
  finally {result.close();}
});
