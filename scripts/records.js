'use strict';
const {backup, DatabaseSync} = require('node:sqlite');
const path = require('node:path');
const fs = require('node:fs');
const {version} = require('../app/lib/storage/migrate');

function check(file) {
  const db = new DatabaseSync(file,{readOnly:true});
  try {
    const schema=db.prepare('PRAGMA user_version').get().user_version;
    if (schema < 1 || schema > version) throw Error('Unsupported backup schema');
    for (const table of ['assets','scans','findings','reviews','kv','audit']) db.prepare('SELECT 1 FROM '+table+' LIMIT 1').get();
    if (db.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok' ||
        db.prepare('PRAGMA foreign_key_check').get()) throw Error('Backup integrity check failed');
  } finally { db.close(); }
}

async function copyRecords(source,destination) {
  check(source);
  fs.mkdirSync(path.dirname(destination),{recursive:true});
  const tmp=fs.mkdtempSync(path.join(path.dirname(destination),'.backup-'));
  const file=path.join(tmp,'records.sqlite');
  try {
    const db=new DatabaseSync(source,{readOnly:true});
    try { await backup(db,file); } finally { db.close(); }
    check(file);
    fs.chmodSync(file,0o600);
    if (['-wal','-shm','-journal'].some(ext=>fs.existsSync(destination+ext))) throw Error('Destination has database sidecars');
    fs.copyFileSync(file,destination,fs.constants.COPYFILE_EXCL);
  } finally { fs.rmSync(tmp,{recursive:true,force:true}); }
}

async function main() {
  const [action,input]=process.argv.slice(2);
  if (!input || !['backup','restore'].includes(action)) throw Error('Specify backup or restore and a file path');
  if (require('../app/lib/storage/config')()) throw Error('Use SQL Server native backup tools for SQL mode');
  const {appDb}=require('../app/lib/paths');
  const file=path.resolve(input);
  await (action==='backup' ? copyRecords(appDb,file) : copyRecords(file,appDb));
  console.log('Record copy verified. Back up settings and the authenticator key separately.');
}
if (require.main===module) main().catch(e=>{console.error(e.message);process.exitCode=1;});
module.exports={copyRecords};
