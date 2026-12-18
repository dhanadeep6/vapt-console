'use strict';
const { Worker, MessageChannel, receiveMessageOnPort } = require('node:worker_threads');
function connect(config) {
  require.resolve('mssql');
  const {port1, port2} = new MessageChannel();
  const signal = new Int32Array(new SharedArrayBuffer(4));
  const worker = new Worker(require.resolve('./worker'), {
    workerData: {port:port2, signal, config}, transferList:[port2]
  });
  worker.unref();
  let failed = false;
  return {
    close: () => worker.terminate(),
    request(message) {
      if (failed) throw Error('Restart required after SQL failure');
      Atomics.store(signal,0,0);
      port1.postMessage(message);
      Atomics.wait(signal,0,0,60000);
      const reply = receiveMessageOnPort(port1)?.message;
      if (!reply || reply.error) {
        failed = true;
        throw Error('SQL Server unavailable or write conflict. Restart required. ' + (reply?.error || 'timeout'));
      }
      return reply;
    }
  };
}

// SQL Server owns the durable records. Rebuild a private relational working
// set on startup so the existing joins and SQLite functions remain available.
function attach(db, remote) {
  let {revision,rows} = remote.request(null);
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all().map(r=>r.name);
  const readers = new Map();
  db.exec('PRAGMA recursive_triggers=ON; BEGIN; PRAGMA defer_foreign_keys=ON');
  for (const {entity,id,payload} of rows) {
    if (!tables.includes(entity)) throw Error('Unknown table in console data');
    const row = JSON.parse(payload, (_,v)=>typeof v?.$blob === 'string' ? Buffer.from(v.$blob,'base64') : v);
    const cols = Object.keys(row);
    if (!Number.isSafeInteger(Number(id))) throw Error('Invalid record id');
    if (!cols.every(c=>/^\w+$/.test(c))) throw Error('Invalid column');
    db.prepare('INSERT INTO '+entity+'(rowid,'+cols.join(',')+') VALUES(?'+',?'.repeat(cols.length)+')').run(Number(id),...Object.values(row));
  }
  db.exec('COMMIT; CREATE TEMP TABLE dirty(entity TEXT,id INTEGER,PRIMARY KEY(entity,id))');
  for (const table of tables) {
    readers.set(table,db.prepare('SELECT * FROM '+table+' WHERE rowid=?'));
    for (const op of ['INSERT','UPDATE','DELETE']) {
      const ref = op==='DELETE' ? 'old' : 'new';
      db.exec(`CREATE TEMP TRIGGER track_${table}_${op} AFTER ${op} ON ${table}
        BEGIN INSERT INTO dirty VALUES('${table}',${ref}.rowid) ON CONFLICT DO NOTHING; END`);
    }
  }
  function flush() {
    const rows = db.prepare('SELECT * FROM dirty').all().map(({entity,id})=>{
      const row = readers.get(entity).get(id);
      const payload = JSON.stringify(row,(_,v)=>v instanceof Uint8Array ? {$blob:Buffer.from(v).toString('base64')} : v);
      return {entity,id,payload};
    });
    if (rows.length) {
      remote.request({revision,rows});
      revision++;
      db.exec('DELETE FROM dirty');
    }
  }
  function write(fn) {
    if (db.isTransaction) return fn();
    db.exec('BEGIN');
    try {
      const result = fn();
      flush();
      db.exec('COMMIT');
      return result;
    } catch(e) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw e;
    }
  }
  return {
    prepare(sql) {
      const stmt = db.prepare(sql);
      const run = stmt.run.bind(stmt);
      stmt.run = (...args)=>write(()=>run(...args));
      return stmt;
    },
    exec(sql) {
      sql = sql.trim();
      if (/^COMMIT\b/i.test(sql)) flush();
      if (/^(BEGIN|COMMIT|ROLLBACK|PRAGMA)\b/i.test(sql)) return db.exec(sql);
      return write(()=>db.exec(sql));
    },
    close() { remote.close(); db.close(); }
  };
}
module.exports = {attach,connect};
