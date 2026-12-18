'use strict';
// Keep the async driver off the synchronous store's thread.
const {workerData:{port,signal,config}} = require('node:worker_threads');
let pool;
port.on('message', async changes => {
  try {
    const sql = require('mssql');
    if (!pool) {
      pool = await new sql.ConnectionPool(config).connect();
      await pool.request().batch(`
        IF SCHEMA_ID('vapt_console') IS NULL EXEC('CREATE SCHEMA vapt_console');
        IF OBJECT_ID('vapt_console.records','U') IS NULL
          CREATE TABLE vapt_console.records (
            entity varchar(64), id bigint, payload nvarchar(max) NOT NULL,
            PRIMARY KEY(entity,id));
        IF OBJECT_ID('vapt_console.state','U') IS NULL BEGIN
          CREATE TABLE vapt_console.state (id int PRIMARY KEY, revision bigint NOT NULL);
          INSERT INTO vapt_console.state VALUES(1,0);
        END`);
    }
    const result = changes ? await pool.request()
      .input('revision',sql.BigInt,changes.revision)
      .input('batch',sql.NVarChar(sql.MAX),JSON.stringify(changes.rows))
      .query(`
        SET XACT_ABORT ON;
        BEGIN TRANSACTION;
        UPDATE vapt_console.state SET revision=revision+1 WHERE id=1 AND revision=@revision;
        IF @@ROWCOUNT<>1 THROW 50001,'Concurrent write. Restart console.',1;
        SELECT * INTO #delta FROM OPENJSON(@batch)
          WITH(entity varchar(64),id bigint,payload nvarchar(max));
        DELETE r FROM vapt_console.records r JOIN #delta d ON r.entity=d.entity AND r.id=d.id;
        INSERT INTO vapt_console.records SELECT entity,id,payload FROM #delta WHERE payload IS NOT NULL;
        COMMIT;`) : await pool.request().query(`
        BEGIN TRANSACTION;
        SELECT revision FROM vapt_console.state WITH(HOLDLOCK) WHERE id=1;
        SELECT entity,id,payload FROM vapt_console.records;
        COMMIT;`);
    port.postMessage(changes ? {ok:true} : {revision:Number(result.recordsets[0][0].revision),rows:result.recordsets[1]});
  } catch (err) { port.postMessage({error:err.code || 'SQL_ERROR'}); }
  Atomics.store(signal,0,1);
  Atomics.notify(signal,0);
});
