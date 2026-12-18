'use strict';
// VC v13.1: builds one report export in a separate process (own memory limit, set by report-export.js).
// Reads the application database; writes only the export file in data\report-temp.
const db = require('./db');
const { exportReport } = require('./report-export');

process.once('message', async (params) => {
  let out;
  try {
    const r = await exportReport({ ...params, progress: (message) => process.send({ type: 'progress', message }) });
    out = { ok: true, file: r.file, dir: r.dir, type: r.type, filename: r.filename, servers: r.servers, format: r.format };
  } catch (e) {
    out = { ok: false, error: e.message, code: Number.isInteger(e.code) ? e.code : 400 };
  }
  try { db.close(); } catch { /* ignore */ }
  process.send(out, () => process.exit(0));
});
