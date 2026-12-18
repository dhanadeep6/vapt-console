'use strict';
// VAPT Console - main process.
// Started by START-Scanner.cmd (double-click) or by the autostart task. No other commands needed.
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const major = Number(process.versions.node.split('.')[0]);
if (major < 24) {
  console.error(`Node.js 24 or later is required (found ${process.version}).`);
  process.exit(3);
}

const paths = require('./lib/paths');
const settings = require('./lib/settings');
const db = require('./lib/db');
const jobs = require('./lib/scan/jobs');
const feeds = require('./lib/feeds/manager');
const scheduler = require('./lib/scheduler');
const { createServer } = require('./lib/server');

const logFile = path.join(paths.logs, 'app.log');
const out = (lvl, args) => {
  const line = `${new Date().toISOString()} ${lvl} ${args.map((a) => (a instanceof Error ? a.stack : typeof a === 'string' ? a : JSON.stringify(a))).join(' ')}\n`;
  try { fs.appendFileSync(logFile, line); } catch { }
  process.stdout.write(line);
};
console.log = (...a) => out('INFO', a);
console.warn = (...a) => out('WARN', a);
console.error = (...a) => out('ERROR', a);

db.open();
try { require('./lib/perf-tune').apply(db.open()); } catch (e) { console.warn('[perf] tuning skipped:', e.message); } // VC_PERF_V17
jobs.recoverOnStartup();
feeds.recoverOnStartup();
const cfg = settings.load();

let server;
function shutdown(mode) {
  console.log(`Shutting down (${mode})`);
  scheduler.stopTimer();
  server.close(() => {
    db.close();
    fs.rmSync(path.join(paths.data, 'app.pid'), { force: true });
    if (mode === 'restart') {
      const child = spawn(process.execPath, [...process.execArgv, __filename], { detached: true, stdio: 'ignore', windowsHide: true, cwd: paths.root });
      child.unref();
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}

server = createServer(shutdown);
server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') console.error(`Port ${cfg.port} is already in use - the app is probably already running. Open http://127.0.0.1:${cfg.port}/dashboard`);
  else console.error(e);
  process.exit(4);
});
const container = process.env.VC_CONTAINER === '1';
server.listen(container ? 8090 : cfg.port, container ? '0.0.0.0' : cfg.host, () => {
  fs.writeFileSync(path.join(paths.data, 'app.pid'), String(process.pid));
  console.log(`VAPT Console running at http://${cfg.host === '0.0.0.0' ? '127.0.0.1' : cfg.host}:${cfg.port}/dashboard (data: ${paths.data})`);
  scheduler.startTimer();
});
process.on('SIGINT', () => shutdown('stop'));
process.on('SIGTERM', () => shutdown('stop'));
process.on('uncaughtException', (e) => console.error('Uncaught', e));
process.on('unhandledRejection', (e) => console.error('Unhandled', e));
