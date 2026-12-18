'use strict';
// Starts the feed updater as a separate process and records its log + every outbound request.
const { fork } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const { open, audit } = require('../db');
const settings = require('../settings');
const paths = require('../paths');
const { newId, nowIso } = require('../util');

let current = null;

function recoverOnStartup() {
  const d = open();
  for (const r of d.prepare("SELECT id FROM feed_runs WHERE status = 'running'").all()) {
    d.prepare("UPDATE feed_runs SET status = 'interrupted', finished_at = ?, message = 'Application stopped during update' WHERE id = ?").run(nowIso(), r.id);
  }
  fs.rmSync(path.join(paths.feeds, 'update.lock'), { force: true });
}

function start({ force = false, trigger = 'manual' } = {}) {
  const cfg = settings.load();
  if (cfg.privacyMode === 'airgapped') throw new Error('Air-gapped mode: online updates are disabled. Import a verified feed bundle instead.');
  if (current) throw new Error('A feed update is already running');
  const id = newId();
  const d = open();
  d.prepare("INSERT INTO feed_runs (id, kind, status, started_at, message) VALUES (?, ?, 'running', ?, ?)").run(id, 'online-update', nowIso(), trigger);
  const addLog = (m) => d.prepare('INSERT INTO feed_logs (run_id, ts, message) VALUES (?, ?, ?)').run(id, nowIso(), String(m).slice(0, 2000));
  addLog(`Feed update started (${trigger}${force ? ', forced' : ''}). Only public datasets are downloaded; no server data is sent.`);
  const env = { ...process.env };
  if (cfg.feeds.proxy) { env.NODE_USE_ENV_PROXY = '1'; env.HTTPS_PROXY = cfg.feeds.proxy; }
  const child = fork(path.join(__dirname, 'update.js'), [], { env, stdio: ['ignore', 'ignore', 'pipe', 'ipc'], execArgv: ['--disable-warning=ExperimentalWarning', '--max-old-space-size=4096'] });
  current = { id, child };
  let done = false;
  child.stderr.on('data', (x) => addLog(String(x).trim()));
  child.on('message', (m) => {
    if (m.type === 'log') addLog(m.message);
    if (m.type === 'outbound') d.prepare('INSERT INTO outbound_log (ts, run_id, method, host, path, status, bytes) VALUES (?,?,?,?,?,?,?)').run(nowIso(), id, m.method, m.host, m.path, m.status, m.bytes);
    if (m.type === 'done') {
      done = true;
      d.prepare('UPDATE feed_runs SET status = ?, finished_at = ?, message = ?, snapshot = ? WHERE id = ?')
        .run(m.ok ? 'ok' : 'failed', nowIso(), m.ok ? 'Published' : m.error, m.manifest?.file || null, id);
      audit('feeds.update', `${id} ${m.ok ? 'ok ' + m.manifest.file : 'failed ' + m.error}`);
      if (m.ok) {
        const jobId = require('../scan/jobs').autoReverify('feed update');
        addLog(jobId ? `New data published - automatic re-verification of all assets started (job ${jobId}).` : 'New data published. Re-verification is queued or disabled in Settings.');
      }
    }
  });
  child.on('exit', (code) => {
    if (!done) d.prepare("UPDATE feed_runs SET status = 'failed', finished_at = ?, message = ? WHERE id = ?").run(nowIso(), `Updater exited (${code})`, id);
    current = null;
  });
  child.send({ settings: cfg, force });
  return id;
}

function cancel() {
  if (!current) throw new Error('No feed update is running');
  current.child.kill();
  open().prepare('INSERT INTO feed_logs (run_id, ts, message) VALUES (?, ?, ?)').run(current.id, nowIso(), 'Cancelled by user - previous snapshot remains active.');
}

const runs = () => open().prepare('SELECT * FROM feed_runs ORDER BY started_at DESC LIMIT 30').all();
const logs = (runId, after = 0) => open().prepare('SELECT id, ts, message FROM feed_logs WHERE run_id = ? AND id > ? ORDER BY id LIMIT 3000').all(runId, after);
const outbound = () => open().prepare('SELECT * FROM outbound_log ORDER BY id DESC LIMIT 300').all();
const isRunning = () => !!current;

module.exports = { start, cancel, runs, logs, outbound, isRunning, recoverOnStartup };
