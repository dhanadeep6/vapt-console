'use strict';
/*
 * VC VAPT update 54 - Security audit inside the console (VC_V54_AUDIT).
 *
 * Administrators run the READ-ONLY data exposure audit (exposure-audit.cjs) from Admin > Security audit.
 * It runs on this server as a child process of the console, under the console's own Windows account, and checks:
 * listening ports, data readable without sign-in, files / secrets on disk, plain-text passwords in logs, shares,
 * settings and (optionally) the IIS frontend. It never signs in and never changes anything.
 *
 * Routes (all under /api/admin/ -> administrators only, enforced by server.js):
 *   GET  /api/admin/security-audit                 settings, runs, running flag
 *   PUT  /api/admin/security-audit/settings        { frontendUrl, frontendPath, migration, ports }
 *   POST /api/admin/security-audit/run             start a run
 *   GET  /api/admin/security-audit/runs/:id        run with live log and findings
 *   GET  /api/admin/security-audit/runs/:id/file?fmt=txt|csv|json
 * Reports: <data>\security-audit\<run id>\   (no secret values inside)
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const AGENT = path.join(__dirname, 'exposure-audit.cjs');
let DATA, ROOT;
try { const p = require('../paths'); DATA = p.data; ROOT = p.root; } catch { /* fallback below */ }
ROOT = ROOT || path.join(__dirname, '..', '..', '..');
DATA = DATA || path.join(ROOT, 'data');
const DIR = path.join(DATA, 'security-audit');
const SETTINGS = path.join(DIR, 'settings.json');
const RUN_RE = /^[0-9]{8}-[0-9]{6}-[a-f0-9]{6}$/;
const URL_RE = /^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?(\/[A-Za-z0-9._~\/-]*)?$/;
const UNC_RE = /^\\\\[A-Za-z0-9.-]+\\[A-Za-z0-9$_.\\ -]{1,240}$/;
const WIN_RE = /^[A-Za-z]:\\[^"<>|?*\r\n]{0,240}$/;
const MAX_RUNS = 100;

let live = null; // the running run (one at a time)

const fail = (status, msg) => Object.assign(new Error(msg), { status });
function readSettings() {
  try { const j = JSON.parse(fs.readFileSync(SETTINGS, 'utf8')); return { frontendUrl: j.frontendUrl || '', frontendPath: j.frontendPath || '', migration: j.migration || 'D:\\VAPT-migration', ports: Array.isArray(j.ports) ? j.ports : [] }; }
  catch { return { frontendUrl: '', frontendPath: '', migration: 'D:\\VAPT-migration', ports: [] }; }
}
function saveSettings(b = {}, by = '') {
  const s = {
    frontendUrl: String(b.frontendUrl || '').trim().replace(/\/+$/, ''),
    frontendPath: String(b.frontendPath || '').trim(),
    migration: String(b.migration || '').trim(),
    ports: String(Array.isArray(b.ports) ? b.ports.join(',') : b.ports || '').split(/[,\s]+/).filter(Boolean).map(Number),
  };
  if (s.frontendUrl && !URL_RE.test(s.frontendUrl)) throw fail(400, 'Frontend address must look like https://server/vapt');
  if (s.frontendPath && !UNC_RE.test(s.frontendPath)) throw fail(400, 'Frontend folder must be a share path like \\\\server\\D$\\sites\\vapt');
  if (s.migration && !WIN_RE.test(s.migration)) throw fail(400, 'Backup folder must be a local path like D:\\VAPT-migration');
  if (s.ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535) || s.ports.length > 20) throw fail(400, 'Ports: up to 20 numbers between 1 and 65535');
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(SETTINGS, JSON.stringify({ ...s, updatedAt: new Date().toISOString(), updatedBy: by }, null, 1));
  return s;
}
const runDir = (id) => { if (!RUN_RE.test(String(id))) throw fail(400, 'Invalid run id'); return path.join(DIR, id); };
const readRun = (id) => { try { return JSON.parse(fs.readFileSync(path.join(runDir(id), 'run.json'), 'utf8')); } catch { return null; } };
const writeRun = (r) => fs.writeFileSync(path.join(DIR, r.id, 'run.json'), JSON.stringify(r, null, 1));

function list() {
  let ids = [];
  try { ids = fs.readdirSync(DIR).filter((x) => RUN_RE.test(x)); } catch { /* none */ }
  ids.sort().reverse();
  for (const old of ids.slice(MAX_RUNS)) { try { fs.rmSync(path.join(DIR, old), { recursive: true, force: true }); } catch { /* ignore */ } }
  return ids.slice(0, MAX_RUNS).map(readRun).filter(Boolean)
    .map(({ log, ...r }) => ({ ...r, status: live && live.id === r.id ? 'running' : r.status === 'running' ? 'interrupted' : r.status }));
}

function start(by) {
  if (live) throw fail(409, 'An audit is already running');
  const s = readSettings();
  const id = `${new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, '').replace('T', '-')}-${crypto.randomBytes(3).toString('hex')}`;
  fs.mkdirSync(path.join(DIR, id), { recursive: true });
  const run = { id, by, startedAt: new Date().toISOString(), finishedAt: null, status: 'running', summary: null, report: null, log: [], settings: s };
  writeRun(run);
  live = run;
  const args = [AGENT, ROOT, `--out=${path.join(DIR, id)}`];
  if (s.migration) args.push(`--migration=${s.migration}`);
  if (s.frontendUrl) args.push(`--frontend-url=${s.frontendUrl}`);
  if (s.frontendPath) args.push(`--frontend-path=${s.frontendPath}`);
  if (s.ports.length) args.push(`--ports=${s.ports.join(',')}`);
  const line = (t) => { run.log.push(String(t).slice(0, 2000)); if (run.log.length > 3000) run.log.shift(); };
  const p = spawn(process.execPath, args, { windowsHide: true, shell: false, cwd: DIR });
  let buf = '';
  const push = (d) => { buf += d.toString('utf8'); let i; while ((i = buf.indexOf('\n')) >= 0) { line(buf.slice(0, i).replace(/\r$/, '')); buf = buf.slice(i + 1); } };
  p.stdout.on('data', push); p.stderr.on('data', push);
  const timer = setTimeout(() => { line('Stopped: the audit took longer than 20 minutes.'); p.kill(); }, 20 * 60 * 1000);
  const done = (code, err) => {
    clearTimeout(timer);
    if (buf) line(buf);
    try {
      if (err) throw err;
      if (code !== 0 && code !== 2) throw new Error('Audit did not complete. Check the run log.');
      const json = fs.readdirSync(path.join(DIR, id)).find((f) => /^exposure-report-.*\.json$/.test(f));
      if (!json) throw new Error(`No report was produced (exit code ${code}). See the log.`);
      const rep = JSON.parse(fs.readFileSync(path.join(DIR, id, json), 'utf8'));
      if (!Array.isArray(rep.findings) || !rep.findings.length) throw new Error('Audit returned no checks.');
      const n = (l) => rep.findings.filter((f) => f.level === l).length;
      run.summary = { FAIL: n('FAIL'), WARN: n('WARN'), PASS: n('PASS'), INFO: n('INFO') };
      run.report = json.replace(/\.json$/, '');
      run.status = 'done';
    } catch (e) { line(`ERROR ${e.message}`); run.status = 'error'; run.error = e.message; }
    run.finishedAt = new Date().toISOString();
    live = null;
    try { writeRun(run); } catch { /* ignore */ }
    console.log(`[security-audit] ${run.id} ${run.status}${run.summary ? ` FAIL ${run.summary.FAIL} WARN ${run.summary.WARN}` : ''}`);
  };
  let ended = false;
  p.on('error', (e) => { if (!ended) { ended = true; done(-1, e); } });
  p.on('close', (code) => { if (!ended) { ended = true; done(code); } });
  return { id, status: 'running' };
}

function get(id) {
  runDir(id);
  const r = live && live.id === id ? JSON.parse(JSON.stringify(live)) : readRun(id);
  if (!r) throw fail(404, 'Run not found');
  if (r.status === 'running' && !(live && live.id === id)) r.status = 'interrupted';
  let findings = [];
  if (r.report) { try { findings = JSON.parse(fs.readFileSync(path.join(runDir(id), `${r.report}.json`), 'utf8')).findings || []; } catch { findings = []; } }
  return { ...r, findings };
}
function file(id, fmt) {
  const r = readRun(id);
  if (!r || !r.report) throw fail(404, 'Report not found');
  if (!['txt', 'csv', 'json'].includes(fmt)) throw fail(400, 'Format must be txt, csv or json');
  const type = { txt: 'text/plain; charset=utf-8', csv: 'text/csv; charset=utf-8', json: 'application/json; charset=utf-8' }[fmt];
  return { raw: fs.readFileSync(path.join(runDir(id), `${r.report}.${fmt}`)), type };
}

/** Called once from server.js: register({ route, HttpErr, body, audit, auth }). */
function register({ route, HttpErr, body, audit, auth }) {
  const wrap = (fn) => async (...a) => { try { return await fn(...a); } catch (e) { throw new HttpErr(e.status || 500, e.message); } };
  const who = (req) => { try { return auth.whoami(req).user || 'administrator'; } catch { return 'administrator'; } };
  route('GET', '/api/admin/security-audit', wrap(() => ({ settings: readSettings(), running: live ? live.id : null, runs: list() })));
  route('PUT', '/api/admin/security-audit/settings', wrap(async (req) => { const s = saveSettings(await body(req), who(req)); audit('admin.security-audit.settings', JSON.stringify(s)); return s; }));
  route('POST', '/api/admin/security-audit/run', wrap((req) => { const r = start(who(req)); audit('admin.security-audit.run', r.id); return r; }));
  route('GET', '/api/admin/security-audit/runs/:id', wrap((req, res, { id }) => get(id)));
  route('GET', '/api/admin/security-audit/runs/:id/file', wrap((req, res, { id }, url) => file(id, String(url.searchParams.get('fmt') || 'txt'))));
}

module.exports = { register, _test: { start, get, list, readSettings, saveSettings, isRunning: () => !!live } };
