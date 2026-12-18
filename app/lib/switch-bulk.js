'use strict';
/*
 * VC v15.2 - add many Cisco switches at once (Assets > "Add Cisco switches (bulk)").
 *   - creates missing switch assets (existing hosts are reused, never duplicated)
 *   - stores one username / password / enable password for all of them (DPAPI, same as single switches)
 *   - optional: tests the login and trusts each switch's SSH host key (8 at a time), renames to the switch hostname
 *   - optional: starts one scan job for all switches that passed
 * Each test writes its host key into its own temporary file; this process merges them into
 * switch_known_hosts.json one at a time, so parallel tests can never overwrite each other.
 * Passwords are never logged, returned or written anywhere except the encrypted asset record.
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const store = require('./store');
const secrets = require('./secrets');
const paths = require('./paths');
const { open, audit } = require('./db');
const { SAFE_HOST } = require('./util');

const PARALLEL = 8;
const MAX = 500;
const runs = new Map();
const pinsFile = () => path.join(path.dirname(paths.knownHosts), 'switch_known_hosts.json');
const SSH_JS = path.join(__dirname, 'collectors', 'cisco-ssh.js');

function parseList(text, prefix) {
  const out = [], seen = new Set(), errors = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const parts = line.split(/[,;\t]/).map((x) => x.trim()).filter(Boolean);
    const host = parts.length > 1 ? parts[1] : parts[0];
    const name = parts.length > 1 ? parts[0] : `${prefix}${host}`;
    if (!SAFE_HOST.test(host)) { errors.push(`${line}: not a valid IP address or host name`); continue; }
    const k = host.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ host, name });
  }
  return { list: out, errors };
}

function readPins() { try { return JSON.parse(fs.readFileSync(pinsFile(), 'utf8')); } catch { return {}; } }
function mergePin(key, entry) {
  const file = pinsFile();
  const pins = readPins();
  if (pins[key] && pins[key].fingerprint !== entry.fingerprint) throw new Error(`HOST KEY CHANGED for ${key} - not trusted`);
  if (pins[key]) return 'already trusted';
  pins[key] = entry;
  fs.writeFileSync(`${file}.tmp`, JSON.stringify(pins, null, 2));
  fs.renameSync(`${file}.tmp`, file);
  return 'trusted now';
}

async function decrypt(blob) {
  if (!blob) return null;
  const b64 = await secrets.runPs('$s = ConvertTo-SecureString $env:VC_BLOB; $p = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)); [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($p))', { VC_BLOB: blob });
  const plain = Buffer.from(String(b64).trim(), 'base64').toString('utf8');
  try { const j = JSON.parse(plain); if (j && j.t === 'cisco') return { password: j.p || '', enable: j.e || '' }; } catch { /* plain */ }
  return { password: plain, enable: '' };
}

function session(opt, timeoutMs = 90000) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', SSH_JS], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '';
    const t = setTimeout(() => { child.kill(); resolve({ ok: false, error: 'Timed out' }); }, timeoutMs + 15000);
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', (e) => { clearTimeout(t); resolve({ ok: false, error: e.message }); });
    child.on('close', () => { clearTimeout(t); try { resolve(JSON.parse(out)); } catch { resolve({ ok: false, error: err.trim().slice(0, 300) || 'No result from the SSH client' }); } });
    child.stdin.end(JSON.stringify({ ...opt, timeoutMs }));
  });
}

/** Tests one switch with its own temporary host-key file, then merges the key into the shared file. */
async function testOne(asset, cred) {
  const key = `${String(asset.host).toLowerCase()}:${asset.sshPort || 22}`;
  const tmp = path.join(os.tmpdir(), `vc-swpin-${crypto.randomBytes(6).toString('hex')}.json`);
  const existing = readPins()[key];
  fs.writeFileSync(tmp, JSON.stringify(existing ? { [key]: existing } : {}));
  try {
    const full = !!(cred && cred.password && asset.username);
    const r = await session({ host: asset.host, port: asset.sshPort || 22, mode: full ? 'full' : 'trust-only', username: asset.username, password: cred?.password || '',
      enable: cred?.enable || '', trustNew: true, commands: ['show version'], knownHostsFile: tmp });
    if (!r.ok) return { ok: false, detail: r.error || 'Connection failed' };
    const pins = JSON.parse(fs.readFileSync(tmp, 'utf8'));
    const keyState = pins[key] ? mergePin(key, pins[key]) : 'not saved';
    let version = '';
    try { const v = require('./collectors/cisco').parseVersion(r.cli?.outputs?.['show version'] || ''); if (v.version) version = `${v.family === 'ios-xe' ? 'IOS XE' : v.family === 'nx-os' ? 'NX-OS' : v.family === 'cbs' ? 'Business firmware' : 'IOS' /* VC_CBS_V29 */} ${v.version}${v.model ? ` (${v.model})` : ''}`; } catch { /* ignore */ }
    const priv = full ? (r.cli?.privileged ? 'privileged (#)' : `user mode (>), enable ${r.cli?.enable || 'not tried'}`) : 'login not tested (no password)';
    return { ok: true, hostname: r.cli?.hostname || '', privileged: !!r.cli?.privileged, full, detail: [`host key ${keyState}`, priv, version].filter(Boolean).join(' · ') };
  } catch (e) { return { ok: false, detail: e.message }; } finally { fs.rmSync(tmp, { force: true }); }
}

function uniqueName(want, id) {
  const taken = (n) => open().prepare('SELECT id FROM assets WHERE name = ? COLLATE NOCASE').get(n);
  const x = taken(want);
  return !x || x.id === id ? want : null;
}

async function run(job, b) {
  const items = job.items;
  try {
    const cred = b.password ? { password: String(b.password), enable: String(b.enablePassword || '') } : null;
    const blob = cred ? await secrets.protect(JSON.stringify({ t: 'cisco', p: cred.password, e: cred.enable })) : null;
    const byHost = new Map(store.assets.list().map((a) => [String(a.host).toLowerCase(), a]));
    // 1. create / reuse assets and store the credential
    for (const it of items) {
      try {
        let a = byHost.get(it.host.toLowerCase());
        if (a && a.os !== 'cisco') { it.status = 'error'; it.detail = `${it.host} already exists as ${a.os} asset "${a.name}"`; continue; }
        if (!a) {
          a = store.assets.save({ name: it.name, host: it.host, os: 'cisco', username: b.username || '', sshPort: Number(b.sshPort) || 22, tags: b.tags || '' });
          it.created = true; job.created++;
        } else { it.created = false; job.existing++; }
        it.assetId = a.id; it.name = a.name;
        if (blob && (!a.hasCredential || b.overwrite)) {
          store.assets.save({ ...a, username: b.username }, a.id);
          store.assets.setSecret(a.id, blob);
          it.credential = 'stored'; job.credentials++;
        } else it.credential = a.hasCredential ? 'kept existing' : 'none';
        it.status = b.trust ? 'waiting' : 'added';
      } catch (e) { it.status = 'error'; it.detail = e.message; }
    }
    audit('switch.bulk.add', `${job.created} created, ${job.existing} existing, ${job.credentials} credentials stored`);
    // 2. test + trust, 8 at a time
    if (b.trust) {
      const queue = items.filter((x) => x.status === 'waiting');
      const worker = async () => {
        for (let it = queue.shift(); it; it = queue.shift()) {
          if (job.cancelled) { it.status = 'skipped'; continue; }
          it.status = 'testing';
          const a = store.assets.get(it.assetId, true);
          const c = it.credential === 'stored' ? cred : a.secretBlob ? await decrypt(a.secretBlob).catch(() => null) : null;
          const r = await testOne(a, c);
          it.status = r.ok ? (r.full ? 'ok' : 'trusted') : 'failed';
          it.detail = r.detail;
          if (r.ok && r.hostname) it.hostname = r.hostname;
          if (r.ok && b.rename && r.hostname && it.created) {
            const want = uniqueName(r.hostname, a.id) || uniqueName(`${r.hostname} (${a.host})`, a.id);
            if (want && want !== a.name) { try { store.assets.save({ ...store.assets.get(a.id), name: want }, a.id); it.name = want; } catch { /* keep IP name */ } }
          }
          job.done++;
        }
      };
      await Promise.all(Array.from({ length: Math.min(PARALLEL, queue.length || 1) }, worker));
      audit('switch.bulk.trust', `${items.filter((x) => x.status === 'ok' || x.status === 'trusted').length} of ${items.length} ok`);
    }
    // 3. optional scan of the switches that are ready
    if (b.scan) {
      const ids = items.filter((x) => (b.trust ? x.status === 'ok' : x.assetId && x.status !== 'error')).map((x) => x.assetId);
      if (ids.length) {
        try { job.scanJobId = require('./scan/jobs').start(ids, 'bulk switch add'); } catch (e) { job.note = `Scan not started: ${e.message}`; }
      } else job.note = 'Scan not started: no switch passed the test.';
    }
  } catch (e) { job.error = e.message; } finally { job.finished = true; job.finishedAt = new Date().toISOString(); }
}

function start(b) {
  if (b.password && !b.username) throw new Error('Enter the username together with the password');
  if (b.username && !/^[A-Za-z0-9._@\\-]{1,128}$/.test(String(b.username))) throw new Error('Invalid username');
  const prefix = String(b.prefix ?? 'SW-').replace(/[^A-Za-z0-9 ._\-()]/g, '').slice(0, 30);
  const { list, errors } = parseList(b.hosts, prefix);
  if (!list.length) throw new Error(errors.length ? errors.join('; ') : 'Paste at least one switch IP address');
  if (list.length > MAX) throw new Error(`At most ${MAX} switches at a time`);
  for (const r of runs.values()) if (!r.finished) throw new Error('A bulk add is already running - wait until it finishes');
  const id = crypto.randomBytes(6).toString('hex');
  const job = { id, startedAt: new Date().toISOString(), total: list.length, done: 0, created: 0, existing: 0, credentials: 0, trust: !!b.trust, finished: false,
    parseErrors: errors, items: list.map((x) => ({ host: x.host, name: x.name, status: 'queued', detail: '' })) };
  runs.set(id, job);
  for (const [k, r] of runs) if (r.finished && Date.now() - Date.parse(r.finishedAt) > 3600e3) runs.delete(k);
  setImmediate(() => run(job, { ...b, trust: !!b.trust, rename: !!b.rename, scan: !!b.scan, overwrite: !!b.overwrite }));
  return { id, total: list.length, parseErrors: errors };
}
const status = (id) => runs.get(id) || null;

module.exports = { start, status, parseList, _test: { mergePin, testOne, run } };
