'use strict';
/*
 * VC VAPT - data exposure audit (READ-ONLY).            VC_EXPOSURE_AUDIT_V1
 *
 * Looks for important data that is reachable outside the application, on THIS server and (optionally) through the
 * IIS frontend. It only reads: GET requests to the console's own ports, file permission reads (icacls), Windows
 * listings (ports, firewall, shares, processes). It never signs in, never changes a file, setting or firewall rule,
 * and never prints a password, token or key value (only names, lengths and masked hints).
 *
 *   node exposure-audit.cjs [console folder] [--frontend-url=https://frontend-host/vapt] [--frontend-path=\\host\D$\site]
 *                           [--ports=8091,8790] [--migration=D:\VAPT-migration] [--out=<report folder>]
 *
 * Output: report-<time>.txt / .json / .csv next to this file. Run the Command Prompt AS ADMINISTRATOR so file
 * permissions and process owners can be read.
 */
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const tls = require('node:tls');
const os = require('node:os');
const { spawnSync } = require('node:child_process');

// ------------------------------------------------------------------ arguments
const argv = process.argv.slice(2);
const opt = (k) => { const a = argv.find((x) => x.startsWith(`--${k}=`)); return a ? a.slice(k.length + 3) : ''; };
const ROOT = path.resolve(argv.find((a) => !a.startsWith('--')) || 'D:\\Applications\\VC-Vulnerability-Console-v3');
const MIGRATION = opt('migration') || 'D:\\VAPT-migration';
const FRONT_URL = opt('frontend-url').replace(/\/+$/, '');
const FRONT_PATH = opt('frontend-path');
const EXTRA_PORTS = opt('ports').split(',').map((x) => Number(x.trim())).filter((n) => n > 0 && n < 65536);
const IS_WIN = process.platform === 'win32';
const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, '').replace('T', '-');

// ------------------------------------------------------------------ findings
const findings = [];
const out = [];
const log = (s = '') => { out.push(s); console.log(s); };
const ORDER = { FAIL: 0, WARN: 1, INFO: 2, PASS: 3 };
function add(level, area, what, evidence, fix = '') {
  findings.push({ level, area, what, evidence: String(evidence || '').slice(0, 600), fix });
  const tag = { FAIL: '[FAIL]', WARN: '[WARN]', INFO: '[INFO]', PASS: '[ OK ]' }[level];
  log(`${tag} ${area}: ${what}${evidence ? `\n        ${String(evidence).slice(0, 300).replace(/\n/g, '\n        ')}` : ''}`);
}
const mask = (v) => { const s = String(v || ''); return s.length <= 4 ? '****' : `${s.slice(0, 2)}${'*'.repeat(Math.min(8, s.length - 4))}${s.slice(-2)} (${s.length} chars)`; };

// ------------------------------------------------------------------ .env (values used only internally)
function parseEnv(file) {
  const v = {};
  try {
    for (const line of fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/)) {
      const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
      if (m) v[m[1]] = m[2].replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
    }
  } catch { /* none */ }
  return v;
}
const ENV = parseEnv(path.join(ROOT, '.env'));
const DATA = path.resolve(ROOT, ENV.VC_DATA_DIR || 'data');
const SECRET_NAME = /(PASS(WORD)?|PWD|SECRET|TOKEN|KEY|CRED)/i;

// ------------------------------------------------------------------ PowerShell helper (Windows only)
function ps(cmd, timeout = 180000) {
  if (!IS_WIN) return null;
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command',
    `$ErrorActionPreference='SilentlyContinue'; ${cmd} | ConvertTo-Json -Depth 4 -Compress`], { encoding: 'utf8', timeout, windowsHide: true, maxBuffer: 64 * 1024 * 1024 });
  const t = (r.stdout || '').trim();
  if (!t) return [];
  try { const j = JSON.parse(t); return Array.isArray(j) ? j : [j]; } catch { return null; }
}

// ------------------------------------------------------------------ raw HTTP(S) GET (no URL normalisation: '..' is sent as written)
function rawGet({ host, port, useTls, servername, pth, headers = {} }) {
  return new Promise((resolve) => {
    const chunks = []; let size = 0; let done = false; let cert = null;
    const finish = (err) => {
      if (done) return; done = true;
      try { sock.destroy(); } catch { /* ignore */ }
      if (err && !chunks.length) return resolve({ status: 0, error: err.message || String(err), cert });
      const raw = Buffer.concat(chunks).toString('latin1');
      const i = raw.indexOf('\r\n\r\n');
      const head = i >= 0 ? raw.slice(0, i) : raw;
      const body = i >= 0 ? raw.slice(i + 4) : '';
      const lines = head.split('\r\n');
      const status = Number((lines[0].match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/) || [])[1] || 0);
      const h = {};
      for (const l of lines.slice(1)) { const k = l.indexOf(':'); if (k > 0) { const n = l.slice(0, k).trim().toLowerCase(); const v = l.slice(k + 1).trim(); h[n] = h[n] ? `${h[n]}\n${v}` : v; } }
      let b = body;
      if (/chunked/i.test(h['transfer-encoding'] || '')) { // join chunks so the evidence text is readable
        let o = '', i2 = 0;
        while (i2 < b.length) { const e = b.indexOf('\r\n', i2); if (e < 0) break; const n = parseInt(b.slice(i2, e), 16); if (!n) break; o += b.slice(e + 2, e + 2 + n); i2 = e + 2 + n + 2; }
        b = o;
      }
      resolve({ status, headers: h, body: b.slice(0, 200000), cert });
    };
    const req = `GET ${pth} HTTP/1.1\r\nHost: ${servername || host}${[80, 443].includes(port) ? '' : `:${port}`}\r\nUser-Agent: VC-exposure-audit/1 (read-only)\r\nAccept: */*\r\n${Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join('')}Connection: close\r\n\r\n`;
    let sock;
    if (useTls) {
      sock = tls.connect({ host, port, servername: net.isIP(servername || '') ? undefined : (servername || undefined), rejectUnauthorized: false, timeout: 8000 }, () => {
        cert = { authorized: sock.authorized, error: sock.authorizationError ? String(sock.authorizationError) : '', protocol: sock.getProtocol(), validTo: (sock.getPeerCertificate() || {}).valid_to || '' };
        sock.write(req);
      });
    } else {
      sock = net.connect({ host, port, timeout: 8000 }, () => sock.write(req));
    }
    sock.on('data', (c) => { size += c.length; if (size <= 400000) chunks.push(c); else finish(); });
    sock.on('end', () => finish());
    sock.on('close', () => finish());
    sock.on('timeout', () => finish(new Error('timeout')));
    sock.on('error', (e) => finish(e));
  });
}
/** Detects whether a port speaks HTTPS or HTTP. */
async function detect(host, port, servername) {
  const t = await rawGet({ host, port, useTls: true, servername, pth: '/' });
  if (t.status) return { useTls: true, cert: t.cert };
  const p = await rawGet({ host, port, useTls: false, servername, pth: '/' });
  if (p.status) return { useTls: false };
  return null;
}

const SENSITIVE_JSON = /"(password|passwd|pwd|secret|secret_blob|token|api_?key|apiToken|credential|private_?key|bridge_?key|smtp_pass|connectionString)"\s*:\s*"[^"]{4,}"/i;
const DATA_JSON = /"(cve|asset_?id|host|items|findings|totals|assets)"\s*:/i;

// ------------------------------------------------------------------ 1. listening ports
async function portsSection() {
  log(''); log('== 1. Listening ports and network exposure ==');
  const listeners = ps("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess");
  const procs = ps("Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine");
  if (!listeners || !procs) { add('INFO', 'Ports', 'Not Windows or PowerShell not available - port list skipped', ''); return []; }
  const byPid = new Map(procs.map((p) => [p.ProcessId, p]));
  const interesting = listeners.filter((l) => {
    const p = byPid.get(l.OwningProcess) || {};
    return /^(node|sqlservr|w3wp)\.exe$/i.test(p.Name || '') || EXTRA_PORTS.includes(Number(l.LocalPort));
  });
  const seen = new Map();
  for (const l of interesting) {
    const k = Number(l.LocalPort);
    const p = byPid.get(l.OwningProcess) || {};
    const e = seen.get(k) || { port: k, addrs: new Set(), proc: p.Name || '?', pid: l.OwningProcess, cmd: String(p.CommandLine || '').replace(/\s+/g, ' ').slice(0, 160) };
    e.addrs.add(String(l.LocalAddress));
    seen.set(k, e);
  }
  // firewall: inbound allow rules that open these ports
  const ports = [...seen.keys()];
  let fw = [];
  if (ports.length) {
    fw = ps(`$p=@(${ports.join(',')}); Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | ForEach-Object { $r=$_; $pf=$r | Get-NetFirewallPortFilter; $af=$r | Get-NetFirewallAddressFilter; $ap=$r | Get-NetFirewallApplicationFilter; [pscustomobject]@{ Name=$r.DisplayName; Profile=[string]$r.Profile; Port=[string]$pf.LocalPort; Proto=[string]$pf.Protocol; Remote=($af.RemoteAddress -join ','); Program=[string]$ap.Program } } | Where-Object { ($_.Port -eq 'Any' -and $_.Program -match 'node\\.exe|sqlservr\\.exe') -or ($p | Where-Object { $_ -in ($r.Port -split ',') }) -or ($_.Port -split ',' | Where-Object { $_ -in $p }) }`, 300000) || [];
  }
  const list = [];
  for (const e of [...seen.values()].sort((a, b) => a.port - b.port)) {
    const addrs = [...e.addrs];
    const loopOnly = addrs.every((a) => a === '127.0.0.1' || a === '::1');
    const rules = fw.filter((r) => String(r.Port).split(',').includes(String(e.port)) || (r.Port === 'Any' && new RegExp(e.proc.replace('.', '\\.'), 'i').test(r.Program || '')));
    const ev = `${e.proc} pid ${e.pid} on ${addrs.join(', ')}:${e.port}${rules.length ? ` | firewall allow: ${rules.map((r) => `"${r.Name}" from ${r.Remote || 'Any'}`).join('; ')}` : ' | no inbound allow rule found'}\n${e.cmd}`;
    const isEngine = String(ENV.V50_PORT || '8798') === String(e.port);
    if (loopOnly) add('PASS', 'Ports', `Port ${e.port} (${e.proc}) only listens on this computer`, ev);
    else if (isEngine) add('FAIL', 'Ports', `Deep-scan engine port ${e.port} listens on the network`, ev, 'Set V50_HOST=127.0.0.1 in .env and restart the engine. Only the console needs to reach it.');
    else if (/sqlservr/i.test(e.proc)) add(rules.some((r) => !r.Remote || /Any/i.test(r.Remote)) ? 'WARN' : 'INFO', 'Ports', `SQL Server port ${e.port} listens on the network`, ev, 'If only this server uses the VAPT database: allow TCP ' + e.port + ' only from the servers that need it (firewall Remote address), or set SQL Server to listen on 127.0.0.1. Force encryption in SQL Server Configuration Manager.');
    else add(rules.some((r) => !r.Remote || /^Any$/i.test(r.Remote)) ? 'WARN' : 'INFO', 'Ports', `Port ${e.port} (${e.proc}) listens on the network`, ev, `If users must come through the IIS frontend: limit the firewall rule for TCP ${e.port} to the IIS server IP, and set VAPT_ALLOWED_CLIENTS=<IIS IP> in .env.`);
    list.push({ port: e.port, proc: e.proc, loopOnly, addrs });
  }
  if (!list.length) add('INFO', 'Ports', 'No node / SQL Server listeners found', 'Is the console running?');
  return list;
}

// ------------------------------------------------------------------ 2. what an anonymous client can read
const API_PROBES = [
  ['/api/assets', 'asset list (host names, users)'], ['/api/findings?limit=1', 'findings'], ['/api/dashboard', 'dashboard numbers'],
  ['/api/reports/findings.csv', 'CSV export of all findings'], ['/api/jobs', 'scan jobs'], ['/api/settings', 'settings'], ['/api/audit', 'audit log'],
  ['/api/admin/version-claims', 'version claims (admin)'], ['/api/admin/dashboards/config', 'dashboard settings (admin)'], ['/api/schedules', 'schedules'],
  ['/api/v50/alerts', 'security alerts'], ['/api/v50/files?limit=1', 'file inventory'], ['/api/v50/endpoints', 'URLs / applications'], ['/api/v50/summary', 'security summary'],
];
const FILE_PROBES = [
  '/.env', '/data/app.sqlite', '/package.json', '/.git/HEAD', '/logs/app.log', '/data/admin-users.json', '/data/version-claims.json',
  '/static/../.env', '/static/..%2f..%2f.env', '/static/..%5c..%5c.env', '/vapt/static/..%2f..%2f..%2f.env', '/vapt/static/%2e%2e/%2e%2e/.env',
  '/static/../../data/app.sqlite', '/vapt/static/..%2f..%2flib%2fserver.js', '/web.config', '/static/..%2fweb.config',
];
async function probeBase({ label, host, port, useTls, servername, prefix = '' }) {
  log(''); log(`== 2. ${label}: what can be read WITHOUT signing in (${useTls ? 'https' : 'http'}://${servername || host}:${port}${prefix}) ==`);
  const g = (p, headers) => rawGet({ host, port, useTls, servername, pth: `${prefix}${p}`, headers });
  // transport
  if (!useTls) add(port === 80 ? 'WARN' : 'FAIL', label, `Port ${port} uses plain HTTP`, 'Passwords, session cookies and scan data travel unencrypted on the network.', 'Configure VAPT_TLS_CERT / VAPT_TLS_KEY (console) or an HTTPS binding (IIS). Keep plain HTTP only as a redirect.');
  else {
    const h = await g('/api/health');
    const c = h.cert || {};
    if (c.authorized) add('PASS', label, `TLS certificate is trusted (${c.protocol}, valid to ${c.validTo})`, '');
    else add('WARN', label, `TLS certificate is not trusted by this server (${c.protocol || '?'})`, c.error, 'Use a certificate from the company CA with the server\'s DNS name. Users who click through certificate warnings can be intercepted.');
  }
  // APIs
  for (const [p, what] of API_PROBES) {
    const r = await g(p);
    if (!r.status) { add('INFO', label, `${p}: no answer`, r.error); continue; }
    const body = r.body || '';
    if (r.status === 200 && (DATA_JSON.test(body) || /csv/i.test(r.headers['content-type'] || '') || body.length > 200)) {
      add('FAIL', label, `${p} returns ${what} WITHOUT signing in (HTTP 200, ${body.length} bytes)`, body.slice(0, 160).replace(/\s+/g, ' '),
        p.startsWith('/api/v50') ? 'The deep-scan engine/bridge must reject requests without a session or bridge key. Check V50_BRIDGE_KEY and that the engine is bound to 127.0.0.1.'
          : 'Require sign-in for protected routes.');
    } else if ([401, 403].includes(r.status)) add('PASS', label, `${p} refused without sign-in (HTTP ${r.status})`, '');
    else add('INFO', label, `${p}: HTTP ${r.status}`, body.slice(0, 120).replace(/\s+/g, ' '));
    if (r.status === 200 && SENSITIVE_JSON.test(body)) add('FAIL', label, `${p} answer contains a password/secret/token field with a value`, (body.match(SENSITIVE_JSON) || [''])[0].replace(/:\s*"([^"]+)"/, (m, v) => `: "${mask(v)}"`), 'Never return secrets in API answers; return only "is set: yes/no".');
  }
  // open endpoints: what do they reveal?
  for (const p of ['/api/health', '/api/me']) {
    const r = await g(p);
    if (r.status === 200) {
      const b = r.body || '';
      const leaks = [];
      if (/[A-Z]:\\\\|[A-Z]:\\/.test(b)) leaks.push('Windows paths');
      if (/"(version|node|nodeVersion)"\s*:/.test(b)) leaks.push('software versions');
      if (SENSITIVE_JSON.test(b)) leaks.push('secret-named field');
      add(leaks.length ? 'WARN' : 'PASS', label, `${p} is open (expected) ${leaks.length ? `and shows: ${leaks.join(', ')}` : 'and shows nothing sensitive'}`, leaks.length ? b.slice(0, 200).replace(/\s+/g, ' ') : '', leaks.length ? 'Return only status (ok / not ok) from public endpoints.' : '');
    }
  }
  // files and path traversal
  let fileFails = 0;
  for (const p of FILE_PROBES) {
    const r = await g(p);
    const b = r.body || '';
    const looks = r.status === 200 && (/^[A-Z_][A-Z0-9_]*\s*=/m.test(b) || /^SQLite format 3/.test(b) || /^ref:\s*refs\//m.test(b) || /"name"\s*:\s*"vc|require\(|<configuration>/i.test(b) || /"users"\s*:/.test(b));
    if (looks) { fileFails++; add('FAIL', label, `${p} downloads a server file WITHOUT signing in`, b.slice(0, 80).replace(/[^\x20-\x7e]/g, '.'), 'Static file serving must stay inside the web folder: reject any path containing .. or encoded %2e%2e / %2f / %5c after decoding, and never serve the console root.'); }
  }
  if (!fileFails) add('PASS', label, `${FILE_PROBES.length} file and path-traversal probes (.env, app.sqlite, .git, logs, web.config, ..%2f) were all refused`, '');
  // headers of a page and of an API answer
  const page = await g(prefix ? '/dashboard' : '/vapt/dashboard');
  const login = page.status >= 300 && page.status < 400 ? await g(prefix ? '/login' : '/vapt/login') : page;
  const api = await g('/api/me', { Origin: 'https://evil.example' });
  headerChecks(label, useTls, login, api);
}
function headerChecks(label, useTls, page, api) {
  const ph = page.headers || {}, ah = api.headers || {};
  const has = (h, k) => Object.prototype.hasOwnProperty.call(h, k);
  // caching
  const cc = String(ah['cache-control'] || '');
  if (/no-store/i.test(cc)) add('PASS', label, 'API answers send Cache-Control: no-store (browser and proxies do not keep scan data on disk)', cc);
  else add('WARN', label, `API answers do not send Cache-Control: no-store (now: "${cc || 'none'}")`, 'The browser may keep JSON with findings/assets in its disk cache after sign-out (Edge cache folder on the user PC).', 'Send "Cache-Control: no-store" and "Pragma: no-cache" on every /api answer (server.js send()) and on shell.html. In IIS also add it for /vapt/api.');
  const pcc = String(ph['cache-control'] || '');
  if (page.status === 200 && !/no-store|no-cache|private/i.test(pcc)) add('INFO', label, `Pages are cacheable (Cache-Control: "${pcc || 'none'}")`, 'Pages contain no data themselves (data comes from /api) - low risk.');
  // cookies
  const cookies = [ph['set-cookie'], ah['set-cookie']].filter(Boolean).join('\n').split('\n').filter(Boolean);
  for (const c of cookies) {
    const name = c.split('=')[0];
    const miss = [];
    if (!/;\s*httponly/i.test(c)) miss.push('HttpOnly');
    if (useTls && !/;\s*secure/i.test(c)) miss.push('Secure');
    if (!/;\s*samesite=(strict|lax)/i.test(c)) miss.push('SameSite');
    add(miss.length ? 'WARN' : 'PASS', label, `Cookie ${name}${miss.length ? ` is missing ${miss.join(', ')}` : ' has HttpOnly, Secure and SameSite'}`, '', miss.length ? 'Set the session cookie with HttpOnly; Secure; SameSite=Strict; Path=/ (auth.cookie()).' : '');
  }
  if (!cookies.length) add('INFO', label, 'No cookie was set to an anonymous visitor (session cookie flags are checked by the browser check)', '');
  // security headers on the page
  if (page.status) {
    if (useTls && !has(ph, 'strict-transport-security')) add('WARN', label, 'No Strict-Transport-Security (HSTS) header', '', 'Set VAPT_TLS_HSTS=on when the certificate is trusted (console) / add HSTS in IIS.');
    if (!has(ph, 'content-security-policy')) add('WARN', label, 'No Content-Security-Policy header on pages', '', 'Add a CSP (default-src \'self\'; frame-ancestors \'none\').');
    if (!/nosniff/i.test(ph['x-content-type-options'] || '')) add('WARN', label, 'No X-Content-Type-Options: nosniff', '', 'Add X-Content-Type-Options: nosniff.');
    if (!has(ph, 'x-frame-options') && !/frame-ancestors/i.test(ph['content-security-policy'] || '')) add('WARN', label, 'Page can be framed by another site (no X-Frame-Options / frame-ancestors)', '', 'Add X-Frame-Options: DENY or CSP frame-ancestors \'none\'.');
    const sv = [ph.server, ph['x-powered-by'], ph['x-aspnet-version']].filter(Boolean).join(' | ');
    if (/\d/.test(sv)) add('WARN', label, 'Server software and version are shown in headers', sv, 'IIS: remove Server / X-Powered-By (requestFiltering removeServerHeader="true", customHeaders remove X-Powered-By).');
    if (!has(ph, 'referrer-policy')) add('INFO', label, 'No Referrer-Policy header', '', 'Add Referrer-Policy: same-origin so page addresses are not sent to other sites.');
  }
  // CORS
  const acao = ah['access-control-allow-origin'];
  if (acao && (acao === '*' || /evil\.example/.test(acao))) add('FAIL', label, `API allows other websites to read it (Access-Control-Allow-Origin: ${acao}${ah['access-control-allow-credentials'] ? ', with credentials' : ''})`, '', 'Remove CORS headers from the API; the frontend is same-origin through IIS.');
  else add('PASS', label, 'API does not allow other websites to read it (no permissive CORS)', '');
}

// ------------------------------------------------------------------ 3. files on disk
const BROAD = /^(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|NT AUTHORITY\\INTERACTIVE|[^\\]+\\Domain Users|BUILTIN\\Remote Desktop Users)$/i;
function aclOf(file) {
  if (!IS_WIN) return null;
  const r = spawnSync('icacls', [file], { encoding: 'utf8', windowsHide: true });
  if (r.status !== 0) return null;
  const aces = [];
  for (const raw of (r.stdout || '').split(/\r?\n/)) {
    const line = raw.startsWith(file) ? raw.slice(file.length) : raw;
    const m = line.trim().match(/^(.+?):((?:\([A-Z,]+\))+)$/);
    if (!m) continue;
    const flags = (m[2].match(/\(([A-Z,]+)\)/g) || []).map((x) => x.slice(1, -1));
    if (flags.includes('IO')) continue; // inherit-only: not on this object
    const rights = flags.filter((x) => !['OI', 'CI', 'I', 'NP', 'IO'].includes(x)).join(',').split(',');
    aces.push({ who: m[1].trim(), rights });
  }
  return aces;
}
const canRead = (r) => r.some((x) => ['F', 'M', 'RX', 'R', 'GR', 'GA', 'RD'].includes(x));
const canWrite = (r) => r.some((x) => ['F', 'M', 'W', 'WD', 'AD', 'GW', 'GA'].includes(x));
function walk(dir, depth, acc, max = 20000) {
  if (depth < 0 || acc.length > max) return acc;
  let items = [];
  try { items = fs.readdirSync(dir, { withFileTypes: true }); } catch { return acc; }
  for (const it of items) {
    const p = path.join(dir, it.name);
    if (it.isDirectory()) { if (!/^(node_modules|\.git|feeds|runtime|downloads)$/i.test(it.name)) walk(p, depth - 1, acc, max); }
    else acc.push(p);
  }
  return acc;
}
const SECRET_FILE = /(^\.env($|\.)|\.env$|\.(pem|key|pfx|p12|sqlite|sqlite3|db|bak)$|\.sqlite\.|admin-users\.json$|version-claims\.json$|secrets?\.json$|credential)/i;
function filesSection() {
  log(''); log('== 3. Important data stored as files (who can read them) ==');
  const roots = [ROOT, MIGRATION].filter((d) => fs.existsSync(d));
  const all = roots.flatMap((d) => walk(d, 6, []));
  const secretFiles = all.filter((f) => SECRET_FILE.test(path.basename(f)));
  // TLS key from .env
  for (const k of ['VAPT_TLS_KEY', 'VAPT_TLS_PFX']) if (ENV[k] && fs.existsSync(ENV[k])) secretFiles.push(ENV[k]);
  // old copies of .env
  const envCopies = all.filter((f) => path.basename(f) !== '.env.example' && /^\.env\..+|\.env\.(bak|old|pre)/i.test(path.basename(f)) || (/\.env$/i.test(f) && path.resolve(f) !== path.join(ROOT, '.env')));
  if (envCopies.length) add('WARN', 'Files', `${envCopies.length} old copy/copies of .env (they contain the same passwords and keys)`, envCopies.slice(0, 12).map((f) => f).join('\n'),
    'Move them into one admin-only folder (e.g. D:\\VAPT-secure-backups, icacls /inheritance:r /grant Administrators:F /grant SYSTEM:F) or delete the ones you no longer need. Rotate any password that was in a copy someone else could read.');
  const dbCopies = all.filter((f) => /\.sqlite(\.|$)|\.sqlite-(wal|shm)$/i.test(f) && !/regional-advisories|snapshot/i.test(f));
  if (dbCopies.length > 1) add('INFO', 'Files', `${dbCopies.length} SQLite database files/copies (scan data, host names, findings)`, dbCopies.slice(0, 8).join('\n'), 'Archive obsolete backups outside the application directory after you have confirmed the compacted database works.');
  if (!IS_WIN) { add('INFO', 'Files', 'Not Windows - permissions not checked', `${secretFiles.length} secret-bearing files found`); return; }
  let broadRead = 0;
  for (const f of [...new Set(secretFiles)].slice(0, 400)) {
    const acl = aclOf(f);
    if (!acl) { add('INFO', 'Files', `Could not read permissions of ${f}`, 'Run as administrator'); continue; }
    const bad = acl.filter((a) => BROAD.test(a.who) && canRead(a.rights));
    if (bad.length) { broadRead++; add('FAIL', 'Files', `${f} can be READ by ${bad.map((a) => `${a.who} (${a.rights.join(',')})`).join(', ')}`, '', `icacls "${f}" /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" "<service account>:R"   (Administrators, SYSTEM, the account that runs the console)`); }
  }
  if (!broadRead && secretFiles.length) add('PASS', 'Files', `${new Set(secretFiles).size} files with secrets or scan data are not readable by Everyone / Users / Domain Users`, '');
  // code folders writable by normal users = anyone can change what runs as the service account
  for (const f of ['app\\lib\\server.js', 'v50\\service.cjs', 'app\\web\\shell.html', '.env'].map((x) => path.join(ROOT, x)).filter((x) => fs.existsSync(x))) {
    const acl = aclOf(f) || [];
    const bad = acl.filter((a) => BROAD.test(a.who) && canWrite(a.rights));
    if (bad.length) add('FAIL', 'Files', `${f} can be CHANGED by ${bad.map((a) => `${a.who} (${a.rights.join(',')})`).join(', ')}`, 'Any local user could add code that runs with the console\'s account and reads all data.',
      `icacls "${ROOT}" /remove:g "*S-1-5-32-545" /T   then   icacls "${ROOT}" /grant "*S-1-5-32-545:(OI)(CI)RX"   (Users read-only; test the console afterwards)`);
  }
}

// ------------------------------------------------------------------ 4. secrets written in plain text files / logs
const SECRET_LINE = /(PASS(WORD)?|PASSWD|PWD|SECRET|TOKEN|BRIDGE_KEY|API_?KEY|Authorization|x-api-token|Set-Cookie|vc_sess)\s*["']?\s*[=:]\s*["']?(?!REDACTED|process\.env|\$\{|null|undefined|true|false|''|"")([^\s"',;]{6,})/i;
function secretsSection() {
  log(''); log('== 4. Passwords / tokens written in plain-text files and logs ==');
  const files = [ROOT, MIGRATION].filter((d) => fs.existsSync(d)).flatMap((d) => walk(d, 6, []))
    .filter((f) => /\.(log|txt|json|md|ps1|cmd|bat|config|xml|ini|csv|js|cjs|mjs|html)$/i.test(f) && !/node_modules|[\\/]feeds[\\/]|regional-advisories|[\\/]security-audit[\\/]|[\\/]v54[\\/]|[\\/]v54\.js$|exposure-audit|exposure-report-|browser-check/i.test(f));
  const hits = [];
  for (const f of files) {
    let st; try { st = fs.statSync(f); } catch { continue; }
    if (st.size > 8 * 1024 * 1024) continue;
    let t; try { t = fs.readFileSync(f, 'utf8'); } catch { continue; }
    const lines = t.split(/\r?\n/);
    for (let i = 0; i < lines.length && hits.length < 500; i++) {
      const m = lines[i].match(SECRET_LINE);
      if (!m) continue;
      const v = m[3];
      if (v.startsWith('/') || /^(string|number|boolean|object|function|required|optional|password|secret|token|your|example|xxx+|\*+|<.*>)$/i.test(v) || /^[A-Za-z_.]+\(/.test(v) || /^(req|res|e|r|b|s|this|env|cfg|opts?)\./.test(v)) continue;
      hits.push({ f, line: i + 1, key: m[1], v });
    }
  }
  const logs = hits.filter((h) => /\.(log|txt|csv)$/i.test(h.f));
  const other = hits.filter((h) => !/\.(log|txt|csv)$/i.test(h.f));
  if (logs.length) add('FAIL', 'Secrets', `${logs.length} line(s) in logs/reports look like a password, token or session value`, logs.slice(0, 10).map((h) => `${h.f}:${h.line}  ${h.key} = ${mask(h.v)}`).join('\n'), 'Remove those lines (or the old log files), find which code wrote them and stop logging headers / passwords. Rotate the exposed value.');
  if (other.length) add('WARN', 'Secrets', `${other.length} line(s) in code/config/scripts look like a written-in password or key (please check each)`, other.slice(0, 12).map((h) => `${h.f}:${h.line}  ${h.key} = ${mask(h.v)}`).join('\n'), 'Move real secrets into .env (admin-only permissions) and read them from process.env. Example values can stay.');
  if (!hits.length) add('PASS', 'Secrets', `${files.length} text files checked - no written-in passwords or tokens found`, '');
}

// ------------------------------------------------------------------ 5. shares, accounts, settings
function systemSection() {
  log(''); log('== 5. Network shares, service accounts and settings ==');
  const shares = ps("Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object { $s=$_; [pscustomobject]@{ Name=$s.Name; Path=$s.Path; Access=((Get-SmbShareAccess -Name $s.Name | ForEach-Object { \"$($_.AccountName)=$($_.AccessRight)\" }) -join '; ') } }");
  if (shares) {
    const low = (s) => String(s || '').toLowerCase().replace(/\\+$/, '');
    const hit = shares.filter((s) => s.Path && [ROOT, MIGRATION, DATA].some((d) => low(d).startsWith(low(s.Path)) || low(s.Path).startsWith(low(d))));
    for (const s of hit) add(/Everyone|Users|Authenticated/i.test(s.Access) ? 'FAIL' : 'WARN', 'Shares', `Folder shared on the network: \\\\${os.hostname()}\\${s.Name} -> ${s.Path}`, s.Access, 'Remove the share (Remove-SmbShare) or limit it to administrators. The console folder holds .env and the scan database.');
    if (!hit.length) add('PASS', 'Shares', 'No network share (other than admin shares like D$) exposes the console, data or backup folders', shares.map((s) => `${s.Name}=${s.Path}`).join(', '));
  }
  const owners = ps("Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | ForEach-Object { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner; [pscustomobject]@{ Pid=$_.ProcessId; User=\"$($o.Domain)\\$($o.User)\"; Cmd=$_.CommandLine } }");
  for (const o of owners || []) {
    const which = /v50|service\.cjs/i.test(o.Cmd || '') ? 'deep-scan engine' : /main\.js|START/i.test(o.Cmd || '') ? 'console' : 'node process';
    if (/SYSTEM|\\Administrator$/i.test(o.User)) add('WARN', 'Accounts', `${which} (pid ${o.Pid}) runs as ${o.User}`, String(o.Cmd || '').slice(0, 140), 'Run it as a dedicated service account with only the rights it needs (read the app folder, write data/logs, scan targets).');
    else add('INFO', 'Accounts', `${which} (pid ${o.Pid}) runs as ${o.User}`, String(o.Cmd || '').slice(0, 140));
  }
  // settings (values shown only when they are not secret)
  for (const k of Object.keys(ENV).filter((x) => /SQL.*ENCRYPT$/i.test(x))) {
    if (!/^(true|on|1|yes|strict)$/i.test(ENV[k])) add('WARN', 'Settings', `${k}=${ENV[k]}`, 'Scan data and the SQL password travel unencrypted to SQL Server.', `Set ${k}=true (and a trusted SQL Server certificate).`);
    else add('PASS', 'Settings', `${k}=${ENV[k]}`, '');
  }
  for (const k of Object.keys(ENV).filter((x) => /TRUST_?SERVER_?CERT/i.test(x))) if (/^(true|1|yes)$/i.test(ENV[k])) add('INFO', 'Settings', `${k}=${ENV[k]}`, 'Encryption without certificate check.', 'Install a trusted certificate on SQL Server and set it to false.');
  if (!ENV.VAPT_ALLOWED_CLIENTS) add('INFO', 'Settings', 'VAPT_ALLOWED_CLIENTS is not set', 'Any computer that can reach the console port can open it directly (bypassing IIS).', 'Set VAPT_ALLOWED_CLIENTS=<IIS server IP> once the frontend is the only way in.');
  if (ENV.SMTP_AUTH && !/^(true|on|1|starttls|tls)$/i.test(ENV.SMTP_SECURE || ENV.SMTP_STARTTLS || '')) add('INFO', 'Settings', 'E-mail is sent without TLS', 'Report e-mails (findings, host names) travel unencrypted to the mail server.', 'Set SMTP_SECURE / SMTP_STARTTLS if the mail server supports it.');
  const secrets = Object.keys(ENV).filter((k) => SECRET_NAME.test(k) && ENV[k]);
  add('INFO', 'Settings', `.env holds ${secrets.length} secret value(s)`, secrets.join(', '), 'Keep .env readable only by Administrators, SYSTEM and the service account (see section 3).');
}

// ------------------------------------------------------------------ 6. IIS frontend folder
function frontendFolder() {
  if (!FRONT_PATH) return;
  log(''); log(`== 6. IIS frontend folder ${FRONT_PATH} ==`);
  if (!fs.existsSync(FRONT_PATH)) { add('INFO', 'Frontend', 'Folder not reachable', FRONT_PATH); return; }
  const files = walk(FRONT_PATH, 4, []);
  const bad = files.filter((f) => !/\.(js|css|html|svg|png|jpe?g|gif|webp|ico|woff2?)$/i.test(f) && !/web\.config$/i.test(f));
  if (bad.length) add('WARN', 'Frontend', `${bad.length} file(s) in the public web folder are not web files`, bad.slice(0, 15).join('\n'), 'Only deploy app\\web. Remove .env, .json, .sqlite, .md, .ps1, backups and logs from the IIS folder.');
  else add('PASS', 'Frontend', `${files.length} files in the IIS folder - only web files and web.config`, '');
}

// ------------------------------------------------------------------ main
(async () => {
  log('VC VAPT - data exposure audit (READ-ONLY: nothing is changed, no values of secrets are shown)');
  log(`Server: ${os.hostname()}   Console folder: ${ROOT}   Time: ${new Date().toString()}`);
  const listeners = await portsSection();
  const fqdn = (() => { const r = IS_WIN ? spawnSync('powershell.exe', ['-NoProfile', '-Command', '[System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName'], { encoding: 'utf8', windowsHide: true }) : null; return ((r && r.stdout) || os.hostname()).trim(); })();
  const nodePorts = new Set([...listeners.filter((l) => /node/i.test(l.proc)).map((l) => l.port), ...EXTRA_PORTS]);
  if (!IS_WIN && !nodePorts.size) for (const k of ['V50_PORT']) if (ENV[k]) nodePorts.add(Number(ENV[k]));
  for (const port of [...nodePorts].sort((a, b) => a - b)) {
    const l = listeners.find((x) => x.port === port);
    const host = l && l.loopOnly ? '127.0.0.1' : '127.0.0.1';
    const d = await detect(host, port, fqdn);
    if (!d) { add('INFO', `Port ${port}`, 'No HTTP answer', ''); continue; }
    const label = String(ENV.V50_PORT || '8798') === String(port) ? `Deep-scan engine :${port}` : `Node app :${port}`;
    await probeBase({ label, host, port, useTls: d.useTls, servername: fqdn });
  }
  if (FRONT_URL) {
    const u = new URL(FRONT_URL);
    const port = Number(u.port) || (u.protocol === 'https:' ? 443 : 80);
    await probeBase({ label: 'IIS frontend', host: u.hostname, port, useTls: u.protocol === 'https:', servername: u.hostname, prefix: u.pathname.replace(/\/+$/, '') });
  }
  filesSection();
  secretsSection();
  systemSection();
  frontendFolder();
  const n = (lv) => findings.filter((f) => f.level === lv).length;
  log('');
  log(`SUMMARY  FAIL ${n('FAIL')}   WARN ${n('WARN')}   OK ${n('PASS')}   INFO ${n('INFO')}`);
  log('FAIL = important data can be reached or changed outside the application now. WARN = weakness to fix. See "fix" in the report.');
  const OUTDIR = opt('out') || __dirname; // VC_DC_AUDIT: Deploy Console collects the report from --out
  fs.mkdirSync(OUTDIR, { recursive: true });
  const base = path.join(OUTDIR, `exposure-report-${stamp}`);
  const sorted = findings.slice().sort((a, b) => ORDER[a.level] - ORDER[b.level]);
  fs.writeFileSync(`${base}.txt`, `${out.join('\r\n')}\r\n\r\n== HOW TO FIX (FAIL and WARN) ==\r\n${sorted.filter((f) => f.fix && ['FAIL', 'WARN'].includes(f.level)).map((f, i) => `${i + 1}. [${f.level}] ${f.area}: ${f.what}\r\n   Fix: ${f.fix}`).join('\r\n')}\r\n`);
  fs.writeFileSync(`${base}.json`, JSON.stringify({ server: os.hostname(), root: ROOT, at: new Date().toISOString(), findings: sorted }, null, 1));
  const q = (s) => `"${String(s || '').replace(/"/g, '""').replace(/\r?\n/g, ' | ')}"`;
  fs.writeFileSync(`${base}.csv`, `\ufeffLevel,Area,Finding,Evidence,Fix\r\n${sorted.map((f) => [f.level, f.area, f.what, f.evidence, f.fix].map(q).join(',')).join('\r\n')}\r\n`);
  log(`Report: ${base}.txt / .csv / .json  (no secret values inside)`);
  process.exitCode = n('FAIL') ? 2 : 0;
})().catch((e) => { log(`FAIL ${e.stack || e.message}`); process.exitCode = 1; });
