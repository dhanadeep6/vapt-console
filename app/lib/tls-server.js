'use strict';
/*
 * VC VAPT - web server of the console (backend).  VC_HTTPS_V38  VC_SPLIT_V39
 *
 * server.js creates its web server through make(handler).
 *
 * HTTPS (update 38) - .env
 *   VAPT_TLS_CERT=...\cert.pem  VAPT_TLS_KEY=...\key.pem  [VAPT_TLS_KEY_PASS=]  [VAPT_TLS_CA=...\chain.pem]
 *   or VAPT_TLS_PFX=...\console.pfx  VAPT_TLS_PFX_PASS=...
 *   VAPT_TLS=off                     back to http://
 *   VAPT_HTTP_REDIRECT_PORT=8080     extra http port that only redirects to https
 *   VAPT_TLS_HSTS=on                 Strict-Transport-Security (trusted certificate only)
 *
 * Frontend on another server (update 39) - .env
 *   VAPT_TRUSTED_PROXY=192.0.2.3      IP(s) of the frontend gateway / IIS server. Requests from these IPs carry the
 *                                    real user IP in X-Forwarded-For (used for sign-in lockout and the audit log)
 *   VAPT_ALLOWED_CLIENTS=192.0.2.3    optional: ONLY these IPs (plus this server itself) may open the backend.
 *                                    Everyone else is sent to VAPT_PUBLIC_URL (pages) or gets 403 (API).
 *   VAPT_PUBLIC_URL=https://vapt.example.local   the address users should use (the frontend)
 * Values are re-read every 30 seconds (no restart needed for these three).
 *
 * Check:  node app\lib\tls-server.js --check
 */
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');

let ROOT;
try { ROOT = require('./paths').root; } catch { ROOT = null; }
if (!ROOT) ROOT = path.join(__dirname, '..', '..');
const env = () => { try { return require('./mailer').loadEnv(); } catch { return process.env; } };
const abs = (p) => (path.isAbsolute(p) ? p : path.join(ROOT, p));
const on = (v) => /^(1|true|yes|on)$/i.test(String(v || '').trim());
const off = (v) => /^(0|false|no|off)$/i.test(String(v || '').trim());
const clean = (v) => String(v || '').trim().replace(/^"(.*)"$/, '$1');

// ------------------------------------------------------------------ HTTPS options
function options(e = env()) {
  if (off(e.VAPT_TLS)) return null;
  const pfx = clean(e.VAPT_TLS_PFX), cert = clean(e.VAPT_TLS_CERT), key = clean(e.VAPT_TLS_KEY);
  if (!pfx && !(cert && key)) {
    if (on(e.VAPT_TLS)) throw new Error('VAPT_TLS=on but no certificate is configured (VAPT_TLS_CERT + VAPT_TLS_KEY, or VAPT_TLS_PFX).');
    return null;
  }
  const o = { minVersion: 'TLSv1.2' };
  let src;
  try {
    if (pfx) { src = abs(pfx); o.pfx = fs.readFileSync(src); if (e.VAPT_TLS_PFX_PASS) o.passphrase = clean(e.VAPT_TLS_PFX_PASS); }
    else {
      src = abs(cert); o.cert = fs.readFileSync(src); o.key = fs.readFileSync(abs(key));
      if (e.VAPT_TLS_KEY_PASS) o.passphrase = clean(e.VAPT_TLS_KEY_PASS);
      if (e.VAPT_TLS_CA) o.ca = fs.readFileSync(abs(clean(e.VAPT_TLS_CA)));
    }
  } catch (err) { throw new Error(`HTTPS certificate file could not be read: ${err.message}`); }
  try { tls.createSecureContext(o); } catch (err) { throw new Error(`HTTPS certificate in ${src} is not usable (key does not match, or wrong password): ${err.message}`); }
  o.__source = src;
  return o;
}

// ------------------------------------------------------------------ frontend gateway support (VC_SPLIT_V39)
const normIp = (ip) => {
  let s = String(ip || '').trim();
  if (s.startsWith('[')) s = s.slice(1, s.indexOf(']'));               // [::1]:443
  else if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(s)) s = s.replace(/:\d+$/, ''); // 10.0.0.1:5123 (IIS ARR)
  return s.replace(/^::ffff:/i, '').toLowerCase();
};
const list = (v) => String(v || '').split(/[,; ]+/).map(normIp).filter(Boolean);
const LOCAL = ['127.0.0.1', '::1'];
let pol = null;
function policy() {
  if (pol && Date.now() - pol.at < 30000) return pol;
  const e = env();
  const proxies = list(e.VAPT_TRUSTED_PROXY);
  const allowed = list(e.VAPT_ALLOWED_CLIENTS);
  let pub = clean(e.VAPT_PUBLIC_URL).replace(/\/+$/, '');
  if (pub && !/^https?:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(pub)) { console.error(`[split] VAPT_PUBLIC_URL ignored (use https://host[:port]): ${pub}`); pub = ''; }
  pol = { at: Date.now(), proxies, allowed: allowed.length ? [...new Set([...allowed, ...proxies, ...LOCAL])] : [], pub };
  return pol;
}
function guard(handler) {
  return (req, res) => {
    const p = policy();
    const remote = normIp(req.socket && req.socket.remoteAddress);
    if (p.allowed.length && !p.allowed.includes(remote)) {
      const u = String(req.url || '/');
      if (p.pub && req.method === 'GET' && !u.startsWith('/api/')) { res.writeHead(302, { Location: `${p.pub}${u.startsWith('/') ? u : '/'}` }); res.end(); return; }
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: `Direct access to this server is not allowed.${p.pub ? ` Use ${p.pub}` : ''}` }));
      return;
    }
    if (p.proxies.includes(remote)) {
      const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (xff.length) req.vcClientIp = normIp(xff[xff.length - 1]);
      const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
      if (proto === 'https' || proto === 'http') req.vcProto = proto;
      // VC_IIS_V40: IIS / ARR sends the address the user opened in X-Forwarded-Host
      const fh = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
      if (fh && /^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$/.test(fh)) { req.vcBackendHost = req.headers.host; req.headers.host = fh; }
    }
    return handler(req, res);
  };
}

// ------------------------------------------------------------------ http -> https redirect port
let redirectServer = null;
function startRedirect(e) {
  const port = Number(e.VAPT_HTTP_REDIRECT_PORT);
  if (!port || redirectServer) return;
  let s = {};
  try { s = require('./settings').load(); } catch { /* defaults */ }
  const httpsPort = Number(s.port) || 0;
  if (!httpsPort || port === httpsPort) { console.log('[https] VAPT_HTTP_REDIRECT_PORT ignored (same as the console port)'); return; }
  redirectServer = http.createServer((req, res) => {
    const u = String(req.url || '/').startsWith('/') ? req.url : '/';
    const p = policy();
    let target;
    if (p.pub) target = `${p.pub}${u}`;
    else {
      const hostname = String(req.headers.host || 'localhost').replace(/:\d+$/, '');
      const safe = /^[A-Za-z0-9.-]+$|^\[[0-9A-Fa-f:.]+\]$/.test(hostname) ? hostname : 'localhost';
      target = `https://${safe}:${httpsPort}${u}`;
    }
    res.writeHead(301, { Location: target, 'Content-Type': 'text/plain' });
    res.end(`Moved to ${target}\n`);
  });
  redirectServer.on('error', (err) => { console.error(`[https] redirect port ${port} not available: ${err.message}`); redirectServer = null; });
  redirectServer.listen(port, s.host || '0.0.0.0', () => console.log(`[https] http port ${port} redirects to https`));
}

/** Drop-in replacement for http.createServer(handler). */
function make(handler) {
  const e = env();
  const h = guard(handler);
  const p = policy();
  if (p.proxies.length) console.log(`[split] trusted frontend gateway(s): ${p.proxies.join(', ')}`);
  if (p.allowed.length) console.log(`[split] only these clients may connect: ${p.allowed.join(', ')}${p.pub ? ` - others are sent to ${p.pub}` : ''}`);
  const o = options(e); // throws on a broken certificate - never falls back to http silently
  if (!o) { console.log('[https] HTTPS is not configured - the console runs on http://'); return http.createServer(h); }
  const src = o.__source; delete o.__source;
  const hsts = on(e.VAPT_TLS_HSTS);
  const server = https.createServer(o, (req, res) => {
    if (hsts) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    return h(req, res);
  });
  server.on('tlsClientError', () => { /* ignore */ });
  console.log(`[https] HTTPS on (TLS 1.2+), certificate ${src}`);
  startRedirect(e);
  return server;
}

module.exports = { make, options, _test: { normIp, guard, policy: () => { pol = null; return policy(); } } };

if (require.main === module) {
  (async () => {
    const e = env();
    const p = policy();
    console.log(`Frontend gateway (VAPT_TRUSTED_PROXY):  ${p.proxies.join(', ') || '(not set)'}`);
    console.log(`Allowed clients (VAPT_ALLOWED_CLIENTS): ${p.allowed.length ? p.allowed.join(', ') : '(not set - everybody may connect)'}`);
    console.log(`Public URL (VAPT_PUBLIC_URL):           ${p.pub || '(not set)'}`);
    let o;
    try { o = options(e); } catch (err) { console.log(`HTTPS: ERROR - ${err.message}`); process.exit(1); }
    if (!o) { console.log('HTTPS: not configured - backend runs on http://'); process.exit(0); }
    const src = o.__source; delete o.__source;
    const srv = https.createServer(o, (q, r) => r.end('ok'));
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const sock = tls.connect({ host: '127.0.0.1', port: srv.address().port, rejectUnauthorized: false, servername: 'localhost' });
    await new Promise((r, j) => { sock.once('secureConnect', r); sock.once('error', j); });
    const c = sock.getPeerCertificate();
    const days = Math.floor((Date.parse(c.valid_to) - Date.now()) / 86400e3);
    console.log(`HTTPS: OK (${sock.getProtocol()})  file ${src}`);
    console.log(`  subject ${c.subject && c.subject.CN}   issuer ${c.issuer && c.issuer.CN}`);
    console.log(`  names   ${c.subjectaltname || '(none)'}`);
    console.log(`  valid   ${c.valid_to} (${days} days)`);
    sock.end(); srv.close();
  })().catch((err) => { console.log(`HTTPS: ERROR - ${err.message}`); process.exit(1); });
}
