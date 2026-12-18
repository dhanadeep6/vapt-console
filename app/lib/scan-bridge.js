'use strict';
/*
 * VC VAPT update 51 - passes /api/v50/* from the console to the deep-scan engine (v50\service.cjs).   VC_V50_BRIDGE_V51
 *
 * The browser only talks to the console. server.js calls handle() AFTER its own checks (session / API token, same-origin,
 * feature switches and administrator-only actions). The engine trusts the forwarded user only with the shared key:
 *   V50_URL=http://127.0.0.1:8798        where the engine listens (keep it on this computer)
 *   V50_BRIDGE_KEY=<64 hex characters>   the same .env is read by the console and the engine
 * Before a scan request the console's asset list is copied to the engine, so new assets can be deep-scanned.
 */
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.resolve(__dirname, '..', '..');
let envCache = null;
function envVal(k) {
  if (process.env[k]) return process.env[k];
  const f = path.join(ROOT, '.env');
  let st = 0;
  try { st = fs.statSync(f).mtimeMs; } catch { return ''; }
  if (!envCache || envCache.st !== st) {
    const v = {};
    try {
      for (const l of fs.readFileSync(f, 'utf8').split(/\r?\n/)) {
        const m = l.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
        if (m) v[m[1]] = m[2].replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
      }
    } catch { /* none */ }
    envCache = { st, v };
  }
  return envCache.v[k] || '';
}
const target = () => {
  const u = new URL(envVal('V50_URL') || 'http://127.0.0.1:8798');
  if (u.protocol !== 'http:' || u.hostname !== '127.0.0.1' || u.username || u.password) throw Object.assign(new Error('V50_URL must be http://127.0.0.1:<port> (the engine runs on this computer)'), { status: 500 });
  return u;
};

function forward({ method, path: p, ident, body, timeout = 120000 }) {
  return new Promise((resolve, reject) => {
    const u = target();
    const headers = {
      Accept: 'application/json', 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest',
      'X-Vapt-Bridge-Key': envVal('V50_BRIDGE_KEY'), 'X-Vapt-User': ident.user, 'X-Vapt-Name': encodeURIComponent(ident.name || ident.user),
      'X-Vapt-Role': ident.role, 'X-Vapt-Ip': String(ident.ip || '').slice(0, 64),
    };
    if (body) headers['Content-Length'] = Buffer.byteLength(body);
    const r = http.request({ host: u.hostname, port: Number(u.port) || 80, path: p, method, headers, timeout }, (res) => {
      const chunks = []; let n = 0;
      res.on('data', (c) => { n += c.length; if (n <= 50 * 1024 * 1024) chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, type: res.headers['content-type'] || 'application/json; charset=utf-8', body: Buffer.concat(chunks) }));
      res.on('error', reject);
    });
    r.on('timeout', () => r.destroy(Object.assign(new Error('The deep-scan engine did not answer in time'), { code: 'ETIMEDOUT' })));
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

function readBody(req, max = 65536) {
  return new Promise((resolve, reject) => {
    let n = 0; const parts = [];
    req.on('data', (c) => { n += c.length; if (n > max) { reject(Object.assign(new Error('Request too large'), { status: 413 })); req.destroy(); } else parts.push(c); });
    req.on('end', () => resolve(parts.length ? Buffer.concat(parts) : null));
    req.on('error', reject);
  });
}

const list = (v) => (Array.isArray(v) ? v : String(v || '').split(/[;\r\n]+/)).map((x) => String(x).trim()).filter(Boolean);
async function syncAssets(store, ident) {
  const assets = store.assets.list().map((a) => ({
    id: String(a.id), name: String(a.name || a.id).slice(0, 200), host: String(a.host || a.name || a.id).slice(0, 255), os: String(a.os || 'windows').toLowerCase().slice(0, 40),
    tags: a.tags ? String(a.tags).slice(0, 4000) : null, exe_paths: JSON.stringify(list(a.exePaths)),
    // VC_V55_CRED: same connection settings as the console's normal scan (login, WinRM HTTPS, DPAPI credential blob)
    ...(() => { let full = null; try { full = store.assets.get(a.id, true); } catch { full = null; }
      return { username: String((full && full.username) || a.username || '').slice(0, 200), use_ssl: (full ? full.useSsl : a.useSsl) ? 1 : 0, secret_blob: full && full.username && full.secretBlob ? String(full.secretBlob) : '' }; })(),
  }));
  const r = await forward({ method: 'POST', path: '/api/v50/bridge/assets', ident, body: JSON.stringify({ assets }) });
  if (r.status !== 200) {
    let msg = `HTTP ${r.status}`;
    try { msg = JSON.parse(r.body.toString('utf8')).error || msg; } catch { /* keep */ }
    throw Object.assign(new Error(`Could not copy the asset list to the deep-scan engine: ${msg}`), { status: 503 });
  }
  return assets.length;
}

// VC_V531_SCOPE: dashboards and hidden groups also apply to the deep-scan data.
const SCOPED = new Set(['/api/v50/summary', '/api/v50/alerts', '/api/v50/endpoints', '/api/v50/files', '/api/v50/history']);
/** Asset ids for this request: ?board= (any user) or the groups a normal user may see. null = everything. Throws 403/404. */
function scopeFor(req, url, auth) {
  let scope;
  try { scope = require('./dashboards/scope'); } catch { return null; } // update 53 not installed
  const admin = auth.isAdmin(req);
  const board = url.searchParams.get('board');
  try {
    if (board) return scope.boardAssetIds(board, admin);
    return admin ? null : scope.visibleAssetIds(false);
  } catch (e) { throw Object.assign(new Error(e.message), { status: e.code || 400 }); }
}
/** Path for the engine: browser values for board/assets are never passed on; the bridge sets assets itself. */
function scopedPath(pathname, url, allowed) {
  const q = new URLSearchParams(url.search);
  q.delete('board'); q.delete('assets');
  if (allowed && SCOPED.has(pathname)) {
    const a = q.get('asset');
    if (a && !allowed.has(a)) throw Object.assign(new Error('Server not found'), { status: 404 });
    q.set('assets', [...allowed].join(','));
  }
  const s = q.toString();
  return `${pathname}${s ? `?${s}` : ''}`;
}

/** Handles one /api/v50/* request (already authorised by server.js). */
async function handle(req, res, pathname, url, { auth, store, send }) {
  try {
    if (!auth.isAdmin(req)) return send(res, 403, {error:'Administrator session required'});
    if (/^\/api\/v50\/(bridge|auth)(\/|$)/.test(pathname)) return send(res, 404, { error: 'Not found' });
    const key = envVal('V50_BRIDGE_KEY');
    if (!/^[a-f0-9]{64}$/i.test(key)) return send(res, 503, { error: 'Deep scan is disabled. Configure the optional local engine and shared key.' });
    const who = auth.whoami(req);
    if (!who.user) return send(res, 401, { error: 'Sign in first' });
    const ident = { user: who.user || 'console-user', name: who.name || who.user || 'Console user', role: who.role === 'admin' ? 'admin' : 'user',
      ip: String(req.vcClientIp || (req.socket && req.socket.remoteAddress) || '').replace(/^::ffff:/, '') };
    if (!['GET', 'POST'].includes(req.method)) return send(res, 405, { error: 'Method not allowed' });
    const body = req.method === 'POST' ? await readBody(req) : null;
    const allowed = scopeFor(req, url, auth); // VC_V531_SCOPE
    if (req.method === 'POST' && pathname === '/api/v50/scan-requests' && allowed) {
      let ids = [];
      try { ids = JSON.parse(body ? body.toString('utf8') : '{}').assetIds || []; } catch { ids = []; }
      if (Array.isArray(ids) && ids.some((x) => !allowed.has(String(x)))) return send(res, 404, { error: 'Server not found' });
    }
    if (req.method === 'POST' && pathname === '/api/v50/scan-requests') await syncAssets(store, ident);
    else if (Date.now() - (handle.lastSync || 0) > 5 * 60000) { handle.lastSync = Date.now(); syncAssets(store, ident).catch(() => { handle.lastSync = 0; }); } // VC_V55_SYNC: daily scans use current credentials
    const r = await forward({ method: req.method, path: req.method === 'GET' ? scopedPath(pathname, url, allowed) : `${pathname}${url.search || ''}`, ident, body });
    res.statusCode = r.status;
    res.setHeader('Content-Type', r.type);
    res.end(r.body);
  } catch (e) {
    const down = ['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH'].includes(e.code);
    if (!res.headersSent) send(res, e.status || (down ? 503 : 502), { error: down ? 'The optional local deep-scan service is unavailable. Check the service and its configured address.' : e.message, engineDown: down });
  }
}

module.exports = { handle, _test: { forward, syncAssets, envVal, scopedPath } };

module.exports.configured = () => { try { target(); return /^[a-f0-9]{64}$/i.test(envVal('V50_BRIDGE_KEY')); } catch { return false; } };
