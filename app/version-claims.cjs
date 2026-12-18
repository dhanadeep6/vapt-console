'use strict';
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const http = require('http');
const https = require('https');
const crypto = require('crypto');

const KINDS = {
  'not-present': 'Version not present on the server',
  'already-current': 'Server already runs the current / fixed version',
};
const MAX_FILE_CLAIMS = 5000;
// VC_V53_CLAIMS: decisions. Codes stay within the existing NVARCHAR(10) status column.
const STATUSES = ['pending', 'approved', 'rejected', 'waiting', 'moreinfo'];
const OPEN_STATES = ['pending', 'waiting', 'moreinfo']; // still waiting for a final decision
const DECISIONS = { approved: 'approved', rejected: 'rejected', waiting: 'waiting', moreinfo: 'moreinfo' };

module.exports = function createVersionClaims(opts = {}) {
  const dataDir = opts.dataDir || process.env.VC_DATA_DIR || path.join(process.cwd(), 'data');
  const root = opts.root || path.resolve(dataDir, '..');

  const log = (m) => { try { (opts.log || console.log)(`[version-claims] ${m}`); } catch { /* ignore */ } };


  // ---------------------------------------------------------------- helpers
  const line = (v, max) => String(v ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, max);
  const text = (v, max) => String(v ?? '').replace(/\r\n?/g, '\n').replace(/[\u0000-\u0009\u000b-\u001f\u007f]+/g, ' ').replace(/\n{3,}/g, '\n\n').trim().slice(0, max);
  const fail = (status, message) => Object.assign(new Error(message), { status, expose: true });
  const iso = (d) => { if (!d) return ''; const x = d instanceof Date ? d : new Date(d); return Number.isNaN(x.getTime()) ? String(d) : x.toISOString(); };
  function send(res, code, obj) {
    if (res.headersSent) return true;
    const b = JSON.stringify(obj);
    res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Length': Buffer.byteLength(b) });
    res.end(b);
    return true;
  }
  function readBody(req) {
    if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return Promise.resolve(req.body);
    return new Promise((resolve, reject) => {
      let n = 0;
      const parts = [];
      req.on('data', (c) => { n += c.length; if (n > 32768) { reject(fail(413, 'Request too large')); req.destroy(); } else parts.push(c); });
      req.on('end', () => {
        if (!parts.length) return resolve({});
        try { resolve(JSON.parse(Buffer.concat(parts).toString('utf8'))); } catch { reject(fail(400, 'Invalid JSON')); }
      });
      req.on('error', reject);
    });
  }
  function clientIp(req) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    return line(req.vcClientIp || fwd || (req.socket && req.socket.remoteAddress) || '', 64).replace(/^::ffff:/, '');
  }
  function me(req) {
    if (typeof opts.getMe === 'function') return Promise.resolve().then(() => opts.getMe(req)).catch(() => null);
    return new Promise((resolve) => {
      const sock = req.socket || {};
      const lib = sock.encrypted ? https : http;
      const headers = { accept: 'application/json' };
      for (const k of ['cookie', 'x-api-token', 'authorization']) if (req.headers[k]) headers[k] = req.headers[k];
      const r = lib.request({ host: '127.0.0.1', port: sock.localPort, path: '/api/me', method: 'GET', headers, timeout: 5000, rejectUnauthorized: false }, (x) => {
        const chunks = [];
        x.on('data', (d) => chunks.push(d));
        x.on('end', () => { if (x.statusCode !== 200) return resolve(null); try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { resolve(null); } });
      });
      r.on('timeout', () => r.destroy());
      r.on('error', () => resolve(null));
      r.end();
    });
  }
  const pub = (c) => { const { ip, history, ...rest } = c; return rest; };
  /** VC_V53_CLAIMS: list filters - a status, 'open' (not decided yet), 'active' / 'deactivated' (approved claims), 'all'. */
  const statusMatch = (c, f) => !f || f === 'all' || (f === 'open' ? OPEN_STATES.includes(c.status)
    : f === 'active' ? c.status === 'approved' && c.isActive !== false : f === 'deactivated' ? c.status === 'approved' && c.isActive === false : c.status === f);
  const stripBom = (s) => s.replace(/^\uFEFF/, '');

  const records = require('./lib/db');
  const active = () => fileStore;
  const fileStore = (() => {
    let chain = Promise.resolve();
    const locked = (fn) => { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; };
    async function load() {
      return records.readDocument('claims') || {claims: []};
    }
    async function save(db) { records.writeDocument('claims', db); }
    return {
      get name() { return records.backend(); },
      describe: records.backend,
      async ready() { await load(); },
      async list(status) { const db = await load(); return db.claims.filter((x) => statusMatch(x, status)).slice().reverse(); },
      async byFinding(assetId, cve, comp) { const db = await load(); return db.claims.filter((x) => x.assetId === assetId && (!cve || x.cve === cve) && (comp === null || x.component === comp)).slice(-50).reverse(); },
      async pending() { const db = await load(); return db.claims.filter((x) => x.status === 'pending').length; },
      async get(id) { const db = await load(); return db.claims.find((x) => x.id === id) || null; },
      async events(id) { const db = await load(); const c = db.claims.find((x) => x.id === id); return c && Array.isArray(c.history) ? c.history.slice().reverse() : []; },
      async approvedActive() { const db = await load(); return db.claims.filter((x) => x.status === 'approved' && x.isActive !== false); },
      insert: (claim) => locked(async () => {
        const db = await load();
        if (db.claims.some((x) => OPEN_STATES.includes(x.status) && x.assetId === claim.assetId && x.cve === claim.cve && x.component === claim.component)) throw fail(409, 'A claim for this finding is already waiting for approval');
        db.claims.push(claim);
        if (db.claims.length > MAX_FILE_CLAIMS) { let extra = db.claims.length - MAX_FILE_CLAIMS; db.claims = db.claims.filter((c) => { if (extra > 0 && c.status !== 'pending') { extra--; return false; } return true; }); }
        await save(db);
        return claim;
      }),
      decide: (id, patch) => locked(async () => {
        const db = await load();
        const c = db.claims.find((x) => x.id === id);
        if (!c) throw fail(404, 'Claim not found');
        if (!OPEN_STATES.includes(c.status)) throw fail(409, `This claim was already ${c.status}`);
        const old = c.status;
        Object.assign(c, patch);
        if (patch.status === 'approved') { c.isActive = true; c.approvedVersion = c.installedVersion || ''; }
        (c.history = c.history || []).push({ type: patch.status, oldStatus: old, newStatus: patch.status, note: patch.decisionNote || '', actor: patch.decidedBy, at: patch.decidedAt });
        await save(db);
        return c;
      }),
      setActive: (id, active, info) => locked(async () => {
        const db = await load();
        const c = db.claims.find((x) => x.id === id);
        if (!c) throw fail(404, 'Claim not found');
        if (c.status !== 'approved') throw fail(409, 'Only approved claims can be switched on or off');
        if ((c.isActive !== false) === !!active) throw fail(409, `This claim is already ${active ? 'active' : 'deactivated'}`);
        c.isActive = !!active;
        if (!active) Object.assign(c, { deactivatedAt: new Date().toISOString(), deactivatedReason: info.reason || '', deactivatedScanId: info.scanId || '', detectedVersion: info.newVersion || '' });
        (c.history = c.history || []).push({ type: active ? 'reactivated' : (info.auto ? 'deactivated_version_change' : 'deactivated_manual'), note: info.reason || '', actor: info.actor || '', oldVersion: info.oldVersion || '', newVersion: info.newVersion || '', at: new Date().toISOString() });
        await save(db);
        return c;
      }),
      reply: (id, textIn, name) => locked(async () => {
        const db = await load();
        const c = db.claims.find((x) => x.id === id);
        if (!c) throw fail(404, 'Claim not found');
        if (c.status !== 'moreinfo') throw fail(409, 'The administrator did not ask for more information on this claim');
        c.comment = `${c.comment}\n\n[More information from ${name}, ${new Date().toISOString().slice(0, 16).replace('T', ' ')}] ${textIn}`.slice(0, 2000);
        c.status = 'pending';
        (c.history = c.history || []).push({ type: 'note', oldStatus: 'moreinfo', newStatus: 'pending', note: textIn, actor: name, at: new Date().toISOString() });
        await save(db);
        return c;
      }),
    };
  })();


  // ---------------------------------------------------------------- routes
  async function create(req, res) {
    const b = await readBody(req);
    const kind = line(b.kind, 20);
    if (!KINDS[kind]) throw fail(400, 'Choose "Version not present" or "Already on the current version"');
    const c = {
      assetId: line(b.assetId, 64), assetName: line(b.assetName, 120), cve: line(b.cve, 80), component: line(b.component, 200),
      installedVersion: line(b.installedVersion, 120), fixedVersion: line(b.fixedVersion, 200), actualVersion: line(b.actualVersion, 120),
      comment: text(b.comment, 2000), name: line(b.name, 80),
    };
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(c.assetId) || !c.cve || !c.component) throw fail(400, 'assetId, cve and component are required');
    if (c.name.length < 2) throw fail(400, 'Enter your name');
    if (c.comment.length < 10) throw fail(400, 'Explain the claim (at least 10 characters)');
    if (kind === 'already-current' && !c.actualVersion) throw fail(400, 'Enter the version that is actually installed');
    const claim = { id: crypto.randomUUID(), kind, ...c, status: 'pending', createdAt: new Date().toISOString(), ip: clientIp(req) };
    await active().insert(claim);
    if (typeof opts.audit === 'function') { try { opts.audit('version-claim.add', `${c.assetName || c.assetId} ${c.cve} ${c.component}: ${KINDS[kind]} (by ${c.name})`); } catch { /* ignore */ } }
    return send(res, 201, pub(claim));
  }

  async function decide(req, res, admin) {
    const b = await readBody(req);
    const id = line(b.id, 64);
    const decision = DECISIONS[b.decision] || null;
    if (!id || !decision) throw fail(400, 'id and decision (approved, rejected, waiting or moreinfo) are required');
    const note = text(b.note, 1000);
    if (decision === 'rejected' && note.length < 3) throw fail(400, 'Give a reason for rejecting');
    if (decision === 'waiting' && note.length < 3) throw fail(400, 'Say what the server is waiting for (e.g. the vendor update)');
    if (decision === 'moreinfo' && note.length < 3) throw fail(400, 'Say what information is needed');
    const nextReviewAt = /^\d{4}-\d{2}-\d{2}$/.test(String(b.nextReviewAt || '')) ? String(b.nextReviewAt) : '';
    const c = await active().decide(id, {
      status: decision, decidedAt: new Date().toISOString(), decidedBy: line(admin.user, 64) || 'administrator',
      decisionNote: note, reviewSaved: decision === 'approved' && !!b.reviewSaved, reviewStatus: decision === 'approved' && b.reviewSaved ? line(b.reviewStatus, 60) : '',
      expectedVersion: line(b.expectedVersion, 120), nextReviewAt, vendorReference: line(b.vendorReference, 400),
    });
    if (typeof opts.audit === 'function') { try { opts.audit(`version-claim.${decision}`, `${c.assetName || c.assetId} ${c.cve} ${c.component} (by ${c.decidedBy})`); } catch { /* ignore */ } }
    return send(res, 200, c);
  }

  /** Returns true when the request was a version-claims request (and has been answered). */
  async function handle(req, res) {
    const url = new URL(req.originalUrl || req.url, 'http://local');
    const p = url.pathname.replace(/\/+$/, '');
    if (!p.startsWith('/api/version-claims') && !p.startsWith('/api/admin/version-claims')) return false;
    try {
      const s = active();
      if (p === '/api/version-claims' && req.method === 'GET') {
        const q = url.searchParams;
        const assetId = q.get('assetId') || '', cve = q.get('cve') || '', comp = q.get('component');
        if (!assetId) throw fail(400, 'assetId is required');
        return send(res, 200, { items: (await s.byFinding(assetId, cve, comp)).map(pub), kinds: KINDS });
      }
      if (p === '/api/version-claims' && req.method === 'POST') return await create(req, res);
      if (p === '/api/version-claims/count' && req.method === 'GET') return send(res, 200, { pending: await s.pending() });
      if (p === '/api/version-claims/reply' && req.method === 'POST') { // VC_V53_CLAIMS: answer to "more information needed"
        const b = await readBody(req);
        const id = line(b.id, 64), msg = text(b.comment, 1000), name = line(b.name, 80);
        if (!id) throw fail(400, 'id is required');
        if (name.length < 2) throw fail(400, 'Enter your name');
        if (msg.length < 5) throw fail(400, 'Write the information the administrator asked for');
        const c = await s.reply(id, msg, name);
        if (typeof opts.audit === 'function') { try { opts.audit('version-claim.reply', `${c.assetName || c.assetId} ${c.cve} (by ${name})`); } catch { /* ignore */ } }
        return send(res, 200, pub(c));
      }
      if (p.startsWith('/api/admin/version-claims')) {
        const m = await me(req);
        if (!m || m.role !== 'admin') throw fail(403, 'Administrator sign-in required');
          if (p === '/api/admin/version-claims/export' && req.method === 'GET') { // VC_VC_EXPORT: Excel, 3 sheets (administrators only - checked above)
            const { buildWorkbook } = require(path.join(__dirname, 'lib', 'scan', 'claims-export.js'));
            const all = await s.list('all');
            const buf = buildWorkbook(all);
            if (typeof opts.audit === 'function') { try { opts.audit('version-claim.export', all.length + ' claim(s) by ' + (m.user || 'administrator')); } catch { /* ignore */ } }
            res.writeHead(200, {
              'Content-Type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
              'Content-Disposition': 'attachment; filename="vapt-version-claims-' + new Date().toISOString().slice(0, 10) + '.xlsx"',
              'Content-Length': buf.length, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
            });
            res.end(buf);
            return true;
          }
        if (p === '/api/admin/version-claims' && req.method === 'GET') {
          const items = await s.list(url.searchParams.get('status') || '');
          return send(res, 200, { items, kinds: KINDS, pending: await s.pending(), storage: s.name, storageText: s.describe() });
        }
        if (p === '/api/admin/version-claims/decide' && req.method === 'POST') return await decide(req, res, m);
        if (p === '/api/admin/version-claims/events' && req.method === 'GET') return send(res, 200, { items: await s.events(line(url.searchParams.get('id'), 64)) }); // VC_V53_CLAIMS
        if (p === '/api/admin/version-claims/active' && req.method === 'POST') { // VC_V53_CLAIMS: deactivate / reactivate an approved claim
          const b = await readBody(req);
          const id = line(b.id, 64), on = !!b.active, why = text(b.note, 400);
          if (!id) throw fail(400, 'id is required');
          if (!on && why.length < 3) throw fail(400, 'Give a reason for deactivating');
          const c = await s.setActive(id, on, { reason: why, actor: line(m.user, 64) || 'administrator' });
          if (typeof opts.audit === 'function') { try { opts.audit(`version-claim.${on ? 'reactivate' : 'deactivate'}`, `${c.assetName || c.assetId} ${c.cve} (by ${m.user || 'administrator'})`); } catch { /* ignore */ } }
          return send(res, 200, c);
        }
      }
      return send(res, 404, { error: 'Not found' });
    } catch (e) {
      if (!e.expose) log(`error: ${e.stack || e.message}`);
      return send(res, e.status || 500, { error: e.expose ? e.message : `Version claims failed: ${e.message}` });
    }
  }

  /** Used by --check and the installer: checks the active record store. */
  async function check() {
    const s = active();
    await s.ready();
    const items = await s.list('all');
    return { storage: s.name, where: s.describe(), claims: items.length, pending: items.filter((x) => x.status === 'pending').length };
  }

  /** VC_V53_CLAIMS: used by the scanner (claims-overlay.js) when a scan finds a new version for an approved claim. */
  async function deactivateForVersionChange(id, info) { return active().setActive(id, false, { ...info, auto: true, actor: 'scanner' }); }

  return { handle, check, kinds: KINDS, deactivateForVersionChange, store: () => active() };
};

if (require.main === module) {
  const dataDir = path.join(__dirname, '..', 'data');
  const vc = module.exports({ dataDir, root: path.join(__dirname, '..') });
  vc.check().then((r) => {
    console.log(`Storage : ${r.storage === 'mssql' ? 'SQL Server' : 'SQLite'}`);
    console.log(`Where   : ${r.where}`);
    console.log(`Claims  : ${r.claims} (${r.pending} waiting for approval)`);
    process.exit(0);
  }, (e) => { console.error(`FAILED: ${e.message}`); process.exit(1); });
}
