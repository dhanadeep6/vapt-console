'use strict';
const http = require('node:http');
const vcTls = require('./tls-server'); // VC_HTTPS_V38: https when a certificate is set in .env
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib'); // VC_PERF_V17
const paths = require('./paths');
const settings = require('./settings');
const store = require('./store');
const jobs = require('./scan/jobs');
const feeds = require('./feeds/manager');
const snap = require('./feeds/snapshot');
const bundle = require('./feeds/bundle');
const reports = require('./reports');
const reportExport = require('./report-export'); // VC_REPORTS_V13
const jobMail = require('./job-mail'); // VC_JOB_MAIL_V141
const secrets = require('./secrets');
const { schedules } = require('./scheduler');
const { open, audit } = require('./db');
const pkg = require('../../package.json');
const auth = require('./auth'); // VC_ADMIN_V30
const features = require('./features'); // VC_ADMIN_V30
const v50Bridge = require('./scan-bridge'); // VC_V51: /api/v50/* -> deep-scan engine
const scope = require('./dashboards/scope'); // VC_V53_SCOPE: dashboards and group visibility
/** Asset ids the caller may see (null = all). Set once per request in createServer. */
const seen = (req) => (req.vcVisible === undefined ? (auth.isAdmin(req) ? null : scope.visibleAssetIds(false)) : req.vcVisible);
const scanAssetOk = (req, scanId) => { const v = seen(req); if (!v) return true; const r = open().prepare('SELECT asset_id FROM scans WHERE id = ?').get(scanId); return !r || v.has(r.asset_id); };
// VC_VC_V42: use the existing data folder and session lookup.
const versionClaims = require('../version-claims.cjs')({
  dataDir: paths.data,
  getMe: (req) => auth.whoami(req),
  audit,
});
try { require('./auto-mail').start(); } catch (e) { console.error('[auto-mail]', e.message); } // VC_AUTO_MAIL_V34 VC_DAY_CHANGES_V34

const PAGES = ['/', '/dashboard', '/assets', '/scans', '/findings', '/remediation', '/feeds', '/schedules', '/reports', '/settings', '/help', '/admin', '/admin/login', '/security-alerts', '/applications', '/executables', '/requests']; // VC_ADMIN_V30
const PAGE_RE = /^\/(assets|scans|findings)\/[A-Za-z0-9]+$/;
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

class HttpErr extends Error { constructor(code, msg) { super(msg); this.code = code; } }

function secHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy','same-origin');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
  res.setHeader('Cache-Control', 'no-store');
}
function send(res, code, body, type = 'application/json; charset=utf-8') {
  res.statusCode = code;
  res.setHeader('Content-Type', type);
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  // VC_PERF_V17: large text/JSON answers are gzip-compressed (fast level) when the browser accepts it
  const ae = String((res.req && res.req.headers && res.req.headers['accept-encoding']) || '');
  if (code === 200 && /\bgzip\b/i.test(ae) && /json|text|javascript|css|html|csv|xml/i.test(type) && !res.getHeader('Content-Encoding') && Buffer.byteLength(data) > 8192) {
    try { const z = zlib.gzipSync(data, { level: 1 }); res.setHeader('Content-Encoding', 'gzip'); res.setHeader('Vary', 'Accept-Encoding'); return res.end(z); } catch { /* send uncompressed */ }
  }
  res.end(data);
}
/** Streams a generated file (report export) and deletes its temp folder when done. */
function sendFile(res, { file, dir, type, filename }) {
  const cleanup = () => { fs.rm(dir || file, { recursive: true, force: true }, () => {}); };
  let size;
  try { size = fs.statSync(file).size; } catch (e) { cleanup(); return send(res, 500, { error: `Report file missing: ${e.message}` }); }
  res.statusCode = 200;
  res.setHeader('Content-Type', type || 'application/octet-stream');
  res.setHeader('Content-Length', size);
  res.setHeader('Content-Disposition', `attachment; filename="${String(filename || 'report').replace(/[^\w.-]+/g, '_')}"`);
  const rs = fs.createReadStream(file);
  rs.on('error', () => { res.destroy(); cleanup(); });
  res.on('close', cleanup);
  rs.pipe(res);
}
function body(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > 2e6) { chunks.length=0; reject(new HttpErr(413, 'Request too large')); } else chunks.push(c); });
    req.on('end', () => { if (!chunks.length) return resolve({}); try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(new HttpErr(400, 'Invalid JSON')); } });
    req.on('error', reject);
  });
}
function authorized(req) {
  const token = settings.load().apiToken;
  if (!token) return false;
  const a = Buffer.from(String(req.headers['x-api-token'] || '')), b = Buffer.from(token);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
// Basic CSRF defence: state-changing API calls must come from this app's own pages.
function sameOrigin(req) {
  if (req.headers['sec-fetch-site'] === 'cross-site') return false;
  const o = req.headers.origin;
  if (!o) return true;

  try {
    const origin = new URL(o);
    const host = String(req.headers.host || '').toLowerCase();
    // Preserve direct console access.
    const protocol = req.socket?.encrypted ? 'https:' : 'http:';

    return origin.protocol === protocol &&
           origin.host.toLowerCase() === host;

  } catch {
    return false;
  }
}

/** VC_V53_SCOPE: asset ids of the dashboard in ?board= for this caller (main by default; null = all assets, administrators). */
function boardIds(req, url) {
  try { return scope.boardAssetIds(url.searchParams.get('board') || 'main', auth.isAdmin(req)); }
  catch (e) { throw new HttpErr(e.code || 400, e.message); }
}

const routes = [];
const route = (method, pattern, fn) => routes.push({ method, re: new RegExp(`^${pattern.replace(/:(\w+)/g, '(?<$1>[A-Za-z0-9_-]+)')}$`), fn });

// ---------- system ----------
// ---------- VC_REGIONAL_FEEDS_V33B: regional settings (own address, before every other route) ----------
route('GET', '/api/regional-settings', () => require('./regional-config').get());
route('PUT', '/api/regional-settings', async (req) => {
  const b = await body(req);
  const r = require('./regional-config').save(b);
  audit('feeds.regional', `history=${r.historyValue} ${r.historyUnit} (from ${r.fromYear}) file=${r.file}`);
  return r;
});
route('GET', '/api/health', () => ({ ok: true, version: pkg.version, node: process.version }));
route('GET', '/api/dashboard', (req, res, p, url) => ({ ...reports.dashboard(boardIds(req, url)), board: url.searchParams.get('board') || 'main', feed: snap.status(settings.load().feeds.staleDays), feedUpdating: feeds.isRunning(), scanRunning: jobs.isRunning(), privacyMode: settings.load().privacyMode }));
route('GET', '/api/settings', () => ({ settings: settings.publicView(), node: process.version, platform: process.platform, dataDir: paths.data, version: pkg.version,
  proxySupported: Number(process.versions.node.split('.')[0]) > 24 || (Number(process.versions.node.split('.')[0]) === 24 && Number(process.versions.node.split('.')[1]) >= 5) }));
route('PUT', '/api/settings', async (req) => {
  const b = await body(req);
  const cur = settings.load();
  const next = {
    host: b.host ?? cur.host, port: b.port !== undefined ? Number(b.port) : cur.port, privacyMode: b.privacyMode ?? cur.privacyMode,
    apiToken: b.apiToken === undefined || b.apiToken === '********' ? cur.apiToken : String(b.apiToken),
    bundleKey: b.bundleKey === undefined || b.bundleKey === '********' ? cur.bundleKey : String(b.bundleKey),
    feeds: { ...cur.feeds, ...(b.feeds || {}) }, scan: { ...cur.scan, ...(b.scan || {}) },
  };
  for (const k of ['startYear', 'msrcMonths', 'staleDays', 'maxDropPercent']) next.feeds[k] = Number(next.feeds[k]);
  next.feeds.autoUpdate = !!next.feeds.autoUpdate;
  next.feeds.reverifyAfterUpdate = !!next.feeds.reverifyAfterUpdate;
  for (const k of ['concurrency', 'timeoutMinutes']) next.scan[k] = Number(next.scan[k]);
  const saved = settings.save(next);
  audit('settings.save', `mode=${saved.privacyMode} host=${saved.host}:${saved.port}`);
  return { ok: true, restartRequired: saved.host !== cur.host || saved.port !== cur.port };
});
route('POST', '/api/system/restart', (req, res, ctx) => { ctx.after = 'restart'; return { ok: true }; });
route('POST', '/api/system/stop', (req, res, ctx) => { ctx.after = 'stop'; return { ok: true }; });
route('GET', '/api/audit', () => open().prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 300').all());

// ---------- assets ----------
route('GET', '/api/assets', (req) => store.assets.list().filter((a) => { const v = seen(req); return !v || v.has(a.id); }).map((a) => ({ ...a, last: (({ id, status, error, startedAt, summary }) => ({ id, status, error, startedAt, summary }))(store.scans.latest(a.id) || {}) })));
route('POST', '/api/assets', async (req) => { const a = store.assets.save(await body(req)); audit('asset.add', a.name); return a; });
route('GET', '/api/assets/:id', (req, res, { id }) => {
  const a = store.assets.get(id); if (!a) throw new HttpErr(404, 'Asset not found');
  return { asset: a, latest: store.scans.latest(id), latestOk: store.scans.latest(id, true), history: store.scans.history(id) };
});
route('PUT', '/api/assets/:id', async (req, res, { id }) => { const a = store.assets.save(await body(req), id); audit('asset.edit', a.name); return a; });
route('DELETE', '/api/assets/:id', (req, res, { id }) => {
  if (jobs.isRunning()) throw new HttpErr(409, 'Wait until the running scan finishes');
  const a = store.assets.get(id); store.assets.remove(id); audit('asset.delete', a?.name); return { ok: true };
});
route('GET', '/api/asset-groups', (req) => { // VC_GROUP_UI_V21; VC_V53_SCOPE: normal users do not see hidden groups
  const g = require('./asset-groups').all();
  const v = seen(req);
  if (!v) return g;
  const assets = Object.fromEntries(Object.entries(g.assets).filter(([id]) => v.has(id)));
  const keys = new Set(Object.values(assets).map((x) => x.key));
  return { ...g, assets, groups: g.groups.filter((x) => keys.has(x.key) || scope.read().groups[x.key]?.userVisible !== false) };
});
// VC_ASSET_OWNERS_V23: assign assets to a person
route('GET', '/api/asset-owners', () => require('./asset-owners').list(store.assets.list()));
route('POST', '/api/asset-owners', async (req) => {
  const b = await body(req);
  const known = new Set(store.assets.list().map((a) => a.id));
  try { const r = require('./asset-owners').assign(b.assetIds, b.name, b.email, known); audit('asset.owner.assign', `${r.assigned} asset(s) -> ${r.name}`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
route('POST', '/api/asset-owners/clear', async (req) => {
  const b = await body(req);
  try { const r = require('./asset-owners').clear(b.assetIds); audit('asset.owner.clear', `${r.removed} asset(s)`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
// VC_GROUP_EDIT_V25: edit report groups, move assets between groups, rename a person
route('POST', '/api/report-groups', async (req) => {
  const b = await body(req);
  try { const r = require('./report-groups').save(b); audit('report-group.save', `${r.key} "${r.label}" responsible="${r.owner}" to=${r.to.length} cc=${r.cc.length}`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
route('POST', '/api/report-groups/delete', async (req) => {
  const b = await body(req);
  try { const r = require('./report-groups').remove(b.key); audit('report-group.delete', `${r.key} deleted=${r.deleted}`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
route('POST', '/api/report-groups/assign', async (req) => {
  const b = await body(req);
  const known = new Set(store.assets.list().map((a) => a.id));
  try { const r = require('./report-groups').assign(b.assetIds, b.key, known); audit('report-group.assign', `${r.count} asset(s) -> ${r.key || 'automatic'}`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
route('POST', '/api/asset-owners/rename', async (req) => {
  const b = await body(req);
  try { const r = require('./asset-owners').rename(b.from, b.to, b.email); audit('asset.owner.rename', `"${b.from}" -> "${r.name}" (${r.changed})`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
route('POST', '/api/assets/import', async (req) => {
  const b = await body(req);
  const res = { saved: 0, errors: [] };
  for (const line of String(b.csv || '').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^name\s*,/i.test(l))) {
    const [name, host, os, username, ip] = line.split(',').map((x) => (x || '').trim()); // VC_V53_IP: optional 5th column = IP address
    try { store.assets.save({ name, host, os, username, ip }); res.saved++; } catch (e) { res.errors.push(`${line}: ${e.message}`); }
  }
  audit('asset.import', `${res.saved} saved`);
  return res;
});
route('POST', '/api/assets/:id/credential', async (req, res, { id }) => {
  const a = store.assets.get(id); if (!a) throw new HttpErr(404, 'Asset not found');
  const b = await body(req);
  if (!b.username) throw new HttpErr(400, 'Username is required');
  store.assets.save({ ...a, username: b.username }, id);
  store.assets.setSecret(id, await secrets.protect(a.os === 'cisco' ? JSON.stringify({ t: 'cisco', p: String(b.password || ''), e: String(b.enablePassword || '') }) : String(b.password || ''))); // VC_CISCO_V15
  audit('asset.credential.set', a.name);
  return { ok: true };
});
route('DELETE', '/api/assets/:id/credential', (req, res, { id }) => { store.assets.setSecret(id, null); audit('asset.credential.remove', id); return { ok: true }; });
// VC_SWITCH_BULK_V152: add many Cisco switches with one shared credential
route('POST', '/api/switches/bulk', async (req) => {
  if (jobs.isRunning()) throw new HttpErr(409, 'Wait until the running scan finishes');
  const b = await body(req);
  try { return require('./switch-bulk').start(b); } catch (e) { throw new HttpErr(400, e.message); }
});
route('GET', '/api/switches/bulk/:id', (req, res, { id }) => {
  const j = require('./switch-bulk').status(id); if (!j) throw new HttpErr(404, 'Bulk run not found (the app was restarted?)');
  return j;
});
route('POST', '/api/assets/:id/test', async (req, res, { id }) => {
  const a = store.assets.get(id, true); if (!a) throw new HttpErr(404, 'Asset not found');
  const b = await body(req);
  let vcNote = ''; // VC_V53_IP: use the IP address when the host name does not resolve
  try { const pk = await require('./dashboards/host-pick').pick(a); vcNote = pk.note; Object.assign(a, { host: pk.asset.host }); } catch { /* keep the host */ }
  try {
    const r = a.os === 'cisco' ? await require('./collectors/cisco').testCisco(a, !!b.trustHostKey) : a.os === 'windows' ? await require('./collectors/windows').testWindows(a) : await require('./collectors/linux').testLinux(a, !!b.trustHostKey);
    if (b.trustHostKey) audit('asset.hostkey.trust', a.name);
    return { ok: true, result: vcNote ? { note: vcNote, ...(r && typeof r === 'object' ? r : { result: r }) } : r };
  } catch (e) { return { ok: false, error: vcNote ? `${vcNote}\n${e.message}` : e.message }; }
});

// ---------- scans & jobs ----------
route('POST', '/api/scans', async (req) => { const b = await body(req); const jobId = jobs.start(b.all ? 'all' : (b.assetIds || [])); if (b.mail) jobMail.onFinish(jobId, true, {}); return { jobId }; });
route('GET', '/api/jobs', (req, res, p, url) => { // VC_V53_HISTORY: optional filters ?status=&from=&to=&q=&limit=&offset= (answer is still a list)
  const q = url.searchParams;
  if (![...q.keys()].length) return jobs.list();
  const where = [], args = [];
  const st = q.get('status');
  if (st === 'failed') where.push("status IN ('error','finished-with-errors','interrupted','cancelled')");
  else if (st) { where.push('status = ?'); args.push(st.slice(0, 40)); }
  if (q.get('from')) { where.push('started_at >= ?'); args.push(new Date(q.get('from')).toISOString()); }
  if (q.get('to')) { const t = new Date(q.get('to')); t.setDate(t.getDate() + 1); where.push('started_at < ?'); args.push(t.toISOString()); }
  if (q.get('q')) { where.push('(trigger LIKE ? OR id LIKE ?)'); args.push(`%${q.get('q').slice(0, 80)}%`, `%${q.get('q').slice(0, 80)}%`); }
  const limit = Math.min(1000, Math.max(1, Number(q.get('limit')) || 100)), offset = Math.max(0, Number(q.get('offset')) || 0);
  return open().prepare(`SELECT * FROM jobs${where.length ? ` WHERE ${where.join(' AND ')}` : ''} ORDER BY started_at DESC LIMIT ? OFFSET ?`).all(...args, limit, offset);
});
route('GET', '/api/jobs/:id', (req, res, { id }, url) => {
  const j = jobs.get(id); if (!j) throw new HttpErr(404, 'Job not found');
  const results = open().prepare('SELECT s.id, s.asset_id, a.name, s.status, s.error, s.duration_sec, s.summary FROM scans s LEFT JOIN assets a ON a.id = s.asset_id WHERE s.job_id = ?').all(id)
    .filter((r) => { const v = seen(req); return !v || v.has(r.asset_id); }) // VC_V53_SCOPE
    .map((r) => ({ ...r, summary: store.J(r.summary, null) }));
  return { job: j, logs: jobs.logs(id, Number(url.searchParams.get('after')) || 0), results };
});
route('POST', '/api/reverify', async (req) => { const b = await body(req); return { jobId: jobs.start(b.all ? 'all' : (b.assetIds || []), 'manual re-verification', { reverify: true }) }; });
route('POST', '/api/jobs/:id/cancel', (req, res, { id }) => { jobs.cancel(id); return { ok: true }; });
// VC_JOB_MAIL_V141: report e-mail for one scan job (on click / when the job finishes)
route('GET', '/api/jobs/:id/mail', (req, res, { id }, url) => {
  if (!jobs.get(id)) throw new HttpErr(404, 'Job not found');
  return jobMail.preview(id, { compare: url.searchParams.get('compare') === 'previous' ? 'previous' : 'reported' });
});
route('POST', '/api/jobs/:id/mail', async (req, res, { id }) => {
  const j = jobs.get(id); if (!j) throw new HttpErr(404, 'Job not found');
  if (j.status === 'running' || j.status === 'queued') throw new HttpErr(409, 'The job is still running - tick "E-mail the report when this job finishes" instead.');
  const b = await body(req);
  const r = await jobMail.send(id, { force: !!b.force, compare: b.compare === 'previous' ? 'previous' : 'reported', by: 'on click' });
  audit('mail.job.click', `${id} sent=${r.sent}`);
  return r;
});
route('POST', '/api/jobs/:id/mail-on-finish', async (req, res, { id }) => {
  const j = jobs.get(id); if (!j) throw new HttpErr(404, 'Job not found');
  const b = await body(req);
  jobMail.onFinish(id, !!b.on, { force: !!b.force, compare: b.compare });
  return { ok: true, on: !!b.on };
});
route('GET', '/api/scans/:id', (req, res, { id }) => {
  const s = store.scans.get(id); if (!s || !scanAssetOk(req, id)) throw new HttpErr(404, 'Scan not found');
  return s;
});
// VC_V53_HISTORY: findings of any stored scan (asset History tab -> View)
route('GET', '/api/scans/:id/findings', (req, res, { id }, url) => {
  if (!scanAssetOk(req, id)) throw new HttpErr(404, 'Scan not found');
  const q = url.searchParams;
  const r = store.scanFindings(id, { severity: q.get('severity') || undefined, q: (q.get('q') || '').slice(0, 100) || undefined, exploited: q.get('exploited') === '1',
    limit: Math.min(200, Number(q.get('limit')) || 50), offset: Math.max(0, Number(q.get('offset')) || 0) });
  if (!r) throw new HttpErr(404, 'Scan not found');
  return r;
});
route('GET', '/api/scans/:id/diff', (req, res, { id }) => {
  const s = store.scans.get(id); if (!s?.comparison || !scanAssetOk(req, id)) throw new HttpErr(404, 'No baseline to compare with');
  const now = store.scans.findingKeys(id), old = store.scans.findingKeys(s.comparison.baselineScanId);
  return { baselineAt: s.comparison.baselineAt, feedChanged: s.comparison.feedChanged, new: [...now].filter((k) => !old.has(k)).slice(0, 2000), noLongerDetected: [...old].filter((k) => !now.has(k)).slice(0, 2000) };
});

// ---------- findings, reviews, remediation ----------
route('GET', '/api/findings', (req, res, p, url) => {
  const q = url.searchParams;
  // VC_V53_SCOPE: hidden groups are never listed for normal users; ?group=KEY limits to one report group
  let vcIds = seen(req);
  if (q.get('group')) {
    const by = scope.groupInfo().byAsset, key = String(q.get('group')).toUpperCase();
    const inGroup = new Set(store.assets.list().filter((a) => (by[a.id] || 'OTHER') === key).map((a) => a.id));
    vcIds = vcIds ? new Set([...inGroup].filter((x) => vcIds.has(x))) : inGroup;
  }
  if (q.get('board')) { const b = boardIds(req, url); if (b) vcIds = vcIds ? new Set([...b].filter((x) => vcIds.has(x))) : b; }
  return store.latestFindings({ assetIds: vcIds || undefined, assetId: q.get('asset') || undefined, severity: q.get('severity') || undefined, confidence: q.get('confidence') || undefined,
    priority: q.get('priority') || undefined, type: q.get('type') || undefined, exploited: q.get('exploited') === '1' /* VC_FINDING_TYPES_V1 */, review: q.get('review') || undefined, q: (q.get('q') || '').slice(0, 100) || undefined,
    limit: Math.min(200, Number(q.get('limit')) || 50), offset: Math.max(0, Number(q.get('offset')) || 0) });
});
route('POST','/api/reviews',async req=>{
  const b = await body(req);
  const visibility = seen(req);
  if (visibility && !visibility.has(b.assetId)) throw new HttpErr(404,'Asset not found');
  if (!open().prepare('SELECT 1 FROM findings WHERE asset_id=? AND cve=? AND component=? LIMIT 1').get(
    String(b.assetId),String(b.cve),String(b.component))) throw new HttpErr(400,'Unknown finding');
  require('./db').tx(()=>{
    try { store.saveReview(b); }
    catch (e) { if (e.code) throw e; throw new HttpErr(400,e.message); }
    audit('review',[auth.session(req)?.user || 'service',b.assetId,b.cve,b.status].join(' '));
  });
  return {ok:true};
});
route('GET', '/api/review-states', () => store.REVIEW_STATES);
route('GET', '/api/remediation', (req, res, p, url) => {
  const assetId = url.searchParams.get('asset');
  const list = (assetId ? [store.assets.get(assetId)].filter(Boolean) : store.assets.list()).filter((a) => { const v = seen(req); return !v || v.has(a.id); }); // VC_V53_SCOPE
  return list.map((a) => { const s = store.scans.latest(a.id, true); return { assetId: a.id, assetName: a.name, scannedAt: s?.startedAt || null, groups: s?.coverage?.remediation || [] }; });
});

// ---------- feeds ----------
route('GET', '/api/feeds', () => {
  const cfg = settings.load();
  const runs = feeds.runs();
  return { status: snap.status(cfg.feeds.staleDays), runs, running: feeds.isRunning(), privacyMode: cfg.privacyMode, config: cfg.feeds, bundleSigning: !!cfg.bundleKey };
});
route('POST', '/api/feeds/update', async (req) => { const b = await body(req); return { runId: feeds.start({ force: !!b.force }) }; });
route('POST', '/api/feeds/cancel', () => { feeds.cancel(); return { ok: true }; });
route('GET', '/api/feeds/runs/:id/logs', (req, res, { id }, url) => feeds.logs(id, Number(url.searchParams.get('after')) || 0));
route('GET', '/api/feeds/outbound', () => feeds.outbound());
route('POST', '/api/feeds/export', async (req) => { const b = await body(req); const r = await bundle.exportBundle(b.folder, settings.load().bundleKey); audit('feeds.export', r.manifestPath); return r; });
route('POST', '/api/feeds/import', async (req) => {
  if (jobs.isRunning() || feeds.isRunning()) throw new HttpErr(409, 'Wait until scans/updates finish');
  const b = await body(req); const r = await bundle.importBundle(b.manifestPath, settings.load().bundleKey);
  open().prepare("INSERT INTO feed_runs (id, kind, status, started_at, finished_at, message, snapshot) VALUES (?, 'bundle-import', 'ok', ?, ?, ?, ?)")
    .run(crypto.randomBytes(8).toString('hex'), new Date().toISOString(), new Date().toISOString(), r.signed ? 'Signed bundle verified' : 'Unsigned bundle (SHA-256 verified)', r.manifest.file);
  audit('feeds.import', `${r.manifest.file} signed=${r.signed}`);
  return { ...r, reverifyJobId: jobs.autoReverify('bundle import') };
});

// ---------- schedules ----------
// VC_NAMING_SEARCH_V7: Name Finder - searches vendor/product names in the downloaded CVE List (read-only).
route('GET', '/api/naming/search', async (req) => {
  const q = String(new URL(req.url, 'http://local').searchParams.get('q') || '').trim().toLowerCase().slice(0, 100);
  if (q.length < 2) return { items: [] };
  const words = q.split(/\s+/).filter(Boolean).slice(0, 6);
  const h = snap.openActive();
  try {
    const has = h.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cve5_products'").get();
    if (!has) return { items: [], note: 'CVE List data is not loaded in the active snapshot.' };
    const where = words.map(() => "(product_norm || ' ' || vendor_norm) LIKE ? ESCAPE '\\'").join(' AND ');
    const args = words.map((w) => `%${w.replace(/[\\%_]/g, (c) => `\\${c}`)}%`);
    const items = h.db.prepare(`SELECT vendor, product, records FROM cve5_products WHERE ${where} ORDER BY records DESC LIMIT 100`).all(...args);
    return { items };
  } finally { h.db.close(); }
});
// VC_NAMING_ACCEPT_V6: "Use this name" on the Coverage tab. Adds a NAMING entry to product-identities.json
// (installed program name -> CVE List vendor/product). Only names that exist in the downloaded CVE List are accepted.
route('POST', '/api/naming/accept', async (req) => {
  const b = await body(req);
  const program = String(b.program || '').trim(), vendor = String(b.vendor || ''), product = String(b.product || '');
  if (!program || program.length > 200 || !vendor || vendor.length > 200 || !product || product.length > 300) throw new HttpErr(400, 'Invalid naming request');
  const h = snap.openActive();
  let known;
  try { known = h.db.prepare('SELECT 1 FROM cve5_products WHERE vendor = ? AND product = ? LIMIT 1').get(vendor, product); } finally { h.db.close(); }
  if (!known) throw new HttpErr(400, 'That vendor/product name is not in the downloaded CVE List');
  const file = path.join(paths.config, 'product-identities.json');
  const j = JSON.parse(fs.readFileSync(file, 'utf8'));
  const baseName = program.replace(/[\s-]*\(?\bv?\d+(\.\d+)+\)?\s*$/, '').trim() || program;
  const esc = baseName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const id = 'user-' + baseName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60);
  let entry = j.identities.find((x) => x.id === id);
  if (!entry) { entry = { id, label: baseName, match: `^${esc}(?:$|[\\s(-])`, cveList: [], addedBy: 'Coverage tab' }; j.identities.push(entry); }
  if (!entry.cveList.some((g) => g.vendors.includes(vendor) && (g.products || []).includes(product))) entry.cveList.push({ vendors: [vendor], products: [product] });
  entry.addedAt = new Date().toISOString();
  fs.writeFileSync(file + '.tmp', JSON.stringify(j, null, 2) + '\n');
  fs.renameSync(file + '.tmp', file);
  audit('naming.accept', `${program} -> ${vendor} / ${product}`);
  return { ok: true, id, match: entry.match };
});
route('GET', '/api/schedules', () => schedules.list());
route('POST', '/api/schedules', async (req) => { const b = await body(req); schedules.save(b); audit('schedule.save', b.name); return { ok: true }; });
route('DELETE', '/api/schedules/:id', (req, res, { id }) => { schedules.remove(id); audit('schedule.delete', id); return { ok: true }; });

// ---------- reports ----------
route('GET','/api/reports/workload', (req,res,p,url)=>{
  const details=url.searchParams.get('download')==='1';
  const data=require('./workload').workload(boardIds(req,url),details);
  if (details) res.setHeader('Content-Disposition','attachment; filename="remediation.json"');
  return data;
});
route('GET', '/api/reports/findings.csv', (req, res, p, url) => {
  res.setHeader('Content-Disposition', 'attachment; filename="vulnerability-findings.csv"');
  return { raw: reports.csv(url.searchParams.get('asset') || undefined, seen(req)), type: 'text/csv; charset=utf-8' }; // VC_V53_SCOPE
});
route('GET', '/api/reports/asset/:id', (req, res, { id }) => ({ raw: reports.htmlReport(id), type: 'text/html; charset=utf-8' }));
// VC_REPORTS_V13: professional exports, generated on this computer (v13.1: built on disk in a separate process).
//   ?assets=all | id1,id2,...   &format=pdf | csv | both
//   one server + pdf -> PDF file; everything else -> ZIP (per-server folders + all-servers PDF/CSV)
route('GET', '/api/reports/export', async (req, res, p, url) => {
  let vcAssets = String(url.searchParams.get('assets') || 'all').slice(0, 20000);
  const vcV = seen(req); // VC_V53_SCOPE: normal users export only the assets they can see
  if (vcV) {
    if (vcAssets === 'all') { vcAssets = [...vcV].join(','); if (!vcAssets) throw new HttpErr(404, 'No assets to export'); }
    else if (vcAssets.split(',').map((x) => x.trim()).filter(Boolean).some((x) => !vcV.has(x))) throw new HttpErr(404, 'Server not found');
  }
  const r = await reportExport.exportReportAsync({ assets: vcAssets, format: String(url.searchParams.get('format') || 'pdf') });
  audit('report.export', `${r.filename} (${r.servers} server(s), ${r.format})`);
  return { file: r.file, dir: r.dir, type: r.type, filename: r.filename };
});

// ---------- VC_ADMIN_V30: administrator sign-in, feature access, administrators, activity history ----------
route('GET', '/api/me', (req) => ({ ...auth.whoami(req), features: features.effective(auth.isAdmin(req)), featureList: features.LIST.map(({ key, label, desc, page }) => ({ key, label, desc, page: page || null })) }));
route('POST', '/api/admin/login', async (req, res) => {
  const b = await body(req);
  const r = await auth.login(req, b.username, b.password, b.otp);
  res.setHeader('Set-Cookie', auth.cookie(r.token, req));
  audit('admin.login', r.user);
  return { ok: true, user: r.user };
});
route('POST', '/api/admin/logout', (req, res) => {
  const u = auth.logout(req);
  res.setHeader('Set-Cookie', auth.clearCookie(req));
  if (u) audit('admin.logout', u);
  return { ok: true };
});
route('POST', '/api/auth/login', async (req, res) => {
  const b = await body(req);
  const from = String(req.vcClientIp || (req.socket && req.socket.remoteAddress) || '').replace(/^::ffff:/, '');
  try {
    const r = await auth.login(req, b.username, b.password, b.otp);
    res.setHeader('Set-Cookie', auth.cookie(r.token, req));
    audit('auth.login', `${r.user} (${r.role})${r.name && r.name !== r.user ? ` ${r.name}` : ''} from ${from}`);
    return { ok: true, user: r.user, name: r.name, role: r.role };
  } catch (e) {
    const who = String(b.username || '').replace(/^.*\\/, '').replace(/[^A-Za-z0-9._@-]/g, '').slice(0, 64);
    audit(e.code === 403 ? 'auth.denied' : 'auth.failed', `${who || '(empty)'}: ${e.message} from ${from}`);
    throw e;
  }
});
route('POST', '/api/auth/logout', (req, res) => {
  const u = auth.logout(req);
  res.setHeader('Set-Cookie', auth.clearCookie(req));
  if (u) audit('auth.logout', u);
  return { ok: true };
});
const adminName = (req) => auth.session(req)?.user || 'admin';
route('GET','/api/admin/sbom',()=>require('./db').readDocument('sbom') || {components:[]});
route('POST','/api/admin/sbom',async req=>{
  const input=await body(req);
  let inventory;
  try { inventory=require('./sbom').parse(input); }
  catch(e) { throw new HttpErr(400,e.message); }
  const {components,...summary}=inventory;
  summary.count=components.length;
  summary.importedAt=new Date().toISOString();
  require('./db').tx(()=>{
    require('./db').writeDocument('sbom',{...summary,components});
    audit('admin.sbom',[adminName(req),summary.format,summary.digest,summary.count].join(' '));
  });
  return summary;
});
route('GET', '/api/admin/features', () => features.state());
route('PUT', '/api/admin/features', async (req) => {
  const b = await body(req);
  try { const r = features.save(b.disabled, adminName(req)); audit('admin.features', `${adminName(req)}: turned off for normal users = ${r.disabled.join(', ') || 'nothing'}`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
route('GET', '/api/admin/users', () => auth.listUsers());
route('POST', '/api/admin/users', async (req) => {
  const b = await body(req);
  const r = auth.addUser(b.username, b.password, b.role);
  audit('admin.user.add', `${adminName(req)} added ${r.user}`);
  return r;
});
route('POST', '/api/admin/users/password', async (req) => {
  const b = await body(req);
  const who = adminName(req);
  const r = auth.setPassword(b.username, b.password);
  audit('admin.user.password', `${who} changed the password of ${r.user}`);
  return r;
});
route('POST', '/api/admin/users/delete', async (req) => {
  const b = await body(req);
  const who = adminName(req);
  const r = auth.removeUser(b.username);
  audit('admin.user.remove', `${who} removed ${r.user}`);
  return r;
});
route('GET', '/api/admin/readiness', () => {
  const feed = snap.status(7);
  return {storage: require('./db').backend(), feed: !feed.ready ? 'Missing or unreadable' :
    feed.stale ? 'Stale or invalid timestamp' : 'Published within seven days',
    deepScan: v50Bridge.configured() ? 'Configured, availability unverified' : 'Disabled'};
});
route('GET', '/api/admin/activity', () => open().prepare("SELECT * FROM audit WHERE action LIKE 'admin.%' OR action LIKE 'auth.%' OR action IN ('asset.delete', 'report-group.save', 'report-group.delete', 'report-group.assign', 'asset.owner.assign', 'asset.owner.clear', 'asset.owner.rename') ORDER BY id DESC LIMIT 200").all());
route('GET', '/api/analytics', (req, res, p, url) => require('./analytics').history(Number(url.searchParams.get('days')) || 30, boardIds(req, url))); // VC_V53_SCOPE
// ---------- VC_REGIONAL_VIEW_V31: regional advisory sources (Feeds page) and chart label names ----------
route('GET', '/api/feeds/regional', () => require('./regional-status').status());
route('GET', '/api/chart-labels', () => require('./chart-labels').get());
route('PUT', '/api/admin/chart-labels', async (req) => {
  const b = await body(req);
  const r = require('./chart-labels').save(b.labels, adminName(req));
  audit('admin.chart-labels', `${adminName(req)}: ${r.custom.length ? r.custom.map((k) => `${k}=${r.labels[k]}`).join('; ') : 'default names'}`);
  return r;
});
// ---------- VC_REGIONAL_FEEDS_V33: regional sources settings (Settings > Vulnerability feeds) ----------
route('GET', '/api/feeds/regional-config', () => require('./regional-config').get());
route('PUT', '/api/feeds/regional-config', async (req) => {
  const b = await body(req);
  const r = require('./regional-config').save(b);
  audit('feeds.regional', `history=${r.historyValue} ${r.historyUnit} (from ${r.fromYear}) on=${Object.keys(r.enabled).filter((k) => r.enabled[k]).join(',') || 'none'}`);
  return r;
});
// ---------- VC_DAY_CHANGES_V34: dashboard change lists (day / compare) ----------
route('GET', '/api/analytics/day', (req, res, p, url) => require('./day-changes').day(url.searchParams.get('date'), seen(req))); // VC_V53_SCOPE
route('GET', '/api/analytics/compare', (req, res, p, url) => require('./day-changes').compare(url.searchParams.get('from'), url.searchParams.get('to'), seen(req)));
// ---------- VC_V53_SCOPE: dashboards ----------
require('./security/security-audit').register({ route, HttpErr, body, audit, auth }); // VC_V54_AUDIT: Admin > Security audit
route('GET', '/api/dashboards/boards', (req) => ({ boards: scope.boardsFor(auth.isAdmin(req)), admin: auth.isAdmin(req) }));
route('GET', '/api/admin/dashboards/config', () => scope.adminState());
route('PUT', '/api/admin/dashboards/config', async (req) => {
  const b = await body(req);
  try { const r = scope.save(b, auth.whoami(req).user); audit('admin.dashboards.save', `${r.boards.length} dashboard(s), ${r.groups.filter((g) => !g.inMain).length} group(s) off the main dashboard, ${r.groups.filter((g) => !g.userVisible).length} hidden from users`); return r; }
  catch (e) { throw new HttpErr(400, e.message); }
});
// ---------- /VC_ADMIN_V30 ----------

function serveStatic(req, res, pathname) {
  let file;
  if (PAGES.includes(pathname) || PAGE_RE.test(pathname)) file = path.join(paths.web, 'shell.html');
  else if (pathname.startsWith('/static/')) {
    file = path.join(paths.web, path.normalize(pathname.slice(8)).replace(/^(\.\.[\\/])+/, ''));
    if (!file.startsWith(paths.web + path.sep)) return send(res, 404, { error: 'Not found' });
  } else return false;
  if (pathname === '/') { res.statusCode = 302; res.setHeader('Location', '/dashboard'); res.end(); return true; }
  fs.readFile(file, (err, data) => {
    if (err) return send(res, 404, { error: 'Not found' });
    send(res, 200, data, MIME[path.extname(file)] || 'application/octet-stream');
  });
  return true;
}

function createServer(onAfter) {
  return vcTls.make(async (req, res) => {
    secHeaders(res);

    const url = new URL(req.url, 'http://local');
    const pathname = url.pathname;

    try {
      if (pathname === '/metrics') {
        if (!auth.apiAllowed(req, {tokenSet: !!settings.load().apiToken, tokenOk: () => authorized(req)})) {
          return send(res, 401, 'unauthorized\n', 'text/plain');
        }
        return send(res, 200, reports.metrics(), 'text/plain; version=0.0.4');
      }

      if (auth.pageGate(req, res, pathname, url, paths.web)) return; // VC_V51: /login and sign-in for every page
      if (req.method === 'GET' && /^\/settings\/?$/.test(pathname) && !auth.isAdmin(req)) {
        res.statusCode = 302;
        res.setHeader(
          'Location',
          `/admin?next=/settings${url.searchParams.get('needToken') ? '&needToken=1' : ''}`
        );
        res.end();
        return;
      }

      if (!pathname.startsWith('/api/')) {
        if (req.method === 'GET' && serveStatic(req, res, pathname) !== false) return;
        return send(res, 404, { error: 'Not found' });
      }

      const vcAdmin = auth.isAdmin(req);
      if (!auth.OPEN_PATHS.has(pathname) && !vcAdmin && !auth.apiAllowed(req, { tokenSet: !!settings.load().apiToken, tokenOk: () => authorized(req) })) {
        return send(res, 401, { error: 'Sign in or provide a configured service token' });
      }

      if (req.method !== 'GET' && !sameOrigin(req)) {
        return send(res, 403, { error: 'Cross-origin request blocked' });
      }

      const role = auth.session(req)?.role;
      if (role && !vcAdmin && !auth.OPEN_PATHS.has(pathname) && req.method !== 'GET' &&
          !(role === 'analyst' && req.method === 'POST' && pathname === '/api/reviews')) {
        return send(res,403,{error:'Your role cannot make this change'});
      }
      const auditRead = role === 'auditor' && req.method === 'GET' && pathname === '/api/audit';
      const gate = !auditRead && features.check(req.method, pathname, vcAdmin);
      if (gate) return send(res, 403, gate);

      // VC_V53_SCOPE: normal users cannot open or change assets of hidden groups
      req.vcVisible = vcAdmin ? null : scope.visibleAssetIds(false);
      if (req.vcVisible) {
        const am = pathname.match(/^\/api\/(?:assets|reports\/asset)\/([A-Za-z0-9_-]+)/);
        if (am && am[1] !== 'import' && !req.vcVisible.has(am[1])) return send(res, 404, { error: 'Asset not found' });
      }

      // VC_VC_V42: handle version claims after the existing access checks.
      if (pathname.startsWith('/api/v50/')) return v50Bridge.handle(req, res, pathname, url, { auth, store, send }); // VC_V51
      if (await versionClaims.handle(req, res)) return;

      for (const r of routes) {
        if (r.method !== req.method) continue;

        const m = pathname.match(r.re);
        if (!m) continue;

        const ctx = {};
        const out = await r.fn(req, res, { ...(m.groups || {}), ...ctx }, url);

        if (out && out.file) return sendFile(res, out);
        if (out && out.raw !== undefined) send(res, 200, out.raw, out.type);
        else send(res, 200, out ?? { ok: true });

        if (/\/api\/system\/(restart|stop)$/.test(pathname)) {
          setTimeout(() => onAfter(pathname.endsWith('restart') ? 'restart' : 'stop'), 300);
        }

        return;
      }

      send(res, 404, { error: 'Unknown API endpoint' });
    } catch (e) {
      const code = e.code && Number.isInteger(e.code) ? e.code : 400;
      if (!res.headersSent) {
        const internal = code>=500 || typeof e.code==='string' || e instanceof TypeError;
        send(res,internal ? 500 : code,{error:internal ? 'Operation failed. Check the server configuration.' : e.message});
      }
    }
  });
}






module.exports = { createServer };
