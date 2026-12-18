'use strict';
/*
 * VC VAPT - regional advisories: CERT-In (India), JVN iPedia (Japan), JPCERT/CC (Japan).   VC_REGIONAL_V20 VC_REGIONAL_V26
 *
 * Enrichment only. A regional advisory never creates a finding and never changes severity, priority or
 * confidence. When a finding's CVE is also published by CERT-In / JVN / JPCERT, the finding gets:
 *   f.regional  [{ source, id, title, url, severity, score, published }]
 *   f.sources   + 'CERT-In' / 'JVN' / 'JPCERT/CC'
 *   f.references + the advisory links
 *
 * Data is kept in <root>\data\regional-advisories.sqlite (own file, never touches the main database or the feed
 * snapshot). Downloads run in the background once a day from the scheduler (online-feeds mode only), and can be
 * started by hand with REGIONAL-UPDATE.cmd. Polite: one request at a time, a pause between pages, a size limit.
 */
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'regional-advisories.sqlite');
const CFG_FILE = path.join(ROOT, 'app', 'config', 'regional-feeds.json');
const UA = 'VC-VAPT-Console/1.0 (+internal vulnerability management)';
const CVE_RE = /CVE-\d{4}-\d{4,7}/g;
const MAX_BYTES = 80 * 1048576;
const SOURCES = ['CERT-In', 'JVN', 'JPCERT/CC'];

const DEFAULT_CFG = {
  enabled: { 'CERT-In': true, JVN: true, 'JPCERT/CC': true },
  updateEveryHours: 20,
  pauseMs: 1200,
  certIn: {
    noteUrl: 'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE={id}',
    yearsBack: 2,
    stopAfterMisses: 6,
    maxPerRun: 700,
  },
  jvn: {
    // VC_REGIONAL_V26: official JVN iPedia yearly data files (JVNRSS); the API URL is only a fallback
    yearUrl: 'https://jvndb.jvn.jp/en/rss/years/jvndb_{year}.rdf',
    newUrl: 'https://jvndb.jvn.jp/en/rss/jvndb_new.rdf',
    apiUrl: 'https://jvndb.jvn.jp/myjvn?method=getVulnOverviewList&feed=hnd&lang=en&rangeDatePublic=n&rangeDatePublished=n&rangeDateFirstPublished=n&datePublicStartY={year}&datePublicEndY={year}&startItem={start}&maxCountItem=50',
    yearsBack: 2,
    maxPagesPerYear: 400,
  },
  jpcert: {
    rssUrl: 'https://www.jpcert.or.jp/english/rss/jpcert-en.rdf',
  },
};

// ---------------------------------------------------------------- configuration
function config() {
  let user = {};
  try { user = JSON.parse(fs.readFileSync(CFG_FILE, 'utf8')); } catch { /* defaults */ }
  const c = JSON.parse(JSON.stringify(DEFAULT_CFG));
  for (const k of Object.keys(user)) {
    if (k.startsWith('_')) continue;
    if (c[k] && typeof c[k] === 'object' && !Array.isArray(c[k])) Object.assign(c[k], user[k]); else c[k] = user[k];
  }
  if (/^(0|off|false|no)$/i.test(String(process.env.REGIONAL_FEEDS || ''))) for (const s of SOURCES) c.enabled[s] = false;
  return c;
}

// ---------------------------------------------------------------- database
let dbHandle = null;
function db(readOnly = false) {
  const { DatabaseSync } = require('node:sqlite');
  if (readOnly) {
    if (!fs.existsSync(DB_FILE)) return null;
    return new DatabaseSync(DB_FILE, { readOnly: true });
  }
  if (dbHandle) return dbHandle;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  dbHandle = new DatabaseSync(DB_FILE);
  dbHandle.exec(`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS advisories (source TEXT NOT NULL, id TEXT NOT NULL, title TEXT, url TEXT, severity TEXT, score REAL,
      published TEXT, updated TEXT, fetched_at TEXT, PRIMARY KEY (source, id));
    CREATE TABLE IF NOT EXISTS advisory_cves (cve TEXT NOT NULL, source TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (cve, source, id));
    CREATE INDEX IF NOT EXISTS advisory_cves_cve ON advisory_cves(cve);
    CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, started_at TEXT, finished_at TEXT, status TEXT, added INTEGER, message TEXT);`);
  return dbHandle;
}
const getKv = (k) => db().prepare('SELECT v FROM kv WHERE k = ?').get(k)?.v ?? null;
const setKv = (k, v) => db().prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, String(v));
function save(a, cves) {
  const d = db();
  d.prepare(`INSERT INTO advisories (source, id, title, url, severity, score, published, updated, fetched_at) VALUES (?,?,?,?,?,?,?,?,?)
    ON CONFLICT(source, id) DO UPDATE SET title = excluded.title, url = excluded.url, severity = excluded.severity, score = excluded.score,
      published = excluded.published, updated = excluded.updated, fetched_at = excluded.fetched_at`)
    .run(a.source, a.id, a.title || null, a.url || null, a.severity || null, Number.isFinite(a.score) ? a.score : null, a.published || null, a.updated || null, new Date().toISOString());
  const ins = d.prepare('INSERT OR IGNORE INTO advisory_cves (cve, source, id) VALUES (?, ?, ?)');
  for (const c of new Set(cves)) ins.run(c, a.source, a.id);
}

// ---------------------------------------------------------------- HTTP
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function get(url, { timeoutMs = 45000 } = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { headers: { 'User-Agent': UA, Accept: 'text/html,application/xml,text/xml,*/*' }, signal: ctl.signal, redirect: 'follow' });
    const buf = Buffer.from(await r.arrayBuffer());
    if (buf.length > MAX_BYTES) throw new Error(`response larger than ${MAX_BYTES / 1048576} MB`);
    return { status: r.status, text: buf.toString('utf8') };
  } catch (e) {
    const why = e.name === 'AbortError' ? 'timed out' : (e.cause?.code || e.message);
    throw new Error(`${new URL(url).host}: ${why}`);
  } finally { clearTimeout(t); }
}

// ---------------------------------------------------------------- parsing helpers
const decode = (s) => String(s ?? '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
  .replace(/&#39;|&apos;/g, "'").replace(/&#(\d+);/g, (m, n) => String.fromCodePoint(Number(n))).replace(/&amp;/g, '&');
const strip = (html) => decode(String(html || '').replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ')).replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim();
const tag = (xml, name) => { const m = String(xml).match(new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'i')); return m ? decode(m[1]).trim() : ''; };
const attr = (s, name) => { const m = String(s).match(new RegExp(`\\b${name}="([^"]*)"`, 'i')); return m ? decode(m[1]) : ''; };
const items = (xml) => String(xml).match(/<item[\s>][\s\S]*?<\/item>/gi) || [];
const sevWord = (s) => { const m = String(s || '').match(/critical|high|medium|moderate|low/i); return m ? ({ moderate: 'Medium' }[m[0].toLowerCase()] || m[0][0].toUpperCase() + m[0].slice(1).toLowerCase()) : null; };

/** JVNRSS / MyJVN (RSS 1.0 + sec: namespace) */
function parseJvn(xml) {
  const out = [];
  for (const it of items(xml)) {
    const id = tag(it, 'sec:identifier') || (attr(it, 'rdf:about').match(/JVNDB-\d{4}-\d+/) || [])[0];
    if (!id) continue;
    const refs = it.match(/<sec:references\b[^>]*>[\s\S]*?<\/sec:references>|<sec:references\b[^>]*\/>/gi) || [];
    const cves = [];
    for (const r of refs) { const rid = attr(r, 'id'); if (/^CVE-\d{4}-\d+$/i.test(rid)) cves.push(rid.toUpperCase()); }
    for (const c of `${tag(it, 'title')} ${tag(it, 'description')}`.match(CVE_RE) || []) cves.push(c);
    const cvss = (it.match(/<sec:cvss\b[^>]*>/gi) || []).map((c) => ({ v: attr(c, 'version'), score: Number(attr(c, 'score')), sev: attr(c, 'severity') }))
      .sort((a, b) => Number(b.v) - Number(a.v))[0];
    out.push({ source: 'JVN', id, title: tag(it, 'title'), url: tag(it, 'link') || attr(it, 'rdf:about'),
      severity: cvss ? sevWord(cvss.sev) : null, score: cvss && Number.isFinite(cvss.score) ? cvss.score : null,
      published: tag(it, 'dcterms:issued') || tag(it, 'dc:date'), updated: tag(it, 'dcterms:modified') || tag(it, 'dc:date'), cves });
  }
  const st = String(xml).match(/<status:Status\b[^>]*>/i);
  return { advisories: out, total: st ? Number(attr(st[0], 'totalRes')) : null, returned: st ? Number(attr(st[0], 'totalResRet')) : null, error: st ? attr(st[0], 'errMsg') : '' };
}

/** CERT-In vulnerability note page */
function parseCertIn(html, id) {
  const text = strip(html);
  const idx = text.indexOf(id);
  if (idx < 0 || !/Original Issue Date/i.test(text)) return null;
  const tail = text.slice(idx + id.length);
  const title = (tail.match(/^\s*(.+?)\s+Original Issue Date/i) || [])[1] || '';
  const date = (tail.match(/Original Issue Date\s*:?\s*([A-Za-z]+ \d{1,2}, \d{4})/i) || [])[1] || '';
  const sev = (tail.match(/Severity Rating\s*:?\s*([A-Za-z]+)/i) || [])[1] || '';
  const cveSection = (tail.match(/CVE Name\s*([\s\S]*?)(?:Disclaimer|Contact Information|$)/i) || [])[1] || tail;
  const cves = [...new Set((cveSection.match(CVE_RE) || []).map((c) => c.toUpperCase()))];
  let published = '';
  if (date) { const d = new Date(`${date} 00:00:00 UTC`); if (Number.isFinite(d.getTime())) published = d.toISOString().slice(0, 10); }
  return { source: 'CERT-In', id, title: title.slice(0, 300), severity: sevWord(sev), score: null, published, updated: published, cves };
}

/** JPCERT/CC English RSS (RSS 1.0) */
function parseJpcertRss(xml) {
  return items(xml).map((it) => {
    const url = tag(it, 'link') || attr(it, 'rdf:about');
    const id = (url.match(/\/(at\d{6})\.html/i) || [])[1] || url;
    return { source: 'JPCERT/CC', id: id.toUpperCase(), title: tag(it, 'title'), url, published: tag(it, 'dc:date'), updated: tag(it, 'dc:date'),
      cves: (`${tag(it, 'title')} ${tag(it, 'description')}`.match(CVE_RE) || []).map((c) => c.toUpperCase()) };
  }).filter((a) => /^https?:\/\//.test(a.url));
}

// ---------------------------------------------------------------- downloaders
async function updateJvn(cfg, log) {
  let added = 0;
  const year = new Date().getFullYear();
  const saveAll = (list) => { for (const a of list) { save(a, a.cves); added++; } return list.length; };
  for (let y = year - cfg.jvn.yearsBack; y <= year; y++) {
    const doneKey = `jvn.yearComplete.${y}`;
    if (y < year && getKv(doneKey) === '1') continue;
    let n = null, how = '';
    if (cfg.jvn.yearUrl) {
      const r = await get(cfg.jvn.yearUrl.replace(/\{year\}/g, y));
      if (r.status === 200) { n = saveAll(parseJvn(r.text).advisories); how = 'yearly data file'; }
      else log(`JVN ${y}: yearly file HTTP ${r.status}${cfg.jvn.apiUrl ? ' - trying the API' : ''}`);
    }
    if (n === null && cfg.jvn.apiUrl) {
      let start = 1, pages = 0; n = 0;
      while (pages++ < cfg.jvn.maxPagesPerYear) {
        const r = await get(cfg.jvn.apiUrl.replace(/\{year\}/g, y).replace('{start}', start));
        if (r.status !== 200) throw new Error(`JVN ${y}: HTTP ${r.status} (yearly file and API)`);
        const p = parseJvn(r.text);
        if (p.error) throw new Error(`JVN ${y}: ${p.error}`);
        n += saveAll(p.advisories);
        if (!p.advisories.length || (p.total !== null && start + p.advisories.length > p.total)) break;
        start += p.advisories.length;
        await sleep(cfg.pauseMs);
      }
      how = 'API';
    }
    if (n === null) throw new Error(`JVN ${y}: no download address worked`);
    log(`JVN ${y}: ${n} advisories (${how})`);
    if (y < year) setKv(doneKey, '1');
    await sleep(cfg.pauseMs);
  }
  if (cfg.jvn.newUrl) {
    try { const r = await get(cfg.jvn.newUrl); if (r.status === 200) log(`JVN new/updated: ${saveAll(parseJvn(r.text).advisories)} advisories`); }
    catch (e) { log(`JVN new/updated feed skipped: ${e.message}`); }
  }
  return added;
}

async function updateCertIn(cfg, log) {
  let added = 0, requests = 0;
  const year = new Date().getFullYear();
  for (let y = year - cfg.certIn.yearsBack; y <= year; y++) {
    const doneKey = `certin.yearComplete.${y}`;
    if (y < year && getKv(doneKey) === '1') continue;
    let n = Number(getKv(`certin.next.${y}`) || 1), misses = 0, found = 0;
    while (misses < cfg.certIn.stopAfterMisses && requests < cfg.certIn.maxPerRun) {
      const id = `CIVN-${y}-${String(n).padStart(4, '0')}`;
      const url = cfg.certIn.noteUrl.replace('{id}', encodeURIComponent(id));
      requests++;
      const r = await get(url);
      const a = r.status === 200 ? parseCertIn(r.text, id) : null;
      if (a) { a.url = url; save(a, a.cves); added++; found++; misses = 0; setKv(`certin.next.${y}`, n + 1); }
      else misses++;
      n++;
      await sleep(cfg.pauseMs);
    }
    log(`CERT-In ${y}: ${found} new vulnerability notes`);
    if (y < year && misses >= cfg.certIn.stopAfterMisses) setKv(doneKey, '1');
    if (requests >= cfg.certIn.maxPerRun) { log(`CERT-In: stopped after ${requests} pages this run; continues next run`); break; }
  }
  return added;
}

async function updateJpcert(cfg, log) {
  const r = await get(cfg.jpcert.rssUrl);
  if (r.status !== 200) throw new Error(`JPCERT/CC: HTTP ${r.status}`);
  let added = 0;
  for (const a of parseJpcertRss(r.text)) {
    const known = db().prepare('SELECT updated FROM advisories WHERE source = ? AND id = ?').get(a.source, a.id);
    if (known && known.updated === a.updated) continue;
    try {
      const page = await get(a.url);
      if (page.status === 200) for (const c of strip(page.text).match(CVE_RE) || []) a.cves.push(c.toUpperCase());
    } catch (e) { log(`JPCERT/CC ${a.id}: page not read (${e.message})`); }
    save(a, a.cves); added++;
    await sleep(cfg.pauseMs);
  }
  log(`JPCERT/CC: ${added} new or updated alerts`);
  return added;
}

// ---------------------------------------------------------------- update control
let running = null;
const logs = [];
function update({ force = false, log = (m) => { logs.push(`${new Date().toISOString()} ${m}`); if (logs.length > 300) logs.shift(); console.log(`[regional] ${m}`); } } = {}) {
  if (running) return running;
  const cfg = config();
  running = (async () => {
    const result = {};
    for (const [name, fn] of [['JVN', updateJvn], ['CERT-In', updateCertIn], ['JPCERT/CC', updateJpcert]]) {
      if (!cfg.enabled[name]) { result[name] = { status: 'disabled' }; continue; }
      const started = new Date().toISOString();
      try {
        const added = await fn(cfg, log);
        result[name] = { status: 'ok', added };
        db().prepare('INSERT INTO runs (source, started_at, finished_at, status, added, message) VALUES (?,?,?,?,?,?)').run(name, started, new Date().toISOString(), 'ok', added, '');
        setKv(`lastOk.${name}`, new Date().toISOString());
      } catch (e) {
        result[name] = { status: 'error', error: e.message };
        log(`${name} failed: ${e.message}`);
        db().prepare('INSERT INTO runs (source, started_at, finished_at, status, added, message) VALUES (?,?,?,?,?,?)').run(name, started, new Date().toISOString(), 'error', 0, e.message.slice(0, 500));
      }
    }
    setKv('lastRun', new Date().toISOString());
    return result;
  })().finally(() => { running = null; });
  return running;
}
/** Called by the scheduler every 30 s. Starts a background update at most once per updateEveryHours. */
function maybeUpdate() {
  if (running) return false;
  try { const s = require('../settings').load(); if (s && s.privacyMode && s.privacyMode !== 'online-feeds') return false; } catch { /* settings unavailable: allow */ }
  const cfg = config();
  if (!SOURCES.some((s) => cfg.enabled[s])) return false;
  const last = Date.parse(getKv('lastRun') || 0) || 0;
  if (Date.now() - last < cfg.updateEveryHours * 3600e3) return false;
  update().catch((e) => console.error('[regional]', e.message));
  return true;
}

// ---------------------------------------------------------------- enrichment
let cache = null;
function lookupTable() {
  let stamp = 0;
  try { stamp = fs.statSync(DB_FILE).mtimeMs; } catch { return null; }
  try { stamp = Math.max(stamp, fs.statSync(`${DB_FILE}-wal`).mtimeMs); } catch { /* no wal */ }
  if (cache && cache.stamp === stamp) return cache.map;
  const d = db(true);
  if (!d) return null;
  try {
    const map = new Map();
    for (const r of d.prepare(`SELECT c.cve, a.source, a.id, a.title, a.url, a.severity, a.score, a.published FROM advisory_cves c
      JOIN advisories a ON a.source = c.source AND a.id = c.id`).all()) {
      if (!map.has(r.cve)) map.set(r.cve, []);
      map.get(r.cve).push({ source: r.source, id: r.id, title: r.title, url: r.url, severity: r.severity, score: r.score, published: r.published });
    }
    cache = { stamp, map };
    return map;
  } finally { d.close(); }
}
/** Adds regional advisories to findings (in place). Never adds or removes findings, never changes severity. */
function annotate(findings) {
  if (!Array.isArray(findings) || !findings.length) return 0;
  const map = lookupTable();
  if (!map || !map.size) return 0;
  let n = 0;
  for (const f of findings) {
    const list = map.get(String(f.cve || '').toUpperCase());
    if (!list) continue;
    f.regional = list.map((x) => ({ ...x }));
    f.sources = [...new Set([...(Array.isArray(f.sources) ? f.sources : []), ...list.map((x) => x.source)])];
    f.references = [...new Set([...(Array.isArray(f.references) ? f.references : []), ...list.map((x) => x.url).filter((u) => /^https:\/\//.test(u || ''))])];
    n++;
  }
  return n;
}

function status() {
  const d = db(true);
  const cfg = config();
  if (!d) return { file: DB_FILE, exists: false, enabled: cfg.enabled, sources: {} };
  try {
    const sources = {};
    for (const s of SOURCES) {
      const a = d.prepare('SELECT count(*) n, max(published) latest FROM advisories WHERE source = ?').get(s);
      const c = d.prepare('SELECT count(DISTINCT cve) n FROM advisory_cves WHERE source = ?').get(s);
      const last = d.prepare('SELECT * FROM runs WHERE source = ? ORDER BY id DESC LIMIT 1').get(s);
      sources[s] = { enabled: !!cfg.enabled[s], advisories: a.n, cves: c.n, latest: a.latest, lastRun: last || null };
    }
    return { file: DB_FILE, exists: true, lastRun: d.prepare("SELECT v FROM kv WHERE k = 'lastRun'").get()?.v || null, sources };
  } finally { d.close(); }
}

module.exports = { update, maybeUpdate, annotate, status, config, isRunning: () => !!running, logs: () => logs.slice(), _test: { parseJvn, parseCertIn, parseJpcertRss, DB_FILE } };
