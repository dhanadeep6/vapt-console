'use strict';
/*
 * VC VAPT update 32 - status of the regional advisory sources (CERT-In, JVN, JPCERT/CC) for the Feeds page.
 * VC_REGIONAL_VIEW_V31 VC_REGIONAL_VIEW_V32. Read-only: never downloads, never writes.
 *
 * Records:  counted from data\regional-advisories.sqlite (opened read-only) - the real stored totals per source
 *           and per year. Falls back to the "[regional]" log lines only if the database cannot be read.
 * Status:   an error counts only if it is NEWER than the last successful run of that source, so an old failure
 *           (e.g. JVN 2024 on 23 Nov, before the API fallback) no longer shows once a later run succeeded.
 * Gaps:     years of the last 3 that have no stored records are listed as "no data for ...".
 */
const fs = require('node:fs');
const path = require('node:path');
const paths = require('./paths');

const SOURCES = [
  { key: 'CERT-In', label: 'CERT-In (India)', match: (m) => /^CERT-In\b/i.test(m), db: /cert-?in/i },
  { key: 'JVN', label: 'JVN (Japan)', match: (m) => /^JVN\b/.test(m), db: /^jvn/i },
  { key: 'JPCERT/CC', label: 'JPCERT/CC (Japan)', match: (m) => /^JPCERT/i.test(m), db: /jpcert/i },
];
const DB_FILE = path.join(paths.data, 'regional-advisories.sqlite');
const LOG_TAIL = 16 * 1024 * 1024;
const LINE_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+\w+\s+\[regional\]\s+(.*)$/;
const qi = (s) => `"${String(s).replace(/"/g, '""')}"`;

function readTail(file, max) {
  let fd;
  try {
    const size = fs.statSync(file).size, len = Math.min(size, max), buf = Buffer.alloc(len);
    fd = fs.openSync(file, 'r'); fs.readSync(fd, buf, 0, len, size - len);
    return buf.toString('utf8');
  } catch { return ''; } finally { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* ignore */ } }
}

function fromLog() {
  const out = Object.fromEntries(SOURCES.map((s) => [s.key, { lastAt: null, lastOkAt: null, lastError: null, lastErrorAt: null, years: {}, failedYears: {} }]));
  const file = path.join(paths.logs || path.join(paths.data, 'logs'), 'app.log');
  for (const line of readTail(file, LOG_TAIL).split(/\r?\n/)) {
    const m = line.match(LINE_RE);
    if (!m) continue;
    const [, at, msg] = m;
    const src = SOURCES.find((s) => s.match(msg));
    if (!src) continue;
    const o = out[src.key];
    o.lastAt = at;
    const y = (msg.match(/\b(20\d\d)\b/) || [])[1];
    if (/\bfailed\b|\berror\b|HTTP [45]\d\d/i.test(msg)) {
      if (/yearly file HTTP \d+ - trying the API/i.test(msg)) continue; // fallback in progress, not a failure
      o.lastError = msg.replace(/^\S+\s+failed:\s*/i, ''); o.lastErrorAt = at;
      if (y) o.failedYears[y] = at;
      continue;
    }
    o.lastOkAt = at;
    if (y) delete o.failedYears[y];
    let c;
    if ((c = msg.match(/^JVN (\d{4}): (\d+) advisories/i))) o.years[c[1]] = Number(c[2]);
    else if ((c = msg.match(/^CERT-In (\d{4}): (\d+) new/i))) o.years[c[1]] = (o.years[c[1]] || 0) + Number(c[2]);
  }
  return out;
}

/** Real totals from the regional database: finds the table with a "source" column that holds the advisories. */
function fromDb() {
  if (!fs.existsSync(DB_FILE)) return { ok: false, error: 'regional-advisories.sqlite not found' };
  let db;
  try {
    const { DatabaseSync } = require('node:sqlite');
    db = new DatabaseSync(DB_FILE, { readOnly: true });
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all().map((r) => r.name);
    let best = null;
    for (const t of tables) {
      const cols = db.prepare(`PRAGMA table_info(${qi(t)})`).all().map((c) => c.name);
      const lc = cols.map((c) => c.toLowerCase());
      if (!lc.includes('source')) continue;
      const n = db.prepare(`SELECT count(*) n FROM ${qi(t)}`).get().n;
      const score = (lc.includes('title') ? 2 : 0) + (lc.includes('url') ? 1 : 0) + (lc.includes('id') ? 1 : 0);
      if (!best || score > best.score || (score === best.score && n > best.n)) best = { t, cols, lc, n, score };
    }
    if (!best) return { ok: false, error: 'no table with a source column' };
    const col = (names) => { for (const nm of names) { const i = best.lc.indexOf(nm); if (i >= 0) return best.cols[i]; } return null; };
    const src = col(['source']);
    const pub = col(['published', 'published_at', 'date_public', 'first_published', 'issued', 'date', 'updated']);
    const upd = col(['fetched_at', 'updated_at', 'stored_at', 'created_at', 'updated', 'modified']);
    const totals = {};
    for (const r of db.prepare(`SELECT ${qi(src)} s, count(*) n${upd ? `, max(${qi(upd)}) u` : ''} FROM ${qi(best.t)} GROUP BY ${qi(src)}`).all()) totals[String(r.s)] = { n: r.n, u: r.u || null, years: {} };
    if (pub) {
      for (const r of db.prepare(`SELECT ${qi(src)} s, substr(${qi(pub)}, 1, 4) y, count(*) n FROM ${qi(best.t)} GROUP BY 1, 2`).all()) {
        if (!/^(19|20)\d\d$/.test(String(r.y)) || !totals[String(r.s)]) continue;
        totals[String(r.s)].years[r.y] = r.n;
      }
    }
    return { ok: true, table: best.t, totals };
  } catch (e) {
    return { ok: false, error: e.message };
  } finally { try { db && db.close(); } catch { /* ignore */ } }
}

function config() {
  let enabled = null, env = {};
  try { env = require('./mailer').loadEnv(); } catch { env = process.env; }
  for (const f of [path.join(paths.config || path.join(paths.app, 'config'), 'regional-feeds.json'), path.join(paths.data, 'regional-feeds.json')]) {
    try { enabled = JSON.parse(fs.readFileSync(f, 'utf8')).enabled || null; break; } catch { /* next */ }
  }
  return { enabled, allOff: /^(off|false|0|no)$/i.test(String(env.REGIONAL_FEEDS || process.env.REGIONAL_FEEDS || '')) };
}

let cache = null;
function status() {
  if (cache && Date.now() - cache.at < 60000) return cache.data;
  const log = fromLog(), db = fromDb(), cfg = config();
  const cy = new Date().getFullYear();
  let dbMtime = null;
  try { dbMtime = [DB_FILE, `${DB_FILE}-wal`].map((f) => { try { return fs.statSync(f).mtime.toISOString(); } catch { return ''; } }).sort().pop() || null; } catch { /* ignore */ }
  const sources = SOURCES.map((s) => {
    const l = log[s.key];
    const key = db.ok ? Object.keys(db.totals).find((k) => k === s.key || s.db.test(k)) : null;
    const t = key ? db.totals[key] : null;
    const years = t && Object.keys(t.years).length ? t.years : l.years;
    const records = db.ok ? (t ? t.n : 0) : (Object.values(l.years).reduce((a, n) => a + n, 0) || null);
    const enabled = cfg.allOff ? false : cfg.enabled && s.key in cfg.enabled ? !!cfg.enabled[s.key] : true;
    const currentError = l.lastErrorAt && (!l.lastOkAt || l.lastErrorAt > l.lastOkAt);
    const failing = Object.entries(l.failedYears).filter(([, at]) => !l.lastOkAt || at > l.lastOkAt).map(([y]) => y).sort();
    const yearly = s.key !== 'JPCERT/CC';
    const missingYears = db.ok && yearly && t && Object.keys(t.years).length ? [cy - 2, cy - 1, cy].map(String).filter((y) => !t.years[y]) : [];
    const checkedAt = [l.lastAt, t && t.u].filter(Boolean).sort().pop() || null;
    const state = !enabled ? 'off' : !l.lastAt && !records ? 'never' : currentError || failing.length ? 'warn' : 'ok';
    return { source: s.key, label: s.label, enabled, state, records, recordsBasis: db.ok ? 'database' : records ? 'log' : null, years,
      failingYears: failing, missingYears, checkedAt, lastOkAt: l.lastOkAt, lastError: currentError ? l.lastError : null, lastErrorAt: currentError ? l.lastErrorAt : null,
      oldError: !currentError && l.lastError ? { message: l.lastError, at: l.lastErrorAt } : null };
  });
  const data = { generatedAt: new Date().toISOString(), allOff: cfg.allOff, database: db.ok ? { file: path.basename(DB_FILE), table: db.table, modifiedAt: dbMtime } : { error: db.error },
    usage: 'Enrichment: adds CERT-In / JVN / JPCERT advisory IDs and links to findings that have the same CVE (applied when findings are matched - Re-verify or Scan).', sources };
  cache = { at: Date.now(), data };
  return data;
}

module.exports = { status, _test: { fromLog, fromDb, LINE_RE } };
