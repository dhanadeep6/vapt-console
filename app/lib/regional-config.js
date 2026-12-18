'use strict';
/*
 * VC VAPT update 33 - settings of the regional sources (CERT-In, JVN, JPCERT/CC) edited in Settings >
 * Vulnerability feeds (VC_REGIONAL_FEEDS_V33). Reads / writes regional-feeds.json (app\config, and the copy in
 * the data folder if one exists). History is entered in months or years; the sources publish per calendar year,
 * so it is stored as yearsBack = how many previous years are needed to cover that period.
 */
const fs = require('node:fs');
const path = require('node:path');
const paths = require('./paths');

const SOURCES = ['CERT-In', 'JVN', 'JPCERT/CC'];
const MAX_MONTHS = 240;
/** VC_REGIONAL_FEEDS_V33B: find the regional-feeds.json the console really uses (not only app\config). */
function files() {
  const root = paths.root || path.join(__dirname, '..', '..');
  const fixed = [path.join(paths.config || path.join(root, 'app', 'config'), 'regional-feeds.json'), path.join(paths.data, 'regional-feeds.json'),
    path.join(__dirname, 'regional', 'regional-feeds.json'), path.join(__dirname, 'regional-feeds.json'), path.join(root, 'regional-feeds.json'), path.join(root, 'config', 'regional-feeds.json')];
  const found = fixed.filter((f) => fs.existsSync(f));
  if (!found.length) {
    const walk = (dir, depth) => {
      if (depth > 4 || found.length) return;
      let list = []; try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const d of list) {
        const p = path.join(dir, d.name);
        if (d.isFile() && d.name.toLowerCase() === 'regional-feeds.json') { found.push(p); return; }
        if (d.isDirectory() && !/^(node_modules|backup|data|runtime|\.git|VC-VAPT-Update|VC-Fast)/i.test(d.name)) walk(p, depth + 1);
      }
    };
    walk(path.join(root, 'app'), 0);
  }
  return found.length ? found : [fixed[0]];
}
function readFile() {
  for (const f of files()) { try { return { file: f, j: JSON.parse(fs.readFileSync(f, 'utf8')) }; } catch { /* next */ } }
  return { file: files()[0], j: {} };
}
/** previous years needed so that "the last <months> months" are covered (0 = current year only) */
function yearsBackFor(months, now = new Date()) {
  const from = new Date(now.getFullYear(), now.getMonth() - (months - 1), 1);
  return Math.max(0, now.getFullYear() - from.getFullYear());
}
/** years unit: N years = this year + (N - 1) previous calendar years; months unit: the last N months */
function yearsBackOf(value, unit) { return unit === 'years' ? value - 1 : yearsBackFor(value); }
function get() {
  const { file, j: j0 } = readFile();
  let j = j0;
  if (!Object.keys(j).length) { try { const c = require('./regional/regional').config; const v = typeof c === 'function' ? c() : c; if (v && typeof v === 'object') j = v; } catch { /* defaults */ } }
  const yb = Number(j.certIn?.yearsBack ?? j.jvn?.yearsBack ?? 2);
  const unit = j.historyUnit === 'months' ? 'months' : 'years';
  const value = Number(j.historyValue) || (unit === 'years' ? yb + 1 : yb * 12 + 1);
  const en = j.enabled || {};
  const back = yearsBackOf(value, unit);
  return {
    configFile: file, enabled: /* never 'file': the router treats out.file as a download (VC_REGIONAL_FEEDS_V33C) */ Object.fromEntries(SOURCES.map((s) => [s, en[s] !== false])),
    historyValue: value, historyUnit: unit, yearsBack: back, fromYear: new Date().getFullYear() - back,
    updateEveryHours: Number(j.updateEveryHours) || 24, maxMonths: MAX_MONTHS, maxYears: MAX_MONTHS / 12,
  };
}
function save(b) {
  const unit = b.historyUnit === 'months' ? 'months' : 'years';
  const value = Math.round(Number(b.historyValue));
  const max = unit === 'years' ? MAX_MONTHS / 12 : MAX_MONTHS;
  if (!Number.isFinite(value) || value < 1 || value > max) throw Object.assign(new Error(`Regional history: 1 to ${max} ${unit}`), { code: 400 });
  const en = b.enabled && typeof b.enabled === 'object' ? b.enabled : {};
  const yb = yearsBackOf(value, unit);
  let wrote = 0;
  const targets = files().filter((f) => fs.existsSync(f));
  if (!targets.length) targets.push(files()[0]);
  fs.mkdirSync(path.dirname(targets[0]), { recursive: true });
  for (const f of targets) {
    let j = {};
    try { j = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { j = {}; }
    j.enabled = Object.fromEntries(SOURCES.map((s) => [s, en[s] !== false]));
    j.historyValue = value;
    j.historyUnit = unit;
    delete j.historyMonths;
    j.updateEveryHours = 24;
    j.certIn = { ...(j.certIn || {}), yearsBack: yb };
    j.jvn = { ...(j.jvn || {}), yearsBack: yb };
    if (Array.isArray(j._help) && !j._help.some((h) => /VC_REGIONAL_FEEDS_V33/.test(h))) j._help.push('historyValue / historyUnit / enabled are edited in Settings > Vulnerability feeds (VC_REGIONAL_FEEDS_V33). Updated daily together with the feed update.');
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(`${f}.tmp`, `${JSON.stringify(j, null, 2)}\n`);
    fs.renameSync(`${f}.tmp`, f);
    wrote++;
  }
  // does the running regional module already see the new values? (older versions read the file only at start)
  let applied = false;
  try {
    const reg = require('./regional/regional');
    const c = typeof reg.config === 'function' ? reg.config() : reg.config;
    applied = !!c && Number(c.certIn?.yearsBack) === yb && Number(c.jvn?.yearsBack) === yb;
  } catch { applied = false; }
  return { ...get(), saved: wrote, restartRequired: !applied };
}

module.exports = { get, save, yearsBackFor, yearsBackOf };
