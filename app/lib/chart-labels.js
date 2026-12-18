'use strict';
/*
 * VC VAPT update 31 - names shown in the dashboard "Activity history" chart (VC_REGIONAL_VIEW_V31).
 * Everyone reads them (GET /api/chart-labels); only administrators change them (PUT /api/admin/chart-labels).
 * Stored in <data>\chart-labels.json. An empty value means "use the default name".
 */
const fs = require('node:fs');
const path = require('node:path');

let DATA;
try { DATA = require('./paths').data; } catch { DATA = null; }
if (!DATA) DATA = path.join(__dirname, '..', '..', 'data');
const FILE = path.join(DATA, 'chart-labels.json');

const DEFAULTS = {
  title: 'Activity history',
  incoming: 'Incoming',
  resolvedScan: 'Resolved by scan',
  resolvedReview: 'Closed by review',
  newlyExploited: 'Newly exploited',
  failedScan: 'Failed scan',
  scansOk: 'Scans ok',
};
const DESCRIPTIONS = {
  title: 'Card title',
  incoming: 'New findings compared with the previous scan',
  resolvedScan: 'Findings no longer detected by a later scan',
  resolvedReview: 'Findings closed by a review (False positive, Accepted risk, Remediated)',
  newlyExploited: 'Findings that became known-exploited (red dot)',
  failedScan: 'Days with a failed scan (amber mark)',
  scansOk: 'Successful scan runs',
};
const MAX = 40;

function read() {
  try { const j = JSON.parse(fs.readFileSync(FILE, 'utf8')); return j && typeof j.labels === 'object' && j.labels ? j : { labels: {} }; } catch { return { labels: {} }; }
}
function get() {
  const d = read();
  const labels = { ...DEFAULTS };
  for (const k of Object.keys(DEFAULTS)) if (typeof d.labels[k] === 'string' && d.labels[k].trim()) labels[k] = d.labels[k].trim();
  return { labels, defaults: DEFAULTS, descriptions: DESCRIPTIONS, custom: Object.keys(d.labels).filter((k) => k in DEFAULTS), updatedAt: d.updatedAt || null, updatedBy: d.updatedBy || null, max: MAX };
}
function save(input, by) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw Object.assign(new Error('labels must be an object'), { code: 400 });
  const labels = {};
  for (const [k, v] of Object.entries(input)) {
    if (!(k in DEFAULTS)) throw Object.assign(new Error(`Unknown label: ${k}`), { code: 400 });
    const s = String(v ?? '').replace(/\s+/g, ' ').trim();
    if (!s || s === DEFAULTS[k]) continue;
    if (s.length > MAX) throw Object.assign(new Error(`"${DEFAULTS[k]}": at most ${MAX} characters`), { code: 400 });
    if (/[<>\u0000-\u001f]/.test(s)) throw Object.assign(new Error(`"${DEFAULTS[k]}": < and > are not allowed`), { code: 400 });
    labels[k] = s;
  }
  fs.mkdirSync(DATA, { recursive: true });
  const tmp = `${FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify({ labels, updatedAt: new Date().toISOString(), updatedBy: String(by || '') }, null, 2)}\n`);
  fs.renameSync(tmp, FILE);
  return get();
}

module.exports = { get, save, DEFAULTS, FILE };
