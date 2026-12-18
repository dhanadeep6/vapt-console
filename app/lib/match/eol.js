'use strict';
/**
 * End-of-support status from the downloaded endoflife.date data (table "eol"). Naming config gives the product
 * slug and, optionally, which part of the program name is the release ("eol": { "product": "...", "cycle": "{1}" }).
 * Without "cycle", the installed version is matched to the longest release-cycle prefix (e.g. 24.22.1 -> "24").
 */
const caches = new WeakMap();
function stmt(db) {
  if (!caches.has(db)) {
    let q = null;
    try { if (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='eol'").get()) q = db.prepare('SELECT * FROM eol WHERE product = ?'); } catch { q = null; }
    caches.set(db, q);
  }
  return caches.get(db);
}
const fill = (t, m) => String(t).replace(/\{(\d)\}/g, (_, i) => String(m?.[Number(i)] ?? ''));
function lookup(db, identity, version, today = new Date()) {
  const e = identity?.eol;
  const q = stmt(db);
  if (!e || !e.product || !q) return null;
  const rows = q.all(e.product);
  if (!rows.length) return null;
  let row = null;
  if (e.cycle) {
    const want = fill(e.cycle, identity.match).trim().toLowerCase();
    if (!want) return null;
    row = rows.find((r) => String(r.cycle).toLowerCase() === want)
      || rows.filter((r) => String(r.cycle).toLowerCase().startsWith(want) && /^[^0-9a-z]/i.test(String(r.cycle).slice(want.length))).sort((a, b) => String(b.release_date || '').localeCompare(String(a.release_date || '')))[0];
  } else {
    const v = String(version || '').trim();
    for (const r of rows) {
      const cy = String(r.cycle);
      if ((v === cy || v.startsWith(`${cy}.`)) && (!row || cy.length > String(row.cycle).length)) row = r;
    }
  }
  if (!row) return { product: e.product, cycle: null, ended: null, note: 'release cycle not found in end-of-life data' };
  let ended = null, date = null;
  if (row.eol === 'true' || row.eol === '1') ended = true;
  else if (row.eol === 'false' || row.eol === '0') ended = false;
  else if (/^\d{4}-\d{2}-\d{2}$/.test(String(row.eol))) { date = row.eol; ended = new Date(`${row.eol}T00:00:00Z`) <= today; }
  return { product: e.product, cycle: row.cycle, ended, date, latest: row.latest || null, label: `${e.product} ${row.cycle}` };
}
module.exports = { lookup };
