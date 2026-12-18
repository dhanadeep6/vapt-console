'use strict';
// Imports endoflife.date product files ([{cycle, eol, latest, releaseDate, ...}]) into table "eol".
function create(db) {
  db.exec('CREATE TABLE IF NOT EXISTS eol (product TEXT, cycle TEXT, eol TEXT, support TEXT, latest TEXT, release_date TEXT, PRIMARY KEY (product, cycle))');
}
function importProduct(db, product, cycles) {
  if (!Array.isArray(cycles)) throw new Error(`end-of-life data for ${product} is not a list`);
  const ins = db.prepare('INSERT OR REPLACE INTO eol VALUES (?,?,?,?,?,?)');
  db.prepare('DELETE FROM eol WHERE product = ?').run(product);
  let n = 0;
  for (const c of cycles) {
    if (!c || c.cycle === undefined || c.cycle === null) continue;
    const s = (v) => (v === undefined || v === null ? null : String(v));
    ins.run(product, String(c.cycle), s(c.eol), s(c.support), s(c.latest), s(c.releaseDate));
    n++;
  }
  return n;
}
/** Product slugs named in the naming configuration (never inventory data). */
function slugsFrom(identities) {
  const out = new Set();
  const visit = (o) => { if (o?.eol?.product && /^[a-z0-9][a-z0-9.-]{0,60}$/.test(o.eol.product)) out.add(o.eol.product); };
  for (const i of identities || []) { visit(i); visit(i.parent); }
  return [...out];
}
module.exports = { create, importProduct, slugsFrom };
