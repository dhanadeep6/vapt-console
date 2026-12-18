'use strict';
/*
 * VC VAPT - assign assets to a person (VC_ASSET_OWNERS_V23, VC_GROUP_EDIT_V25: rename).
 * Stored in <data>\asset-owners.json. One person per asset; that person is the asset's responsible person.
 */
const fs = require('node:fs');
const path = require('node:path');
let DATA;
try { DATA = require('./paths').data; } catch { DATA = null; }
if (!DATA) DATA = path.join(__dirname, '..', '..', 'data');
const FILE = path.join(DATA, 'asset-owners.json');
const NAME_RE = /^[\p{L}\p{N} .,'()&\-]{1,80}$/u;
const MAIL_RE = /^[^\s@<>"',;]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
let cache = null;
function read() {
  let st = 0; try { st = fs.statSync(FILE).mtimeMs; } catch { return { assignments: {} }; }
  if (cache && cache.st === st) return cache.data;
  let data; try { data = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { data = null; }
  if (!data || typeof data.assignments !== 'object') data = { assignments: {} };
  cache = { st, data };
  return data;
}
function write(data) {
  fs.mkdirSync(DATA, { recursive: true });
  const tmp = `${FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`);
  fs.renameSync(tmp, FILE);
  cache = null;
}
const clean = (s) => String(s ?? '').trim().replace(/\s+/g, ' ');
function checkName(n) { if (!NAME_RE.test(n)) throw new Error('Enter the person\'s name (letters, digits, spaces and . , \' ( ) & - only; max 80)'); }
function checkMail(m) { if (m && !MAIL_RE.test(m)) throw new Error('The e-mail address is not valid'); }
function ids(list, known) {
  if (!Array.isArray(list) || !list.length) throw new Error('Select at least one asset');
  if (list.length > 5000) throw new Error('Too many assets in one request');
  const out = [...new Set(list.map(String))];
  const bad = known ? out.filter((x) => !known.has(x)) : [];
  if (bad.length) throw new Error(`Unknown asset id(s): ${bad.slice(0, 5).join(', ')}`);
  return out;
}
function byAsset() { return read().assignments; }
function list(assets = []) {
  const a = byAsset();
  const names = new Map(assets.map((x) => [x.id, x.name]));
  const people = new Map();
  for (const [id, p] of Object.entries(a)) {
    if (!names.has(id) && assets.length) continue;
    const k = p.name.toLowerCase();
    if (!people.has(k)) people.set(k, { name: p.name, email: p.email || '', assets: [] });
    const e = people.get(k);
    if (!e.email && p.email) e.email = p.email;
    e.assets.push({ id, name: names.get(id) || id });
  }
  for (const p of people.values()) p.assets.sort((x, y) => x.name.localeCompare(y.name));
  return { assignments: a, people: [...people.values()].sort((x, y) => x.name.localeCompare(y.name)) };
}
function assign(assetIds, name, email, known) {
  const n = clean(name), m = clean(email);
  checkName(n); checkMail(m);
  const list1 = ids(assetIds, known);
  const next = { assignments: { ...read().assignments } };
  const at = new Date().toISOString();
  for (const id of list1) next.assignments[id] = { name: n, email: m, at };
  write(next);
  return { ok: true, assigned: list1.length, name: n };
}
function clear(assetIds) {
  const list1 = ids(assetIds, null);
  const next = { assignments: { ...read().assignments } };
  let removed = 0;
  for (const id of list1) if (next.assignments[id]) { delete next.assignments[id]; removed++; }
  write(next);
  return { ok: true, removed };
}
/** Rename a person (and optionally change the e-mail) on all their assets. */
function rename(from, to, email) {
  const f = clean(from).toLowerCase(), n = clean(to), m = email === undefined ? undefined : clean(email);
  if (!f) throw new Error('Which person?');
  checkName(n); if (m !== undefined) checkMail(m);
  const next = { assignments: { ...read().assignments } };
  let changed = 0;
  for (const [id, p] of Object.entries(next.assignments)) {
    if (String(p.name).toLowerCase() !== f) continue;
    next.assignments[id] = { ...p, name: n, email: m === undefined ? p.email : m, at: new Date().toISOString() };
    changed++;
  }
  if (!changed) throw new Error('No assets are assigned to that person');
  write(next);
  return { ok: true, changed, name: n };
}
module.exports = { byAsset, list, assign, clear, rename, FILE };
