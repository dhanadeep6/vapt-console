'use strict';
/*
 * VC VAPT - report groups edited in the console (VC_GROUP_EDIT_V25).
 * Stored in <data>\report-groups.json, applied ON TOP of .env (VAPT_MAIL_GROUPS ...):
 *   groups[KEY]  { label, owner, to[], cc[], custom? }  - edit an .env group (incl. OTHER = general) or a new custom group
 *   assets[id]   KEY                                    - asset moved into a group (wins over name/tag patterns)
 * Used by the console AND the report e-mail (mail-groups.js), so both always agree. .env is never written.
 */
const fs = require('node:fs');
const path = require('node:path');
let DATA;
try { DATA = require('./paths').data; } catch { DATA = null; }
if (!DATA) DATA = path.join(__dirname, '..', '..', 'data');
const FILE = path.join(DATA, 'report-groups.json');
const LABEL_RE = /^[\p{L}\p{N} .,'()&/\-]{1,60}$/u;
const NAME_RE = /^[\p{L}\p{N} .,'()&\-]{1,80}$/u;
const MAIL_RE = /^[^\s@<>"',;]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
const clean = (s) => String(s ?? '').trim().replace(/\s+/g, ' ');
let cache = null;

function read() {
  let st = 0; try { st = fs.statSync(FILE).mtimeMs; } catch { return { groups: {}, assets: {} }; }
  if (cache && cache.st === st) return cache.data;
  let d; try { d = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { d = null; }
  if (!d || typeof d !== 'object') d = {};
  d = { groups: d.groups && typeof d.groups === 'object' ? d.groups : {}, assets: d.assets && typeof d.assets === 'object' ? d.assets : {} };
  cache = { st, data: d };
  return d;
}
function write(d) {
  fs.mkdirSync(DATA, { recursive: true });
  const tmp = `${FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(d, null, 2)}\n`);
  fs.renameSync(tmp, FILE);
  cache = null;
}
const copy = () => JSON.parse(JSON.stringify(read()));

// ---------- applied by mail-groups.js and asset-groups.js ----------
function merge(g, c) {
  if (!c) return g;
  return { ...g, label: c.label ?? g.label, owner: c.owner ?? g.owner ?? '', to: c.to ?? g.to ?? [], cc: c.cc ?? g.cc ?? [], edited: true };
}
function applyGroups(gs) {
  const d = read();
  const out = (gs || []).map((g) => merge(g, d.groups[g.key]));
  for (const [key, c] of Object.entries(d.groups)) {
    if (!c.custom || out.some((g) => g.key === key)) continue;
    out.push({ key, custom: true, label: c.label || key, owner: c.owner || '', patterns: [], to: c.to || [], cc: c.cc || [], bcc: [] });
  }
  return out;
}
function applyDefault(def) { return def && def.key ? merge(def, read().groups[def.key]) : def; }
/** Asset moved into a group in the console -> that group, else null (patterns decide). */
function overrideFor(server, gs, def) {
  const key = read().assets[String(server?.assetId || '')];
  if (!key) return null;
  if (def && key === def.key) return { group: applyDefault(def), by: 'moved to this group' };
  const g = (gs || []).find((x) => x.key === key);
  return g ? { group: g, by: 'moved to this group' } : null;
}

// ---------- edits from the console ----------
function emails(v, what) {
  const a = Array.isArray(v) ? v : String(v ?? '').split(/[,;\s]+/);
  const out = [...new Set(a.map((x) => String(x).trim()).filter(Boolean))];
  if (out.length > 30) throw new Error(`${what}: at most 30 addresses`);
  const bad = out.find((x) => !MAIL_RE.test(x));
  if (bad) throw new Error(`${what}: "${bad}" is not a valid e-mail address`);
  return out;
}
function knownKeys() {
  let gs = [];
  try { const mg = require('./mail-groups'); gs = mg.groups(require('./mailer').loadEnv()); } catch { gs = []; }
  return new Set([...applyGroups(gs).map((g) => g.key), 'OTHER']);
}
function save(b = {}) {
  const label = clean(b.label), owner = clean(b.owner);
  if (!LABEL_RE.test(label)) throw new Error('Group name: 1-60 letters, digits, spaces or . , \' ( ) & / -');
  if (owner && !NAME_RE.test(owner)) throw new Error('Responsible person: letters, digits, spaces or . , \' ( ) & - (max 80)');
  const to = emails(b.to, 'To'), cc = emails(b.cc, 'Cc');
  const d = copy();
  let key = String(b.key || '').toUpperCase();
  if (key) {
    if (!knownKeys().has(key)) throw new Error(`Unknown group ${key}`);
    d.groups[key] = { ...(d.groups[key] || {}), label, owner, to, cc, updatedAt: new Date().toISOString() };
  } else {
    const known = knownKeys();
    const base = (label.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'GROUP').slice(0, 20);
    key = base; for (let i = 2; known.has(key) || d.groups[key] || key === 'OTHER'; i++) key = `${base.slice(0, 17)}_${i}`;
    d.groups[key] = { custom: true, label, owner, to, cc, createdAt: new Date().toISOString() };
  }
  write(d);
  return { ok: true, key, label, owner, to, cc };
}
/** Custom group: deleted (its assets go back to automatic). .env group: console changes removed (back to .env). */
function remove(key) {
  key = String(key || '').toUpperCase();
  const d = copy();
  const c = d.groups[key];
  if (!c) throw new Error('Nothing to reset - this group has no changes made in the console');
  delete d.groups[key];
  let moved = 0;
  if (c.custom) for (const [id, k] of Object.entries(d.assets)) if (k === key) { delete d.assets[id]; moved++; }
  write(d);
  return { ok: true, key, deleted: !!c.custom, reset: !c.custom, assetsBackToAutomatic: moved };
}
/** Move assets into a group; key '' = back to automatic (name / host / tag patterns). */
function assign(assetIds, key, knownAssets) {
  if (!Array.isArray(assetIds) || !assetIds.length) throw new Error('Select at least one asset');
  if (assetIds.length > 5000) throw new Error('Too many assets in one request');
  const ids = [...new Set(assetIds.map(String))];
  const bad = knownAssets ? ids.filter((x) => !knownAssets.has(x)) : [];
  if (bad.length) throw new Error(`Unknown asset id(s): ${bad.slice(0, 5).join(', ')}`);
  key = String(key || '').toUpperCase();
  if (key && !knownKeys().has(key)) throw new Error(`Unknown group ${key}`);
  const d = copy();
  for (const id of ids) { if (key) d.assets[id] = key; else delete d.assets[id]; }
  write(d);
  return { ok: true, key: key || null, count: ids.length };
}
module.exports = { applyGroups, applyDefault, overrideFor, save, remove, assign, read, FILE };
