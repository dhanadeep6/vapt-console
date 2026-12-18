'use strict';
/*
 * VC VAPT update 53 - dashboards and group visibility (VC_V53_SCOPE).
 *
 * Stored in <data>\dashboards.json (same style as report-groups.json / features.json; .env is never written):
 *   groups[KEY] { inMain: bool, userVisible: bool }   KEY = report group key (ERP, WEB, AI, ..., OTHER, custom keys)
 *       inMain      false -> the group's assets are NOT counted on the main dashboard (they have their own dashboard)
 *       userVisible false -> normal users never see the group's assets (dashboards, assets, findings, reports);
 *                            administrators always see everything
 *   boards[]      { id, name, description, groups: [KEY], visibleToUsers, order, archived, createdAt, createdBy, updatedAt }
 * A group that is not listed keeps today's behaviour: counted on the main dashboard and visible to everybody.
 * Groups come from asset-groups.js (the same groups as the report e-mail and the Assets page).
 */
const fs = require('node:fs');
const path = require('node:path');

let DATA;
try { DATA = require('../paths').data; } catch { DATA = null; }
if (!DATA) DATA = path.join(__dirname, '..', '..', '..', 'data');
const FILE = path.join(DATA, 'dashboards.json');
const NAME_RE = /^[\p{L}\p{N} .,'()&/\-]{1,60}$/u;
const ID_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const RESERVED = new Set(['main', 'all']);
const MAX_BOARDS = 50;

let cache = null;
function read() {
  let st = 0;
  try { st = fs.statSync(FILE).mtimeMs; } catch { return { groups: {}, boards: [] }; }
  if (cache && cache.st === st) return cache.data;
  let d = null;
  try { d = JSON.parse(fs.readFileSync(FILE, 'utf8').replace(/^\uFEFF/, '')); } catch { d = null; }
  if (!d || typeof d !== 'object') d = {};
  d = { groups: d.groups && typeof d.groups === 'object' ? d.groups : {}, boards: Array.isArray(d.boards) ? d.boards : [], updatedAt: d.updatedAt || null, updatedBy: d.updatedBy || null };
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

/** asset id -> group key, and the group list (key, label, owner, assets). Never throws. */
function groupInfo() {
  try {
    const g = require('../asset-groups').all();
    const byAsset = {};
    for (const [id, x] of Object.entries(g.assets || {})) byAsset[id] = x.key;
    return { byAsset, groups: (g.groups || []).map((x) => ({ key: x.key, label: x.label, owner: x.owner || '', assets: x.assets || 0, isDefault: !!x.isDefault, custom: !!x.custom })) };
  } catch (e) {
    console.error('[v53-scope] groups unavailable:', e.message);
    return { byAsset: {}, groups: [] };
  }
}
const scopeOf = (d, key) => {
  const s = d.groups[key] || {};
  return { inMain: s.inMain !== false, userVisible: s.userVisible !== false };
};

/** Asset ids the caller may see at all (null = everything: administrators, or no group hidden). */
function visibleAssetIds(isAdmin) {
  if (isAdmin) return null;
  const d = read();
  const hidden = new Set(Object.keys(d.groups).filter((k) => !scopeOf(d, k).userVisible));
  if (!hidden.size) return null;
  const { byAsset } = groupInfo();
  const out = new Set();
  let all = [];
  try { all = require('../store').assets.list(); } catch { all = []; }
  for (const a of all) if (!hidden.has(byAsset[a.id] || 'OTHER')) out.add(a.id);
  return out;
}
const canSee = (isAdmin, assetId) => { const v = visibleAssetIds(isAdmin); return !v || v.has(String(assetId)); };

/** Boards the caller can open (main first). */
function boardsFor(isAdmin) {
  const d = read();
  const list = d.boards.filter((b) => !b.archived && (isAdmin || b.visibleToUsers)).sort((a, b) => (a.order || 0) - (b.order || 0) || String(a.name).localeCompare(String(b.name)));
  const out = [{ id: 'main', name: 'Main dashboard', main: true }];
  for (const b of list) out.push({ id: b.id, name: b.name, description: b.description || '', groups: b.groups || [], visibleToUsers: !!b.visibleToUsers });
  if (isAdmin) out.push({ id: 'all', name: 'All assets (administrators)', all: true });
  return out;
}

/**
 * Asset ids that belong to a dashboard for this caller. Throws {code:403/404} when the board cannot be opened.
 *   main  : visible assets whose group is counted on the main dashboard
 *   all   : administrators only - every asset
 *   <id>  : visible assets whose group is on that board
 * Returns null only for "all" (no filter).
 */
function boardAssetIds(boardId, isAdmin) {
  const id = String(boardId || 'main').toLowerCase();
  const d = read();
  const { byAsset } = groupInfo();
  const visible = visibleAssetIds(isAdmin);
  let all = [];
  try { all = require('../store').assets.list(); } catch { all = []; }
  const keyOf = (a) => byAsset[a.id] || 'OTHER';
  if (id === 'all') {
    if (!isAdmin) throw Object.assign(new Error('Only administrators can open the all-assets dashboard'), { code: 403 });
    return null;
  }
  if (id === 'main') {
    return new Set(all.filter((a) => (!visible || visible.has(a.id)) && scopeOf(d, keyOf(a)).inMain).map((a) => a.id));
  }
  const b = d.boards.find((x) => x.id === id && !x.archived);
  if (!b) throw Object.assign(new Error('Dashboard not found'), { code: 404 });
  if (!isAdmin && !b.visibleToUsers) throw Object.assign(new Error('This dashboard is for administrators only'), { code: 403 });
  const keys = new Set(b.groups || []);
  return new Set(all.filter((a) => (!visible || visible.has(a.id)) && keys.has(keyOf(a))).map((a) => a.id));
}

/** Everything the Admin card needs. */
function adminState() {
  const d = read();
  const { groups } = groupInfo();
  return {
    updatedAt: d.updatedAt, updatedBy: d.updatedBy,
    groups: groups.map((g) => ({ ...g, ...scopeOf(d, g.key), boards: d.boards.filter((b) => !b.archived && (b.groups || []).includes(g.key)).map((b) => b.name) })),
    boards: d.boards.slice().sort((a, b) => (a.order || 0) - (b.order || 0)),
  };
}

const clean = (s) => String(s ?? '').trim().replace(/\s+/g, ' ');
function slug(name, taken) {
  const base = (clean(name).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'dashboard').slice(0, 32);
  let id = base;
  for (let i = 2; taken.has(id) || RESERVED.has(id); i++) id = `${base.slice(0, 30)}-${i}`;
  return id;
}

/** Saves the whole configuration from the Admin card. Validates everything first; nothing is written on error. */
function save(body = {}, by = '') {
  const { groups: known } = groupInfo();
  const keys = new Set(known.map((g) => g.key));
  const cur = read();
  const groups = {};
  for (const [k, v] of Object.entries(body.groups || {})) {
    const key = String(k).toUpperCase();
    if (!keys.has(key)) throw new Error(`Unknown group ${key}`);
    const s = { inMain: v && v.inMain !== false, userVisible: v && v.userVisible !== false };
    if (!s.inMain || !s.userVisible) groups[key] = s; // default (true/true) is not stored
  }
  if (!Array.isArray(body.boards)) throw new Error('boards must be a list');
  if (body.boards.length > MAX_BOARDS) throw new Error(`At most ${MAX_BOARDS} dashboards`);
  const taken = new Set();
  const boards = [];
  const now = new Date().toISOString();
  body.boards.forEach((b, i) => {
    const name = clean(b && b.name);
    if (!NAME_RE.test(name)) throw new Error(`Dashboard ${i + 1}: name must be 1-60 letters, digits, spaces or . , ' ( ) & / -`);
    let id = String((b && b.id) || '').toLowerCase();
    const old = id ? cur.boards.find((x) => x.id === id) : null;
    if (!id || !old) id = ID_RE.test(id) && !RESERVED.has(id) && !taken.has(id) ? id : slug(name, taken);
    if (taken.has(id)) throw new Error(`Dashboard "${name}": duplicate id`);
    taken.add(id);
    const gs = [...new Set((Array.isArray(b.groups) ? b.groups : []).map((x) => String(x).toUpperCase()))];
    const bad = gs.filter((x) => !keys.has(x));
    if (bad.length) throw new Error(`Dashboard "${name}": unknown group(s) ${bad.join(', ')}`);
    if (!gs.length && !b.archived) throw new Error(`Dashboard "${name}": choose at least one group`);
    boards.push({
      id, name, description: clean(b.description).slice(0, 200), groups: gs, visibleToUsers: !!b.visibleToUsers, order: Number.isFinite(Number(b.order)) ? Number(b.order) : i,
      archived: !!b.archived, createdAt: old?.createdAt || now, createdBy: old?.createdBy || String(by || ''), updatedAt: now,
    });
  });
  write({ groups, boards, updatedAt: now, updatedBy: String(by || '') });
  return adminState();
}

module.exports = { FILE, read, visibleAssetIds, canSee, boardsFor, boardAssetIds, adminState, save, groupInfo };
