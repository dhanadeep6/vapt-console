'use strict';
/*
 * VC VAPT - report group and responsible person for every asset.
 * VC_GROUP_UI_V21 VC_ASSET_OWNERS_V23 VC_RESPONSIBLE_V24 VC_GROUP_EDIT_V25
 * Group: asset moved in the console (report-groups.json) > name/host/tag patterns from .env (first match) > general.
 * Responsible: person assigned to the asset > the group's responsible person. Same rules as the report e-mail.
 */
const store = require('./store');
const { loadEnv } = require('./mailer');
const rg = require('./report-groups');
const list = (s) => String(s || '').split(/[,;]/).map((x) => x.trim()).filter(Boolean);
const wildcard = (p) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, 'i');
function config(env) {
  let mg = null; try { mg = require('./mail-groups'); } catch { /* fallback below */ }
  let gs = mg && typeof mg.groups === 'function' ? mg.groups(env) : list(env.VAPT_MAIL_GROUPS).map((raw) => {
    const key = raw.toUpperCase().replace(/[^A-Z0-9_]/g, '_'); const g = (k) => env[`VAPT_GROUP_${key}_${k}`];
    return { key, label: (g('LABEL') || `${raw} servers`).trim(), owner: String(g('OWNER') || '').trim(), patterns: list(g('SERVERS')), to: list(g('TO')), cc: list(g('CC')) };
  });
  gs = rg.applyGroups(gs);
  for (const g of gs) if (g.owner === undefined) g.owner = String(env[`VAPT_GROUP_${g.key}_OWNER`] || '').trim();
  let def = mg && typeof mg.defaultGroup === 'function' ? mg.defaultGroup(env) : null;
  if (!def || !def.key) def = { key: 'OTHER', label: (env.VAPT_MAIL_OTHER_LABEL || 'General servers').trim(), owner: String(env.VAPT_MAIL_OTHER_OWNER || '').trim(), patterns: [], to: list(env.VAPT_MAIL_TO), cc: list(env.VAPT_MAIL_CC), isDefault: true };
  def = { ...rg.applyDefault(def), isDefault: true };
  if (def.owner === undefined) def.owner = String(env.VAPT_MAIL_OTHER_OWNER || '').trim();
  return { gs, def };
}
function groupOf(a, gs, def) {
  const o = rg.overrideFor({ assetId: a.id }, gs, def);
  if (o) return { ...o, moved: true };
  const values = [a.name, a.host, ...list(String(a.tags || '').replace(/\s+/g, ','))].filter(Boolean).map(String);
  for (const g of gs) for (const p of g.patterns || []) { const re = wildcard(p); if (values.some((v) => re.test(v))) return { group: g, by: p, moved: false }; }
  return { group: def, by: null, moved: false };
}
function all() {
  const env = loadEnv();
  const { gs, def } = config(env);
  let owners = {}; try { owners = require('./asset-owners').byAsset(); } catch { /* not installed */ }
  const assets = {}; const count = new Map(); const moved = new Map(); const assigned = new Map();
  const assetList = store.assets.list();
  for (const a of assetList) {
    const { group, by, moved: mv } = groupOf(a, gs, def);
    const p = owners[a.id];
    assets[a.id] = { name: a.name, key: group.key, label: group.label, owner: group.owner || '', by, moved: !!mv,
      person: p?.name || '', personEmail: p?.email || '', responsible: p?.name || group.owner || '', responsibleBy: p?.name ? 'assigned' : group.owner ? 'group' : '' };
    count.set(group.key, (count.get(group.key) || 0) + 1);
    if (mv) moved.set(group.key, (moved.get(group.key) || 0) + 1);
    if (p?.name) { if (!assigned.has(group.key)) assigned.set(group.key, new Map()); const m = assigned.get(group.key); m.set(p.name, (m.get(p.name) || 0) + 1); }
  }
  const groups = [...gs, def].map((g) => ({ key: g.key, label: g.label, owner: g.owner || '', patterns: g.patterns || [], to: g.to || [], cc: g.cc || [],
    recipients: (g.to || []).length + (g.cc || []).length, assets: count.get(g.key) || 0, moved: moved.get(g.key) || 0, isDefault: !!g.isDefault, custom: !!g.custom, edited: !!g.edited,
    assigned: [...(assigned.get(g.key) || new Map())].map(([name, n]) => ({ name, assets: n })).sort((x, y) => y.assets - x.assets) }));
  let people = []; try { people = require('./asset-owners').list(assetList).people; } catch { /* not installed */ }
  return { assets, groups, people };
}
module.exports = { all, groupOf, _test: { wildcard } };
