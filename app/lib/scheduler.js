'use strict';
// In-app scheduler: daily feed updates and scan schedules. No Windows Task Scheduler needed for these.
const { open } = require('./db');
const settings = require('./settings');
const jobs = require('./scan/jobs');
const feeds = require('./feeds/manager');
const { newId, nowIso } = require('./util');

const pad = (n) => String(n).padStart(2, '0');
const localDate = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const GRACE_MS = 6 * 3600e3; // run a missed slot only if we are at most 6 h late

/** Returns the most recent due slot key, or null. */
function dueSlot(now, time, weekday = null) {
  const [h, m] = time.split(':').map(Number);
  const slot = new Date(now); slot.setHours(h, m, 0, 0);
  if (slot > now) return null;
  if (weekday !== null && weekday !== undefined && slot.getDay() !== Number(weekday)) return null;
  if (now - slot > GRACE_MS) return null;
  return `${localDate(slot)}T${time}`;
}

function getKv(k) { const r = open().prepare('SELECT v FROM kv WHERE k = ?').get(k); return r ? r.v : null; }
function setKv(k, v) { open().prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, v); }

function tick(now = new Date()) {
  const cfg = settings.load();
  if (cfg.privacyMode === 'online-feeds' && cfg.feeds.autoUpdate) {
    const slot = dueSlot(now, cfg.feeds.updateTime);
    if (slot && getKv('feeds.lastSlot') !== slot && !feeds.isRunning()) {
      setKv('feeds.lastSlot', slot);
      try { feeds.start({ trigger: 'schedule' }); } catch (e) { console.error('[scheduler] feed update:', e.message); }
    }
  }
  try { require('./regional-sched').tick(feeds); /* VC_REGIONAL_FEEDS_V33 */ } catch (e) { console.error('[regional]', e.message); } // VC_REGIONAL_V20
  const pending = jobs.pendingReverify();
  if (pending && !jobs.isRunning() && !feeds.isRunning()) jobs.autoReverify(pending);
  for (const s of open().prepare('SELECT * FROM schedules WHERE enabled = 1').all()) {
    const slot = dueSlot(now, s.time, s.frequency === 'weekly' ? s.weekday : null);
    if (!slot || s.last_slot === slot) continue;
    if (jobs.isRunning() || feeds.isRunning()) { // VC_SCHED_DEFER_V16: keep the slot open; retried every 30 s within the 6 h grace period
      if (getKv(`sched.deferred.${s.id}`) !== slot) { setKv(`sched.deferred.${s.id}`, slot); console.warn(`[scheduler] ${s.name}: waiting - another job/update is running; it starts as soon as that finishes (slot ${slot})`); }
      continue;
    }
    open().prepare('UPDATE schedules SET last_slot = ? WHERE id = ?').run(slot, s.id);
    try { jobs.start(s.asset_ids === 'all' ? 'all' : JSON.parse(s.asset_ids), `schedule: ${s.name}`, { notify: s.frequency === 'daily' ? { schedule: s.name } : null }); /* VC_DAILY_MAIL_V133 */ } catch (e) { console.error(`[scheduler] ${s.name}:`, e.message); }
  }
}

function validate(b) {
  const s = { name: String(b.name || '').trim().slice(0, 80), frequency: b.frequency, time: String(b.time || ''), weekday: b.frequency === 'weekly' ? Number(b.weekday) : null,
    assetIds: b.assetIds === 'all' ? 'all' : (Array.isArray(b.assetIds) ? b.assetIds.map(String) : []), enabled: b.enabled !== false };
  if (!s.name) throw new Error('Schedule name is required');
  if (!['daily', 'weekly'].includes(s.frequency)) throw new Error('Frequency must be daily or weekly');
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(s.time)) throw new Error('Time must be HH:MM');
  if (s.frequency === 'weekly' && !(s.weekday >= 0 && s.weekday <= 6)) throw new Error('Pick a weekday');
  if (s.assetIds !== 'all' && !s.assetIds.length) throw new Error('Pick assets or "all"');
  return s;
}

const schedules = {
  list: () => open().prepare('SELECT * FROM schedules ORDER BY name').all().map((r) => ({ ...r, assetIds: r.asset_ids === 'all' ? 'all' : JSON.parse(r.asset_ids), enabled: !!r.enabled })),
  save(b) {
    const s = validate(b);
    const ids = s.assetIds === 'all' ? 'all' : JSON.stringify(s.assetIds);
    if (b.id) open().prepare('UPDATE schedules SET name=?, frequency=?, time=?, weekday=?, asset_ids=?, enabled=? WHERE id=?').run(s.name, s.frequency, s.time, s.weekday, ids, s.enabled ? 1 : 0, b.id);
    else open().prepare('INSERT INTO schedules (id, name, frequency, time, weekday, asset_ids, enabled, created_at) VALUES (?,?,?,?,?,?,?,?)').run(newId(6), s.name, s.frequency, s.time, s.weekday, ids, s.enabled ? 1 : 0, nowIso());
  },
  remove: (id) => open().prepare('DELETE FROM schedules WHERE id = ?').run(id),
};

let timer = null;
function startTimer() { timer = setInterval(() => { try { tick(); } catch (e) { console.error('[scheduler]', e.message); } }, 30000); }
function stopTimer() { clearInterval(timer); }

module.exports = { tick, dueSlot, schedules, startTimer, stopTimer };
