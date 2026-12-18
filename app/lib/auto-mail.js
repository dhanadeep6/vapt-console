'use strict';
/*
 * VC VAPT update 34 - automatic daily report e-mail safety net (VC_AUTO_MAIL_V34).
 *
 * Why: the existing automatic report only goes out when a scan job was started by a DAILY schedule
 * (VAPT_MAIL_MODE=daily). Manual "Scan all", weekly schedules, re-checks after the feed update, or a daily schedule
 * that missed its slot never send it - you then had to press "Send report e-mail" yourself.
 *
 * Update 35 (VC_AUTO_MAIL_V35): the report is sent IMMEDIATELY after the daily feed update - as soon as the
 * scheduled feed update AND the automatic re-check of all assets that follows it have finished.
 * VAPT_MAIL_DAILY_TIME (default 09:30) stays as a fallback only, for days without a feed update; it is skipped
 * when the after-feed report was already sent.
 *
 * Earlier (update 34): every day at VAPT_MAIL_DAILY_TIME the console sends the same report e-mail as
 * the "Send report e-mail" button - same layout, groups, To/Cc and CSV - built from the LATEST successful scan of
 * every server, compared with the scan reported in the previous report e-mail. Skipped when:
 *   - an automatic report was already sent in the last 20 hours (no duplicates)
 *   - nothing was added or removed (unless VAPT_MAIL_ALWAYS=true)
 *   - VAPT_MAIL_DAILY_AUTO=off or VAPT_MAIL_MODE=off
 * Waits while a scan job or feed update is running (up to 6 hours after the set time).
 *
 * .env (re-read every minute, no restart needed):
 *   VAPT_MAIL_AFTER_FEEDS=on        off = do not send after the feed update
 *   VAPT_MAIL_DAILY_TIME=09:30      HH:MM fallback time, or off
 *   VAPT_MAIL_DAILY_AUTO=on         off = switch this safety net off
 *
 * Command line:
 *   node app\lib\auto-mail.js --check     why mails were / were not sent (nothing is sent)
 *   node app\lib\auto-mail.js --send      send the daily report now (even if one was sent today)
 */
const { open, audit } = require('./db');
const { sendMail, loadEnv } = require('./mailer');
const { render, csv } = require('./daily-mail')._test;
const { labelled } = require('./mail-groups')._test;

const SEV_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const NONE = ' ';
const GRACE_MS = 6 * 3600e3;
const J = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
const yes = (v) => /^(1|true|yes|on)$/i.test(String(v || '').trim());
const off = (v) => /^(0|false|no|off)$/i.test(String(v || '').trim());
const p2 = (n) => String(n).padStart(2, '0');
const dayKey = (d) => `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
const key = (f) => `${f.cve}|${f.component}`;
const sortF = (a, b) => (b.exploited ? 1 : 0) - (a.exploited ? 1 : 0) || (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || (Number(b.cvss) || 0) - (Number(a.cvss) || 0) || String(a.cve).localeCompare(String(b.cve));
const getKv = (k) => open().prepare('SELECT v FROM kv WHERE k = ?').get(k)?.v ?? null;
const setKv = (k, v) => open().prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, v);
const okScan = (id) => (id ? open().prepare("SELECT id, started_at FROM scans WHERE id = ? AND status = 'ok'").get(id) || null : null);
const findingsOf = (scanId) => open().prepare('SELECT cve, component, data FROM findings WHERE scan_id = ?').all(scanId).map((r) => ({ ...J(r.data, {}), cve: r.cve, component: r.component }));
const log = (m) => console.log(`[auto-mail] ${m}`);

function feedBusy() {
  try { if (require('./feeds/manager').isRunning()) return 'the feed update is running'; } catch { /* ignore */ }
  try { const j = require('./scan/jobs'); if (j.isRunning()) return 'the re-check / scan job is running'; if (typeof j.pendingReverify === 'function' && j.pendingReverify()) return 'the re-check after the feed update has not started yet'; } catch { /* ignore */ }
  return null;
}
/** The daily scheduled feed update of today (slot key written by the scheduler), or null. */
function todaysFeedSlot(now) {
  const slot = getKv('feeds.lastSlot');
  if (!slot || !String(slot).startsWith(dayKey(now))) return null;
  return slot;
}
function timeOf(env) { const t = String(env.VAPT_MAIL_DAILY_TIME || '09:30').trim(); if (off(t)) return null; return /^([01]\d|2[0-3]):[0-5]\d$/.test(t) ? t : '09:30'; }
function dueSlot(now, time) {
  const [h, m] = time.split(':').map(Number);
  const slot = new Date(now); slot.setHours(h, m, 0, 0);
  if (slot > now || now - slot > GRACE_MS) return null;
  return `${dayKey(slot)}T${time}`;
}
function busy() {
  try { if (require('./scan/jobs').isRunning()) return 'a scan job is running'; } catch { /* ignore */ }
  try { if (require('./feeds/manager').isRunning()) return 'the feed update is running'; } catch { /* ignore */ }
  return null;
}
function sentRecently(hours = 12) {
  const since = new Date(Date.now() - hours * 3600e3).toISOString();
  return open().prepare("SELECT ts, action, detail FROM audit WHERE action IN ('mail.daily.sent', 'mail.auto.sent') AND ts >= ? ORDER BY id DESC LIMIT 1").get(since) || null;
}

/** Latest successful scan of every server compared with the scan reported in the previous report e-mail. */
function collect() {
  const servers = [];
  const latestOk = open().prepare("SELECT id, started_at, comparison FROM scans WHERE asset_id = ? AND status = 'ok' ORDER BY started_at DESC LIMIT 1");
  const latestAny = open().prepare('SELECT id, status, error, started_at FROM scans WHERE asset_id = ? ORDER BY started_at DESC LIMIT 1');
  for (const a of open().prepare('SELECT id, name, host FROM assets ORDER BY name COLLATE NOCASE').all()) {
    const ok = latestOk.get(a.id), any = latestAny.get(a.id);
    if (!ok && !any) continue;
    if (any && any.status !== 'ok' && (!ok || String(any.started_at) > String(ok.started_at)) && Date.now() - Date.parse(any.started_at) < 36 * 3600e3) {
      servers.push({ assetId: a.id, scanId: any.id, name: a.name, host: a.host, status: any.status || 'failed', error: any.error || 'Scan failed', at: any.started_at, added: [], removed: [], note: '', total: 0 });
      continue;
    }
    if (!ok) continue;
    const srv = { assetId: a.id, scanId: ok.id, name: a.name, host: a.host, status: 'ok', error: null, at: ok.started_at, added: [], removed: [], note: '', total: 0 };
    servers.push(srv);
    let base = okScan(getKv(`dailymail.lastScan.${a.id}`));
    if (base && String(base.started_at) > String(ok.started_at)) base = null;
    if (!base) base = okScan(J(ok.comparison, null)?.baselineScanId);
    const now = findingsOf(ok.id);
    srv.total = now.length;
    if (!base) { srv.note = `First scan of this server - ${now.length} finding(s) recorded as the starting point (not listed as new).`; continue; }
    srv.baselineAt = base.started_at;
    if (base.id === ok.id) continue; // already reported, nothing new
    const old = findingsOf(base.id);
    const oldKeys = new Set(old.map(key)), nowKeys = new Set(now.map(key));
    srv.added = now.filter((f) => !oldKeys.has(key(f))).sort(sortF);
    srv.removed = old.filter((f) => !nowKeys.has(key(f))).sort(sortF);
  }
  return servers;
}
function remember(list) {
  for (const s of list) {
    if (s.status !== 'ok') continue;
    const cur = okScan(getKv(`dailymail.lastScan.${s.assetId}`));
    if (!cur || String(cur.started_at) <= String(s.at)) setKv(`dailymail.lastScan.${s.assetId}`, s.scanId);
  }
}

/** Sends one e-mail per group. Never throws. */
async function send({ force = false, by = 'automatic daily' } = {}) {
  const results = [];
  try {
    const env = loadEnv();
    const servers = collect();
    if (!servers.length) { log('no scanned servers - nothing sent'); return { sent: 0, results: [{ group: '-', status: 'skipped', detail: 'No scanned servers' }] }; }
    const route = require('./job-mail')._test.route;
    const always = force || yes(env.VAPT_MAIL_ALWAYS);
    const startedAt = new Date().toISOString();
    const id = `daily-${dayKey(new Date())}`;
    let sent = 0;
    for (const { group, servers: list } of route(servers, env)) {
      const name = group.label || 'Report';
      if (!group.to.length) { const d = `no recipients (${group.isDefault ? 'VAPT_MAIL_TO' : `VAPT_GROUP_${group.key}_TO`} is empty)`; log(`[${name}] NOT sent: ${d}`); results.push({ group: name, status: 'failed', detail: d }); continue; }
      const r = labelled(render(list, { schedule: `Daily report (${by})`, kind: 'daily', jobId: id, startedAt, groupLabel: group.label || '', owner: group.owner || '' }, env), group.label);
      if (!r.add && !r.rem && !always) { remember(list); log(`[${name}] nothing added or removed since the last report - not sent`); results.push({ group: name, status: 'skipped', detail: 'Nothing added or removed' }); continue; }
      const res = await sendMail({
        to: group.to.join(','), cc: group.cc.length ? group.cc.join(',') : NONE, bcc: group.bcc.length ? group.bcc.join(',') : NONE,
        subject: r.subject, text: r.text, html: r.html,
        attachments: [{ filename: `vulnerability-changes-${group.key.toLowerCase()}-${dayKey(new Date())}.csv`, type: 'text/csv; charset=UTF-8', content: Buffer.from(csv(list), 'utf8') }],
      });
      if (!res.success) { log(`[${name}] NOT sent: ${res.error}`); try { audit('mail.auto.failed', `[${name}] ${res.error}`); } catch { /* ignore */ } results.push({ group: name, status: 'failed', detail: res.error }); continue; }
      remember(list); sent++;
      const d = `${r.add} new, ${r.rem} no longer detected, ${list.length} server(s) - to ${res.accepted.join(', ')}`;
      log(`[${name}] sent: ${d}`);
      try { audit('mail.auto.sent', `[${name}] +${r.add} -${r.rem} to ${res.accepted.join(',')} (${by})`); } catch { /* ignore */ }
      results.push({ group: name, status: 'sent', detail: d });
    }
    return { sent, results };
  } catch (e) {
    log(`error: ${e.message}`);
    return { sent: 0, results: [...results, { group: '-', status: 'failed', detail: e.message }] };
  }
}

let waitingLogged = null, running = false;
async function fire(tag, by) {
  const recent = sentRecently();
  if (recent) { log(`${tag}: a report was already sent at ${recent.ts} - not sent twice`); return; }
  running = true;
  try { log(`${tag}: sending`); const r = await send({ by }); log(`${tag}: ${r.sent} e-mail(s) sent`); }
  finally { running = false; }
}
async function tick(now = new Date()) {
  if (running) return;
  let env;
  try { env = loadEnv(); } catch { return; }
  if (off(env.VAPT_MAIL_DAILY_AUTO) || String(env.VAPT_MAIL_MODE || '').trim().toLowerCase() === 'off') return;

  // 1. right after today's scheduled feed update + its automatic re-check (VC_AUTO_MAIL_V35)
  const feedSlot = !off(env.VAPT_MAIL_AFTER_FEEDS) && todaysFeedSlot(now);
  if (feedSlot && getKv('automail.feedSlotDone') !== feedSlot) {
    const b = feedBusy();
    if (b) { if (waitingLogged !== feedSlot) { waitingLogged = feedSlot; log(`after-feed report (${feedSlot}): waiting - ${b}`); } return; }
    setKv('automail.feedSlotDone', feedSlot);
    await fire(`after-feed report ${feedSlot}`, 'after the daily feed update');
    return;
  }

  // 2. fallback at VAPT_MAIL_DAILY_TIME (days without a feed update)
  const time = timeOf(env);
  if (!time) return;
  const done = getKv('automail.feedSlotDone');
  if (done && String(done).startsWith(dayKey(now))) return; // today's after-feed report already handled
  const slot = dueSlot(now, time);
  if (!slot || getKv('automail.lastSlot') === slot) return;
  const b = busy();
  if (b) { if (waitingLogged !== slot) { waitingLogged = slot; log(`daily report due (${slot}) - waiting: ${b}`); } return; }
  setKv('automail.lastSlot', slot);
  await fire(`daily report ${slot}`, 'automatic daily');
}
let timer = null;
function start() {
  if (timer) return;
  timer = setInterval(() => { tick().catch((e) => log(`error: ${e.message}`)); }, 60000);
  timer.unref?.();
  try { const env = loadEnv(); log(`daily report: sent right after the daily feed update${off(env.VAPT_MAIL_AFTER_FEEDS) ? ' (OFF by VAPT_MAIL_AFTER_FEEDS)' : ''}; fallback ${timeOf(env) || 'off'}${off(env.VAPT_MAIL_DAILY_AUTO) ? ' - ALL switched OFF by VAPT_MAIL_DAILY_AUTO' : ''}`); } catch { /* ignore */ }
}

function check() {
  const env = loadEnv();
  const out = [];
  const mode = String(env.VAPT_MAIL_MODE || 'daily').trim().toLowerCase();
  out.push(`SMTP_HOST                 ${env.SMTP_HOST ? env.SMTP_HOST : '(empty!) - no e-mail can be sent'}`);
  out.push(`VAPT_MAIL_MODE            ${mode}  ${mode === 'daily' ? '-> old automatic report ONLY for jobs started by a DAILY schedule' : ''}`);
  out.push(`VAPT_MAIL_ALWAYS          ${env.VAPT_MAIL_ALWAYS || '(not set)'}  ${yes(env.VAPT_MAIL_ALWAYS) ? '' : '-> no e-mail on days with no changes'}`);
  out.push(`VAPT_MAIL_AFTER_FEEDS     ${off(env.VAPT_MAIL_AFTER_FEEDS) ? 'off' : 'on'}  (send right after the daily feed update + re-check)`);
  out.push(`Today's feed update slot  ${todaysFeedSlot(new Date()) || '(not run today yet)'}  - after-feed report done for: ${getKv('automail.feedSlotDone') || 'never'}`);
  out.push(`VAPT_MAIL_DAILY_TIME      ${timeOf(env) || 'off'}  (fallback when there was no feed update)`);
  out.push(`VAPT_MAIL_DAILY_AUTO      ${off(env.VAPT_MAIL_DAILY_AUTO) ? 'off' : 'on'}`);
  out.push('', 'Scan schedules:');
  const sch = open().prepare('SELECT name, frequency, time, weekday, enabled, last_slot FROM schedules ORDER BY name').all();
  if (!sch.length) out.push('  (none) -> with VAPT_MAIL_MODE=daily the old automatic report is NEVER sent');
  for (const s of sch) out.push(`  ${s.enabled ? 'on ' : 'OFF'} ${s.frequency.padEnd(6)} ${s.time}  ${s.name}  last run slot: ${s.last_slot || 'never'}${s.frequency !== 'daily' ? '  (weekly -> no automatic report in daily mode)' : ''}`);
  out.push('', 'Last report e-mails (audit):');
  const a = open().prepare("SELECT ts, action, detail FROM audit WHERE action LIKE 'mail.%' ORDER BY id DESC LIMIT 12").all();
  if (!a.length) out.push('  (none)');
  for (const r of a) out.push(`  ${r.ts}  ${r.action.padEnd(17)} ${String(r.detail).slice(0, 140)}`);
  out.push('', 'Last report lines in scan job logs:');
  try {
    const l = open().prepare("SELECT job_id, ts, message FROM job_logs WHERE message LIKE 'Report e-mail%' ORDER BY ts DESC LIMIT 12").all();
    if (!l.length) out.push('  (none) -> no job ever tried to send the automatic report');
    for (const r of l) out.push(`  ${r.ts}  job ${r.job_id}  ${String(r.message).slice(0, 150)}`);
  } catch (e) { out.push(`  (not readable: ${e.message})`); }
  out.push('', 'Last scan jobs:');
  try { for (const j of open().prepare('SELECT id, trigger, status, started_at FROM jobs ORDER BY started_at DESC LIMIT 8').all()) out.push(`  ${j.started_at}  ${String(j.status).padEnd(9)} ${j.trigger}${/^schedule: /.test(j.trigger || '') ? '' : '   <- not a schedule: no automatic report in daily mode'}`); } catch { /* ignore */ }
  const s = collect();
  const add = s.reduce((n, x) => n + x.added.length, 0), rem = s.reduce((n, x) => n + x.removed.length, 0);
  out.push('', `Daily report if sent now: ${s.length} server(s), ${add} new, ${rem} no longer detected${!add && !rem && !yes(env.VAPT_MAIL_ALWAYS) ? ' -> would be SKIPPED (nothing changed since the last report)' : ''}`);
  return out.join('\n');
}

module.exports = { start, tick, send, collect, check, _test: { dueSlot, timeOf, todaysFeedSlot } };

if (require.main === module) {
  const arg = process.argv[2];
  if (arg === '--send') send({ force: true, by: 'command line' }).then((r) => { for (const x of r.results) console.log(`  [${x.group}] ${x.status}: ${x.detail}`); process.exit(0); });
  else { console.log(check()); process.exit(0); }
}
