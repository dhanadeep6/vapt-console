'use strict';
/*
 * VC v14.1 - send the vulnerability change report for ONE scan job on click (Scans > job > "Send report e-mail"),
 * or automatically when a job finishes if "E-mail the report when this job finishes" was ticked.
 *
 * Same e-mail as the daily report: same layout, same "New vulnerabilities" / "No longer detected" tables,
 * same CSV attachment and the same server groups / To / Cc from .env (VAPT_MAIL_GROUPS ...).
 * Uses daily-mail.js (render, csv), mail-groups.js (groups, groupFor, labelled) and mailer.js unchanged.
 *
 * Compared with:
 *   reported (default) - the scan reported in the last report e-mail for that server (like the daily report);
 *                        if that one is not older than this job's scan, the previous successful scan is used
 *   previous           - the previous successful scan of the server
 * The daily-report baseline only moves FORWARD: sending an older job never makes the next daily report repeat
 * or skip changes.
 */
const { open, audit } = require('./db');
const { sendMail, loadEnv } = require('./mailer');
const dailyMail = require('./daily-mail');
const mailGroups = require('./mail-groups');
const { render, csv } = dailyMail._test;
const { labelled } = mailGroups._test;
const SEV_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const NONE = ' '; // mailer.js: blank Cc/Bcc = nobody (otherwise the .env default is used)
const ONFINISH = 'jobmail.onfinish.';
const sending = new Set();
const J = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
const yes = (v) => /^(1|true|yes|on)$/i.test(String(v || '').trim());
const list = (s) => String(s || '').split(/[,;]/).map((x) => x.trim()).filter(Boolean);
const key = (f) => `${f.cve}|${f.component}`;
const p2 = (n) => String(n).padStart(2, '0');
const day = (s) => { const d = new Date(s || Date.now()); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`; };
const sortF = (a, b) => (b.exploited ? 1 : 0) - (a.exploited ? 1 : 0) || (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || (Number(b.cvss) || 0) - (Number(a.cvss) || 0) || String(a.cve).localeCompare(String(b.cve));
const getKv = (k) => open().prepare('SELECT v FROM kv WHERE k = ?').get(k)?.v ?? null;
const setKv = (k, v) => open().prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, v);
const delKv = (k) => open().prepare('DELETE FROM kv WHERE k = ?').run(k);
const okScan = (id) => (id ? open().prepare("SELECT id, started_at FROM scans WHERE id = ? AND status = 'ok'").get(id) || null : null);
const findingsOf = (scanId) => open().prepare('SELECT cve, component, data FROM findings WHERE scan_id = ?').all(scanId).map((r) => ({ ...J(r.data, {}), cve: r.cve, component: r.component }));
function jobLog(jobId, message) {
  try { open().prepare('INSERT INTO job_logs (job_id, ts, message) VALUES (?, ?, ?)').run(jobId, new Date().toISOString(), String(message).slice(0, 4000)); } catch { /* ignore */ }
}
function defaultGroup(env) {
  return { key: 'OTHER', label: list(env.VAPT_MAIL_GROUPS).length ? (env.VAPT_MAIL_OTHER_LABEL || 'Other servers').trim() : null,
    patterns: [], to: list(env.VAPT_MAIL_TO), cc: list(env.VAPT_MAIL_CC), bcc: list(env.VAPT_MAIL_BCC), isDefault: true };
}
/** Change data for every server of the job (same shape as daily-mail.js collect, with a safe baseline). */
function collect(jobId, compare = 'reported') {
  const rows = open().prepare(`SELECT s.id, s.asset_id, s.status, s.error, s.started_at, s.comparison, a.name, a.host
    FROM scans s JOIN assets a ON a.id = s.asset_id WHERE s.job_id = ? ORDER BY a.name COLLATE NOCASE`).all(jobId);
  const servers = [];
  for (const r of rows) {
    const srv = { assetId: r.asset_id, scanId: r.id, name: r.name, host: r.host, status: r.status, error: r.error, at: r.started_at, added: [], removed: [], note: '', total: 0, basis: null };
    servers.push(srv);
    if (r.status !== 'ok') continue;
    const now = findingsOf(r.id);
    srv.total = now.length;
    let base = null;
    if (compare !== 'previous') {
      const b = okScan(getKv(`dailymail.lastScan.${r.asset_id}`));
      if (b && b.id !== r.id && String(b.started_at) < String(r.started_at)) { base = b; srv.basis = 'last report e-mail'; }
    }
    if (!base) {
      const b = okScan(J(r.comparison, null)?.baselineScanId);
      if (b && b.id !== r.id) { base = b; srv.basis = 'previous scan'; }
    }
    if (!base) { srv.note = `First scan of this server - ${now.length} finding(s) recorded as the starting point (not listed as new).`; continue; }
    srv.baselineAt = base.started_at;
    const old = findingsOf(base.id);
    const oldKeys = new Set(old.map(key)), nowKeys = new Set(now.map(key));
    srv.added = now.filter((f) => !oldKeys.has(key(f))).sort(sortF);
    srv.removed = old.filter((f) => !nowKeys.has(key(f))).sort(sortF);
  }
  return servers;
}
/** Groups the job's servers exactly like the automatic report (VAPT_MAIL_GROUPS, first match wins). */
function route(servers, env) {
  const gs = mailGroups.groups(env), def = defaultGroup(env);
  const buckets = new Map();
  for (const s of servers) {
    const { group } = mailGroups.groupFor(s, gs, def);
    if (!buckets.has(group.key)) buckets.set(group.key, { group, servers: [] });
    buckets.get(group.key).servers.push(s);
  }
  return [...buckets.values()];
}
const count = (arr, fn) => arr.reduce((n, s) => n + fn(s), 0);
/** What would be sent - nothing is sent. */
function preview(jobId, { compare = 'reported' } = {}) {
  const env = loadEnv();
  const job = open().prepare('SELECT id, status, trigger, started_at, finished_at FROM jobs WHERE id = ?').get(jobId);
  const onFinish = J(getKv(ONFINISH + jobId), null);
  const servers = collect(jobId, compare);
  return {
    job, compare, onFinish: !!onFinish, always: yes(env.VAPT_MAIL_ALWAYS), smtpReady: !!env.SMTP_HOST && !!(env.MAIL_FROM || env.SMTP_USER),
    groups: route(servers, env).map(({ group, servers: ss }) => ({
      key: group.key, label: group.label || 'All servers', to: group.to, cc: group.cc, isDefault: !!group.isDefault,
      added: count(ss, (s) => s.added.length), removed: count(ss, (s) => s.removed.length),
      critical: count(ss, (s) => s.added.filter((f) => f.severity === 'Critical').length),
      exploited: count(ss, (s) => s.added.filter((f) => f.exploited || f.malicious).length),
      servers: ss.map((s) => ({ name: s.name, host: s.host, status: s.status, error: s.error, added: s.added.length, removed: s.removed.length, total: s.total, note: s.note, basis: s.basis, baselineAt: s.baselineAt || null })),
    })),
  };
}
/** Moves the daily-report baseline forward only (never back to an older scan). */
function remember(list1) {
  for (const s of list1) {
    if (s.status !== 'ok') continue;
    const cur = okScan(getKv(`dailymail.lastScan.${s.assetId}`));
    if (!cur || String(cur.started_at) <= String(s.at)) setKv(`dailymail.lastScan.${s.assetId}`, s.scanId);
  }
}
/**
 * Sends one e-mail per group for the job. Never throws. Writes every outcome to the job log.
 * @returns {{ sent: number, results: Array<{ group: string, status: 'sent'|'skipped'|'failed', detail: string }> }}
 */
async function send(jobId, { force = false, compare = 'reported', by = 'on click' } = {}) {
  if (sending.has(jobId)) return { sent: 0, results: [{ group: '-', status: 'skipped', detail: 'An e-mail for this job is already being sent.' }] };
  sending.add(jobId);
  const results = [];
  const log = (m) => jobLog(jobId, m);
  try {
    const env = loadEnv();
    const job = open().prepare('SELECT started_at, trigger FROM jobs WHERE id = ?').get(jobId);
    if (!job) return { sent: 0, results: [{ group: '-', status: 'failed', detail: 'Job not found.' }] };
    const servers = collect(jobId, compare === 'previous' ? 'previous' : 'reported');
    if (!servers.length) { log(`Report e-mail (${by}): no scan results in this job - nothing sent.`); return { sent: 0, results: [{ group: '-', status: 'skipped', detail: 'No scan results in this job.' }] }; }
    const always = force || yes(env.VAPT_MAIL_ALWAYS);
    let sent = 0;
    for (const { group, servers: list1 } of route(servers, env)) {
      const name = group.label || 'Report';
      if (!group.to.length) {
        const d = `no recipients (${group.isDefault ? 'VAPT_MAIL_TO' : `VAPT_GROUP_${group.key}_TO`} is empty in .env) - servers: ${list1.map((s) => s.name).join(', ')}`;
        log(`Report e-mail [${name}] (${by}) NOT sent: ${d}.`); results.push({ group: name, status: 'failed', detail: d }); continue;
      }
      const r = labelled(render(list1, { schedule: job.trigger || 'manual', kind: 'manual', jobId, startedAt: job.started_at, groupLabel: group.label || '', owner: group.owner || '' /* VC_GROUP_OWNER_V16 */ }, env), group.label);
      if (!r.add && !r.rem && !always) {
        remember(list1);
        log(`Report e-mail [${name}] (${by}): no vulnerabilities added or removed - not sent (tick "Send even if nothing changed").`);
        results.push({ group: name, status: 'skipped', detail: 'Nothing added or removed' }); continue;
      }
      const res = await sendMail({
        to: group.to.join(','), cc: group.cc.length ? group.cc.join(',') : NONE, bcc: group.bcc.length ? group.bcc.join(',') : NONE,
        subject: r.subject, text: r.text, html: r.html,
        attachments: [{ filename: `vulnerability-changes-${group.key.toLowerCase()}-${day(job.started_at)}.csv`, type: 'text/csv; charset=UTF-8', content: Buffer.from(csv(list1), 'utf8') }],
      });
      if (!res.success) {
        log(`Report e-mail [${name}] (${by}) NOT sent: ${res.error}`);
        try { audit('mail.job.failed', `${jobId} [${name}] ${res.error}`); } catch { /* ignore */ }
        results.push({ group: name, status: 'failed', detail: res.error }); continue;
      }
      remember(list1);
      sent++;
      const d = `${r.add} new, ${r.rem} no longer detected, ${list1.length} server(s) - to ${res.accepted.join(', ')}${res.rejected?.length ? `; rejected: ${res.rejected.join(', ')}` : ''}`;
      log(`Report e-mail [${name}] (${by}) sent: ${d}.`);
      try { audit('mail.job.sent', `${jobId} [${name}] +${r.add} -${r.rem} to ${res.accepted.join(',')}`); } catch { /* ignore */ }
      results.push({ group: name, status: 'sent', detail: d });
    }
    return { sent, results };
  } catch (e) {
    log(`Report e-mail (${by}) error: ${e.message}`);
    console.error('[job-mail]', e);
    return { sent: 0, results: [...results, { group: '-', status: 'failed', detail: e.message }] };
  } finally { sending.delete(jobId); }
}
/** Ticks / unticks "e-mail the report when this job finishes" (kept in the database - survives closing the browser). */
function onFinish(jobId, on, opts = {}) {
  if (on) { setKv(ONFINISH + jobId, JSON.stringify({ force: !!opts.force, compare: opts.compare === 'previous' ? 'previous' : 'reported', at: new Date().toISOString() })); jobLog(jobId, 'Report e-mail will be sent when this job finishes (requested by user).'); }
  else if (getKv(ONFINISH + jobId)) { delKv(ONFINISH + jobId); jobLog(jobId, 'Report e-mail on finish: cancelled by user.'); }
}
/** Background check (every 10 s): sends the requested e-mails of finished jobs. */
async function tick() {
  let keys = [];
  try { keys = open().prepare('SELECT k, v FROM kv WHERE k LIKE ?').all(`${ONFINISH}%`); } catch { return; }
  for (const { k, v } of keys) {
    const jobId = k.slice(ONFINISH.length);
    const job = open().prepare('SELECT status, finished_at FROM jobs WHERE id = ?').get(jobId);
    if (!job) { delKv(k); continue; }
    if (job.status === 'running' || job.status === 'queued') continue;
    if (Date.now() - Date.parse(job.finished_at || 0) < 20000) continue; // let the automatic report finish first
    delKv(k);
    if (job.status === 'cancelled' || job.status === 'interrupted' || job.status === 'error') { jobLog(jobId, `Report e-mail on finish: not sent - job ${job.status}.`); continue; }
    const auto = open().prepare("SELECT 1 FROM job_logs WHERE job_id = ? AND message LIKE 'Report e-mail%' AND message LIKE '% sent%' AND message NOT LIKE '%NOT sent%' AND message NOT LIKE '%(on finish)%' AND message NOT LIKE '%(on click)%' LIMIT 1").get(jobId);
    if (auto) { jobLog(jobId, 'Report e-mail on finish: the automatic report (VAPT_MAIL_MODE) was already sent for this job - not sent twice.'); continue; }
    const o = J(v, {});
    await send(jobId, { force: o.force, compare: o.compare, by: 'on finish' });
  }
}
let timer = null, busy = false;
function startWatcher() {
  if (timer) return;
  timer = setInterval(() => { if (busy) return; busy = true; tick().catch((e) => console.error('[job-mail]', e.message)).finally(() => { busy = false; }); }, 10000);
  timer.unref?.();
}
startWatcher();
module.exports = { preview, send, onFinish, collect, _test: { tick, route } };
