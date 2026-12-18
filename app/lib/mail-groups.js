'use strict';
/*
 * VC v13.6 - vulnerability change report e-mails per SERVER GROUP.
 * Each group gets its own e-mail with only its servers, sent to its own To/Cc. Servers in no group go to the
 * default recipients (VAPT_MAIL_TO / VAPT_MAIL_CC). Without VAPT_MAIL_GROUPS everything works as before (one e-mail).
 *
 * .env (scanner folder; re-read on every send - no restart needed):
 *   VAPT_MAIL_GROUPS=ERP,WEB,AI                     group keys, checked in this order (first match wins)
 *   VAPT_GROUP_ERP_LABEL=ERP servers                optional, shown in the subject and title
 *   VAPT_GROUP_ERP_SERVERS=*ERP*,SERVER01        server name, host name/IP or asset tag; * = any characters
 *   VAPT_GROUP_ERP_TO=a@x.com,b@x.com
 *   VAPT_GROUP_ERP_CC=c@x.com
 *   VAPT_MAIL_TO / VAPT_MAIL_CC                     "other servers" (no group matched)
 *
 * Uses daily-mail.js (collect / render / csv) and mailer.js (sendMail) unchanged. When to send (VAPT_MAIL_MODE,
 * VAPT_MAIL_ALWAYS) works exactly as before, now per group.
 *
 * Check the routing without sending:  node app\lib\mail-groups.js --show
 * Send a short test e-mail to every group:  node app\lib\mail-groups.js --test
 */
const { open, audit } = require('./db');
const { sendMail, loadEnv } = require('./mailer');
const dailyMail = require('./daily-mail');
const { collect, render, csv } = dailyMail._test;

const MODES = ['daily', 'scheduled', 'all', 'off'];
const yes = (v) => /^(1|true|yes|on)$/i.test(String(v || '').trim());
const list = (s) => String(s || '').split(/[,;]/).map((x) => x.trim()).filter(Boolean);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const p2 = (n) => String(n).padStart(2, '0');
const day = (s) => { const d = new Date(s || Date.now()); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`; };
const NONE = ' '; // mailer.js uses the .env default when Cc/Bcc is empty; a blank value means "nobody"

/** Same rules as daily-mail.js notifyFor (VAPT_MAIL_MODE), so this works with v13.3 and v13.4. */
function notifyFor(notify, trigger, reverify) {
  if (typeof dailyMail.notifyFor === 'function') return dailyMail.notifyFor(notify, trigger, reverify);
  let mode = String(loadEnv().VAPT_MAIL_MODE || 'daily').trim().toLowerCase();
  if (!MODES.includes(mode)) mode = 'daily';
  const t = String(trigger || '');
  const sched = /^schedule: /.test(t) ? t.slice(10) : null;
  if (mode === 'off') return null;
  if (mode === 'daily') return notify && !reverify ? { ...notify, kind: 'daily' } : null;
  if (mode === 'scheduled') return sched && !reverify ? { schedule: sched, kind: notify ? 'daily' : 'schedule' } : null;
  return { schedule: sched || t || 'manual', kind: notify ? 'daily' : sched ? 'schedule' : reverify ? 'reverify' : 'manual' };
}

// ---------- group configuration ----------
const wildcard = (p) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, 'i');
function groupsBase(env = loadEnv()) {
  return list(env.VAPT_MAIL_GROUPS).map((raw) => {
    const key = raw.toUpperCase().replace(/[^A-Z0-9_]/g, '_');
    const g = (k) => env[`VAPT_GROUP_${key}_${k}`];
    return { key, owner: String(g('OWNER') || '').trim(), /* VC_GROUP_OWNER_V16 */ label: (g('LABEL') || `${raw} servers`).trim(), patterns: list(g('SERVERS')), to: list(g('TO')), cc: list(g('CC')), bcc: list(g('BCC')) };
  });
}
function defaultGroupBase(env = loadEnv()) {
  return { key: 'OTHER', owner: String(env.VAPT_MAIL_OTHER_OWNER || '').trim(), label: list(env.VAPT_MAIL_GROUPS).length ? (env.VAPT_MAIL_OTHER_LABEL || 'Other servers').trim() : null, patterns: [], to: list(env.VAPT_MAIL_TO), cc: list(env.VAPT_MAIL_CC), bcc: list(env.VAPT_MAIL_BCC), isDefault: true };
}
function tagsOf(assetId) {
  try { const r = open().prepare('SELECT tags FROM assets WHERE id = ?').get(assetId); return list(String(r?.tags || '').replace(/\s+/g, ',')); } catch { return []; }
}
/** First group whose pattern matches the server name, host or one of its tags; else the default group. */
function groupForBase(server, gs, def) {
  const values = [server.name, server.host, ...tagsOf(server.assetId)].filter(Boolean).map(String);
  for (const g of gs) for (const p of g.patterns) { const re = wildcard(p); if (values.some((v) => re.test(v))) return { group: g, by: p }; }
  return { group: def, by: null };
}

function setKv(k, v) { open().prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, v); }

function labelled(r, label) {
  if (!label) return r;
  return {
    ...r,
    subject: r.subject.replace(/^(\[[^\]]*\]\s*)?/, (m) => `${m}${label} - `),
    html: r.html.replace('VC VULNERABILITY CONSOLE</div>', `VC VULNERABILITY CONSOLE &nbsp;|&nbsp; ${esc(label.toUpperCase())}</div>`),
    text: `${label}\r\n${r.text}`,
  };
}

/**
 * Sends one report per group for a finished job. Never throws; writes the outcome with log(message).
 * The comparison baseline of a server moves forward only when its group's e-mail was sent (or skipped: no changes).
 */
async function sendForJob(jobId, info = {}, log = () => {}) {
  try {
    const env = loadEnv();
    const job = open().prepare('SELECT started_at FROM jobs WHERE id = ?').get(jobId);
    const startedAt = job?.started_at || new Date().toISOString();
    const servers = collect(jobId);
    if (!servers.length) { log('Report e-mail: no scan results in this job - nothing sent.'); return { sent: 0 }; }
    const gs = groups(env), def = defaultGroup(env);
    const buckets = new Map();
    for (const s of servers) {
      const { group } = groupFor(s, gs, def);
      if (!buckets.has(group.key)) buckets.set(group.key, { group, servers: [] });
      buckets.get(group.key).servers.push(s);
    }
    let sent = 0;
    for (const { group, servers: list1 } of buckets.values()) {
      const name = group.label || 'Report';
      const remember = () => { for (const s of list1) if (s.status === 'ok') setKv(`dailymail.lastScan.${s.assetId}`, s.scanId); };
      if (!group.to.length) {
        log(`Report e-mail [${name}] NOT sent: no recipients (${group.isDefault ? 'VAPT_MAIL_TO' : `VAPT_GROUP_${group.key}_TO`} is empty in .env) - servers: ${list1.map((s) => s.name).join(', ')}.`);
        continue;
      }
      const r = labelled(render(list1, { schedule: info.schedule || 'daily', kind: info.kind || 'daily', jobId, startedAt, groupLabel: group.label || '', owner: group.owner || '' }, env), group.label);
      if (!r.add && !r.rem && !yes(env.VAPT_MAIL_ALWAYS)) {
        remember();
        log(`Report e-mail [${name}]: no vulnerabilities added or removed - not sent.`);
        continue;
      }
      const res = await sendMail({
        to: group.to.join(','), cc: group.cc.length ? group.cc.join(',') : NONE, bcc: group.bcc.length ? group.bcc.join(',') : NONE,
        subject: r.subject, text: r.text, html: r.html,
        attachments: [{ filename: `vulnerability-changes-${group.key.toLowerCase()}-${day(startedAt)}.csv`, type: 'text/csv; charset=UTF-8', content: Buffer.from(csv(list1), 'utf8') }],
      });
      if (!res.success) {
        log(`Report e-mail [${name}] NOT sent: ${res.error}. Its changes will be included in the next report.`);
        console.error(`[mail-groups] job ${jobId} [${name}]: ${res.error}`);
        try { audit('mail.daily.failed', `${jobId} [${name}] ${res.error}`); } catch { /* ignore */ }
        continue;
      }
      remember();
      sent++;
      log(`Report e-mail [${name}] sent (${r.add} new, ${r.rem} no longer detected; ${list1.length} server(s)) to ${res.accepted.join(', ')}${res.rejected?.length ? `; rejected by the mail server: ${res.rejected.join(', ')}` : ''}.`);
      try { audit('mail.daily.sent', `${jobId} [${name}] +${r.add} -${r.rem} to ${res.accepted.join(',')}`); } catch { /* ignore */ }
    }
    return { sent };
  } catch (e) {
    log(`Report e-mail error: ${e.message}`);
    console.error('[mail-groups]', e);
    return { sent: 0, error: e.message };
  }
}

// ---------- command line: --show (routing, no e-mail) / --test (one short e-mail per group) ----------
if (require.main === module) {
  (async () => {
    const env = loadEnv();
    const gs = groups(env), def = defaultGroup(env);
    const who = (g) => `To: ${g.to.join(', ') || '(none!)'}${g.cc.length ? `   Cc: ${g.cc.join(', ')}` : ''}${g.bcc.length ? `   Bcc: ${g.bcc.join(', ')}` : ''}`;
    if (!gs.length) console.log('VAPT_MAIL_GROUPS is not set - every report goes to VAPT_MAIL_TO / VAPT_MAIL_CC (one e-mail).');
    const assets = open().prepare('SELECT id, name, host FROM assets ORDER BY name COLLATE NOCASE').all();
    const rows = new Map([...gs, def].map((g) => [g.key, { g, items: [] }]));
    for (const a of assets) { const m = groupFor({ assetId: a.id, name: a.name, host: a.host }, gs, def); rows.get(m.group.key).items.push(`${a.name} (${a.host})${m.by ? `  <- "${m.by}"` : ''}`); }
    for (const { g, items } of rows.values()) {
      console.log(`\n[${g.label || 'All servers'}]${g.owner ? `  responsible: ${g.owner}` : ''}${g.isDefault ? '' : `  patterns: ${g.patterns.join(', ') || '(none!)'}`}\n  ${who(g)}`);
      console.log(items.length ? items.map((x) => `    ${x}`).join('\n') : '    (no servers)');
    }
    const empty = [...rows.values()].filter(({ g, items }) => items.length && !g.to.length);
    if (empty.length) console.log(`\nWARNING: no recipients for ${empty.map(({ g }) => g.label || 'all servers').join(', ')} - those servers would not be reported.`);
    if (!process.argv.includes('--test')) return;
    console.log('\nSending one test e-mail per group ...');
    for (const { g, items } of rows.values()) {
      if (!g.to.length) { console.log(`  [${g.label || 'All servers'}] skipped - no recipients`); continue; }
      const res = await sendMail({
        to: g.to.join(','), cc: g.cc.length ? g.cc.join(',') : NONE, bcc: g.bcc.length ? g.bcc.join(',') : NONE,
        subject: `${env.VAPT_MAIL_SUBJECT_PREFIX || '[VC VAPT]'} ${g.label ? `${g.label} - ` : ''}Test e-mail`,
        text: `Test e-mail from the VAPT Console.\r\nYou will receive the vulnerability change report for: ${items.length ? items.join(', ') : '(no servers yet)'}.`,
        html: `<p style="font-family:Segoe UI,Arial,sans-serif">Test e-mail from the <b>VAPT Console</b>${g.label ? ` (${esc(g.label)})` : ''}.<br>You will receive the vulnerability change report for:</p><ul style="font-family:Segoe UI,Arial,sans-serif">${items.map((x) => `<li>${esc(x.replace(/\s+<-.*$/, ''))}</li>`).join('') || '<li>(no servers yet)</li>'}</ul>`,
      });
      console.log(`  [${g.label || 'All servers'}] ${res.success ? `SENT - accepted: ${res.accepted.join(', ')}${res.rejected?.length ? `; rejected: ${res.rejected.join(', ')}` : ''}` : `FAILED - ${res.error}`}`);
    }
  })().then(() => process.exit(0), (e) => { console.error(e.message); process.exit(1); });
}

module.exports = { sendForJob, notifyFor, groups, groupFor, _test: { wildcard, labelled } };

// VC_GROUP_EDIT_V25: report groups edited in the console (data\report-groups.json) on top of .env
function groups(env) { const gs = groupsBase(env); try { return require('./report-groups').applyGroups(gs); } catch (e) { console.error('[report-groups]', e.message); return gs; } }
function groupFor(server, gs, def) {
  try { const o = require('./report-groups').overrideFor(server, gs, def); if (o) return o; } catch (e) { console.error('[report-groups]', e.message); }
  const r = groupForBase(server, gs, def);
  try { if (r && r.group && r.group.isDefault) return { ...r, group: require('./report-groups').applyDefault(r.group) }; } catch { /* keep */ }
  return r;
}
function defaultGroup(env) { const d = defaultGroupBase(env); try { return require('./report-groups').applyDefault(d); } catch { return d; } }
