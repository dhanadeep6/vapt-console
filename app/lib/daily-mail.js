'use strict';
/*
 * VC v13.4 - vulnerability change report by e-mail.
 * v13.4: when a report is sent is set by VAPT_MAIL_MODE in .env:
 *   daily     (default) only DAILY schedule runs
 *   scheduled every schedule run (daily and weekly)
 *   all       every scan job: schedules, Scan now / manual scans and re-checks after feed updates
 *   off       never
 * VAPT_MAIL_ALWAYS=true also sends when nothing was added or removed (useful for testing).
 *
 * For every server in the run it compares the new scan with the scan that was reported in the previous
 * daily e-mail (so a manual scan in between does not hide changes). First time: the previous successful scan.
 *   Added            = findings in this scan that were not in the baseline (CVE + component)
 *   No longer found  = findings in the baseline that are not in this scan
 * The e-mail is sent when something was added or removed (or always, with VAPT_MAIL_ALWAYS=true).
 * The full lists are attached as CSV; the e-mail body shows up to 300 rows per table.
 */
const { open, audit } = require('./db');
const { sendMail, loadEnv, _yes: yes } = require('./mailer');

const BODY_ROWS = 300;
const MODES = ['daily', 'scheduled', 'all', 'off'];

/**
 * Decides whether a finished job sends the report (called by jobs.js when a job finishes).
 * notify = { schedule } is passed by the scheduler for DAILY schedules; trigger is the job's trigger text.
 * Returns the report info, or null = no e-mail.
 */
function notifyFor(notify, trigger, reverify) {
  let mode = 'daily';
  try { mode = String(loadEnv().VAPT_MAIL_MODE || 'daily').trim().toLowerCase(); } catch { /* default */ }
  if (!MODES.includes(mode)) { console.warn(`[daily-mail] VAPT_MAIL_MODE="${mode}" is not one of ${MODES.join(', ')} - using daily`); mode = 'daily'; }
  const t = String(trigger || '');
  const sched = /^schedule: /.test(t) ? t.slice(10) : null;
  if (mode === 'off') return null;
  if (mode === 'daily') return notify && !reverify ? { ...notify, kind: 'daily' } : null;
  if (mode === 'scheduled') return sched && !reverify ? { schedule: sched, kind: notify ? 'daily' : 'schedule' } : null;
  return { schedule: sched || t || 'manual', kind: notify ? 'daily' : sched ? 'schedule' : reverify ? 'reverify' : 'manual' };
}
const TITLE = { daily: 'Daily vulnerability change report', schedule: 'Scheduled scan - vulnerability change report', manual: 'Scan - vulnerability change report', reverify: 'Re-check with new vulnerability data - change report' };
const SHORT = { daily: 'Daily report', schedule: 'Scheduled scan report', manual: 'Scan report', reverify: 'Re-check report' };
const SEV_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const SEV_COLOR = { Critical: '#b4183a', High: '#c4520f', Medium: '#9a7300', Low: '#23764a' };
const J = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const key = (cve, comp) => `${cve}|${comp}`;
const p2 = (n) => String(n).padStart(2, '0');
const fmt = (s) => { const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s || '-') : `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`; };
const link = (f) => (f.references || []).find((u) => /^https:\/\//.test(u)) || (/^CVE-\d{4}-\d+$/i.test(f.cve || '') ? `https://nvd.nist.gov/vuln/detail/${f.cve}` : '');
const getKv = (k) => open().prepare('SELECT v FROM kv WHERE k = ?').get(k)?.v ?? null;
const setKv = (k, v) => open().prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, v);
const sortF = (a, b) => (b.exploited ? 1 : 0) - (a.exploited ? 1 : 0) || (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || (Number(b.cvss) || 0) - (Number(a.cvss) || 0) || String(a.cve).localeCompare(String(b.cve));

function findingsOf(scanId) {
  return open().prepare('SELECT cve, component, data FROM findings WHERE scan_id = ?').all(scanId).map((r) => ({ ...J(r.data, {}), cve: r.cve, component: r.component }));
}

/** Builds the change data for one job. */
function collect(jobId) {
  const rows = open().prepare(`SELECT s.id, s.asset_id, s.status, s.error, s.started_at, s.comparison, s.mode, a.name, a.host
    FROM scans s JOIN assets a ON a.id = s.asset_id WHERE s.job_id = ? ORDER BY a.name COLLATE NOCASE`).all(jobId);
  const servers = [];
  for (const r of rows) {
    const srv = { assetId: r.asset_id, scanId: r.id, name: r.name, host: r.host, status: r.status, error: r.error, at: r.started_at, added: [], removed: [], note: '', total: 0 };
    servers.push(srv);
    if (r.status !== 'ok') continue;
    const now = findingsOf(r.id);
    srv.total = now.length;
    // baseline: the scan reported in the last daily e-mail, else the previous successful scan
    let baseId = getKv(`dailymail.lastScan.${r.asset_id}`);
    if (baseId && !open().prepare("SELECT 1 FROM scans WHERE id = ? AND status = 'ok'").get(baseId)) baseId = null;
    if (!baseId) baseId = J(r.comparison, null)?.baselineScanId || null;
    if (baseId && !open().prepare("SELECT 1 FROM scans WHERE id = ? AND status = 'ok'").get(baseId)) baseId = null;
    if (!baseId || baseId === r.id) { srv.note = `First reported scan - ${now.length} finding(s) recorded as the starting point (not listed as new).`; continue; }
    const base = open().prepare('SELECT started_at FROM scans WHERE id = ?').get(baseId);
    srv.baselineAt = base?.started_at;
    const old = findingsOf(baseId);
    const oldKeys = new Set(old.map((f) => key(f.cve, f.component)));
    const nowKeys = new Set(now.map((f) => key(f.cve, f.component)));
    srv.added = now.filter((f) => !oldKeys.has(key(f.cve, f.component))).sort(sortF);
    srv.removed = old.filter((f) => !nowKeys.has(key(f.cve, f.component))).sort(sortF);
  }
  return servers;
}

function csv(servers) {
  const cell = (v) => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return `"${s.replace(/"/g, '""')}"`; };
  const head = ['Change', 'Server', 'Host', 'Severity', 'CVSS', 'CVE / advisory', 'Known exploited', 'Component', 'Installed', 'Fixed in', 'KB', 'Recommended action', 'Confidence', 'Priority', 'Title', 'Link', 'Compared with scan of', 'Scan of'];
  const rows = [];
  for (const s of servers) for (const [kind, arr] of [['ADDED', s.added], ['NO LONGER DETECTED', s.removed]]) {
    for (const f of arr) rows.push([kind, s.name, s.host, f.severity, f.cvss, f.cve, f.malicious ? 'MALICIOUS PACKAGE' : f.exploited ? 'YES' : '', f.component, f.installedVersion, f.fixedVersion, f.kb, f.fixAction, f.confidence, f.priority, f.title, link(f), fmt(s.baselineAt), fmt(s.at)]);
  }
  return `\ufeff${[head, ...rows].map((r) => r.map(cell).join(',')).join('\r\n')}\r\n`;
}

function sevBadge(s) {
  const c = SEV_COLOR[s] || '#5f6f84';
  return `<span style="display:inline-block;padding:1px 7px;border-radius:9px;background:${c}1a;color:${c};font-weight:700;font-size:11px">${esc(s || 'Unknown')}</span>`;
}
function table(title, color, servers, pick, url) {
  const all = servers.flatMap((s) => pick(s).map((f) => ({ s, f })));
  if (!all.length) return '';
  const th = (t) => `<th style="text-align:left;padding:7px 8px;background:#0e1b31;color:#fff;font-size:11px;font-weight:700;white-space:nowrap">${t}</th>`;
  const td = (t, extra = '') => `<td style="padding:6px 8px;border-bottom:1px solid #e3e8ef;font-size:12px;vertical-align:top;${extra}">${t}</td>`;
  const rows = all.slice(0, BODY_ROWS).map(({ s, f }, i) => `<tr style="background:${i % 2 ? '#f6f8fb' : '#fff'}">${[
    td(`<b>${esc(s.name)}</b>`), td(`${sevBadge(f.severity)}${f.cvss != null && f.cvss !== '' ? ` <span style="color:#5f6f84">${esc(Number(f.cvss).toFixed ? Number(f.cvss).toFixed(1) : f.cvss)}</span>` : ''}`, 'white-space:nowrap'),
    td(`${link(f) ? `<a href="${esc(link(f))}" style="color:#2457c5">${esc(f.cve)}</a>` : esc(f.cve)}${f.malicious ? ' <b style="color:#b4183a">MALICIOUS</b>' : f.exploited ? ' <b style="color:#b4183a">KEV</b>' : ''}`, 'white-space:nowrap'),
    td(esc(f.component)), td(`<span style="font-family:Consolas,monospace">${esc(f.installedVersion || '')}</span>`),
    td(`<span style="font-family:Consolas,monospace">${esc([f.fixedVersion, f.kb].filter(Boolean).join(' / '))}</span>`), td(esc(f.fixAction || '')),
  ].join('')}</tr>`).join('');
  const more = all.length > BODY_ROWS ? `<p style="color:#9a6200;font-size:12px;margin:6px 0 0">Showing the first ${BODY_ROWS} of ${all.length}. The attached CSV contains all of them${url ? `; or open the <a href="${esc(url)}/findings" style="color:#2457c5">console</a>` : ''}.</p>` : '';
  return `<h3 style="margin:22px 0 8px;font-size:15px;color:${color}">${esc(title)} (${all.length})</h3>
<table cellspacing="0" cellpadding="0" style="border-collapse:collapse;width:100%;border:1px solid #d5dce6">
<tr>${th('Server')}${th('Severity')}${th('CVE / advisory')}${th('Component')}${th('Installed')}${th('Fixed in')}${th('Recommended action')}</tr>${rows}</table>${more}`;
}

function renderBeforeCompact(servers, { schedule, jobId, startedAt, kind = 'daily' }, env) {
  const url = String(env.VAPT_CONSOLE_URL || '').replace(/\/+$/, '');
  const add = servers.reduce((n, s) => n + s.added.length, 0), rem = servers.reduce((n, s) => n + s.removed.length, 0);
  const addCrit = servers.reduce((n, s) => n + s.added.filter((f) => f.severity === 'Critical').length, 0);
  const addHigh = servers.reduce((n, s) => n + s.added.filter((f) => f.severity === 'High').length, 0);
  const addKev = servers.reduce((n, s) => n + s.added.filter((f) => f.exploited || f.malicious).length, 0);
  const failed = servers.filter((s) => s.status !== 'ok');
  const day = fmt(startedAt).slice(0, 10);
  const subject = `${env.VAPT_MAIL_SUBJECT_PREFIX || '[VC VAPT]'} ${SHORT[kind] || SHORT.daily} ${day}: ${add} new, ${rem} resolved${addKev ? `, ${addKev} known-exploited` : ''}${failed.length ? `, ${failed.length} scan failure(s)` : ''}`;
  const tile = (v, l, c) => `<td style="padding:10px 14px;border:1px solid #d5dce6;border-top:3px solid ${c};background:#fafbfd"><div style="font-size:22px;font-weight:700;color:${c}">${v}</div><div style="font-size:11px;color:#5f6f84">${l}</div></td>`;
  const srvRows = servers.map((s) => `<tr><td style="padding:6px 8px;border-bottom:1px solid #e3e8ef;font-size:12px"><b>${esc(s.name)}</b><br><span style="color:#5f6f84">${esc(s.host)}</span></td>
<td style="padding:6px 8px;border-bottom:1px solid #e3e8ef;font-size:12px;color:${s.status === 'ok' ? '#23764a' : '#b4183a'};font-weight:700">${esc(s.status === 'ok' ? 'OK' : s.status.toUpperCase())}</td>
<td style="padding:6px 8px;border-bottom:1px solid #e3e8ef;font-size:12px;text-align:right;font-weight:700;color:${s.added.length ? '#b4183a' : '#1b2a3d'}">${s.status === 'ok' && !s.note ? `+${s.added.length}` : '-'}</td>
<td style="padding:6px 8px;border-bottom:1px solid #e3e8ef;font-size:12px;text-align:right;color:#23764a">${s.status === 'ok' && !s.note ? `-${s.removed.length}` : '-'}</td>
<td style="padding:6px 8px;border-bottom:1px solid #e3e8ef;font-size:12px;text-align:right">${s.status === 'ok' ? s.total : '-'}</td>
<td style="padding:6px 8px;border-bottom:1px solid #e3e8ef;font-size:12px;color:#5f6f84">${esc(s.status === 'ok' ? (s.note || `compared with ${fmt(s.baselineAt)}`) : (s.error || 'Scan failed'))}</td></tr>`).join('');
  const th = (t, r) => `<th style="text-align:${r ? 'right' : 'left'};padding:7px 8px;background:#0e1b31;color:#fff;font-size:11px">${t}</th>`;
  const html = `<!doctype html><html><body style="margin:0;background:#eef2f7;font-family:Segoe UI,Arial,sans-serif;color:#1b2a3d">
<table width="100%" cellspacing="0" cellpadding="0" style="background:#eef2f7;padding:18px 0"><tr><td align="center">
<table cellspacing="0" cellpadding="0" style="width:100%;max-width:1000px;background:#fff;border:1px solid #d5dce6;border-radius:8px;overflow:hidden">
<tr><td style="background:#0e1b31;padding:18px 22px;color:#fff"><div style="font-size:12px;color:#9db8f0;font-weight:700;letter-spacing:.5px">VC VULNERABILITY CONSOLE</div>
<div style="font-size:20px;font-weight:700;margin-top:4px">${esc(TITLE[kind] || TITLE.daily)}</div>
<div style="font-size:12px;color:#b9c7dd;margin-top:4px">${esc(day)} &nbsp;|&nbsp; ${kind === 'daily' || kind === 'schedule' ? 'Schedule' : 'Trigger'}: ${esc(schedule)} &nbsp;|&nbsp; ${servers.length} server(s)</div></td></tr>
<tr><td style="padding:18px 22px">
<table cellspacing="6" cellpadding="0" style="width:100%"><tr>${tile(add, 'New vulnerabilities', '#b4183a')}${tile(addCrit, 'New critical', '#b4183a')}${tile(addHigh, 'New high', '#c4520f')}${tile(addKev, 'New known-exploited', '#b4183a')}${tile(rem, 'No longer detected', '#23764a')}${tile(failed.length, 'Scan failures', failed.length ? '#b4183a' : '#8a98ab')}</tr></table>
${addKev ? `<p style="background:#fdecef;border-left:3px solid #b4183a;padding:9px 12px;font-size:13px;margin:14px 0 0"><b>${addKev} new finding(s) are known to be exploited</b> (CISA KEV / Microsoft). Prioritise these.</p>` : ''}
<h3 style="margin:22px 0 8px;font-size:15px">Servers</h3>
<table cellspacing="0" cellpadding="0" style="border-collapse:collapse;width:100%;border:1px solid #d5dce6"><tr>${th('Server')}${th('Scan')}${th('Added', 1)}${th('Removed', 1)}${th('Total now', 1)}${th('Note')}</tr>${srvRows}</table>
${table('New vulnerabilities', '#b4183a', servers, (s) => s.added, url)}
${table('No longer detected', '#23764a', servers, (s) => s.removed, url)}
${!add && !rem ? '<p style="font-size:13px;color:#5f6f84;margin-top:18px">No vulnerabilities were added or removed since the previous report.</p>' : ''}
<p style="font-size:11px;color:#8a98ab;margin-top:22px;line-height:1.5">"New" = found in this run but not in the scan reported in the previous report e-mail (first time: the previous successful scan). A finding can appear because software changed on the server or because new vulnerability data was published. "No longer detected" usually means it was patched or the software was removed - verify before closing.
Findings are version and configuration matches, not exploit tests.${url ? ` Details: <a href="${esc(url)}/scans" style="color:#2457c5">${esc(url)}</a>` : ''}</p>
</td></tr><tr><td style="background:#f8fafc;border-top:1px solid #e2e8f0;text-align:center;padding:12px;color:#64748b;font-size:12px">This is an automated e-mail from the VAPT Console (job ${esc(jobId)}). Please do not reply to this email.</td></tr>
</table></td></tr></table></body></html>`;
  const text = [`VAPT Console - ${(TITLE[kind] || TITLE.daily).toLowerCase()} ${day}`, `${kind === 'daily' || kind === 'schedule' ? 'Schedule' : 'Trigger'}: ${schedule}`, '',
    `New vulnerabilities: ${add} (critical ${addCrit}, high ${addHigh}, known-exploited ${addKev})`, `No longer detected: ${rem}`, `Scan failures: ${failed.length}`, '',
    ...servers.map((s) => `${s.name} (${s.host}): ${s.status === 'ok' ? `+${s.added.length} / -${s.removed.length}, ${s.total} total${s.note ? ` - ${s.note}` : ''}` : `${s.status}: ${s.error || ''}`}`),
    '', 'Full lists: see the attached CSV.'].join('\r\n');
  return { subject, html, text, add, rem, failed: failed.length };
}

/**
 * Sends the daily report for a finished job. Never throws; writes the outcome with log(message).
 * @param {string} jobId
 * @param {{ schedule: string }} info
 * @param {(m: string) => void} log  writes to the scan job log
 */
async function sendForJob(jobId, info = {}, log = () => {}) {
  try {
    const env = loadEnv();
    const job = open().prepare('SELECT started_at FROM jobs WHERE id = ?').get(jobId);
    const servers = collect(jobId);
    if (!servers.length) { log('Report e-mail: no scan results in this job - nothing sent.'); return { sent: false }; }
    const r = render(servers, { schedule: info.schedule || 'daily', kind: info.kind || 'daily', jobId, startedAt: job?.started_at || new Date().toISOString() }, env);
    const remember = () => { for (const s of servers) if (s.status === 'ok') setKv(`dailymail.lastScan.${s.assetId}`, s.scanId); };
    if (!r.add && !r.rem && !yes(env.VAPT_MAIL_ALWAYS)) {
      remember();
      log('Report e-mail: no vulnerabilities added or removed - not sent (set VAPT_MAIL_ALWAYS=true in .env to send anyway).');
      return { sent: false };
    }
    const res = await sendMail({ subject: r.subject, text: r.text, html: r.html,
      attachments: [{ filename: `vulnerability-changes-${fmt(job?.started_at || Date.now()).slice(0, 10)}.csv`, type: 'text/csv; charset=UTF-8', content: Buffer.from(csv(servers), 'utf8') }] });
    if (!res.success) {
      log(`Report e-mail NOT sent: ${res.error}. Changes will be included in the next report e-mail.`);
      console.error(`[daily-mail] job ${jobId}: ${res.error}`);
      audit('mail.daily.failed', `${jobId} ${res.error}`);
      return { sent: false, error: res.error };
    }
    remember();
    log(`Report e-mail sent (${r.add} new, ${r.rem} no longer detected) to ${res.accepted.length} recipient(s)${res.rejected.length ? `; rejected by the mail server: ${res.rejected.join(', ')}` : ''}.`);
    audit('mail.daily.sent', `${jobId} +${r.add} -${r.rem} to ${res.accepted.join(',')}`);
    return { sent: true, ...res };
  } catch (e) {
    log(`Report e-mail error: ${e.message}`);
    console.error('[daily-mail]', e);
    return { sent: false, error: e.message };
  }
}

module.exports = { sendForJob, notifyFor, _test: { collect, render, csv } };

// VC_MAIL_COMPACT_01: preserve all metadata and existing routing/attachment behavior.
function render(...args) {
  const original = renderBeforeCompact(...args);
  return { ...original, ...require('./mail-remediation-summary').renderBody(args[0], args[1], args[2]) };
}
