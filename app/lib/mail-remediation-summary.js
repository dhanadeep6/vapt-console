'use strict';
/*
 * VC VAPT - report e-mail body (scheduled reports and the Scan jobs "E-mail" button).   VC_MAIL_COMPACT_05
 *
 * Sections, top to bottom:
 *   1. header band (group, responsible person, time in IST) and colour KPI tiles
 *   2. changes by server
 *   3. NEW vulnerabilities      - one row per CVE + component, with the servers it was found on
 *                                 and CERT-In / JVN / JPCERT/CC advisory links when those publish the CVE
 *   4. NO LONGER DETECTED       - same layout
 *   5. remediation plan         - one row per action across all servers of the group
 * Presentation only: never sends mail, never reads the database, never changes recipients, baselines or the
 * CSV attachment. VC_GROUP_EDIT_V25: responsible person shown in one normal colour. Built with tables and bgcolor attributes so Outlook desktop shows the colours.
 */
const RANK = { Critical: 0, High: 1, Medium: 2, Low: 3, None: 4, Unknown: 5 };
const C = { navy: '#0b2a5b', blue: '#1f5fd1', sky: '#e8f0fd', red: '#d62839', redSoft: '#fdecee', orange: '#d9640f', orangeSoft: '#fdf0e6',
  amber: '#a87800', amberSoft: '#fdf6dc', green: '#1d7a46', greenSoft: '#e6f5ec', grey: '#5f6f84', line: '#dde3ec', zebra: '#f6f8fc', text: '#1b2738' };
const SEV = { Critical: [C.red, C.redSoft], High: [C.orange, C.orangeSoft], Medium: [C.amber, C.amberSoft], Low: [C.green, C.greenSoft] };
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const clean = (s) => String(s ?? '').trim().replace(/\s+/g, ' ');
const norm = (s) => clean(s).toLowerCase();
const num = (n) => Number(n || 0).toLocaleString('en-IN');

function formatIST(value) {
  if (value === null || value === undefined || value === '') return '';
  const d = value instanceof Date ? value : new Date(String(value));
  if (!Number.isFinite(d.getTime())) return clean(value);
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(d).map((x) => [x.type, x.value]));
  return `${p.day} ${p.month} ${p.year}, ${p.hour}:${p.minute} IST`;
}
function targetOf(action) {
  const m = String(action || '').match(/\b(?:to|in)\s+v?([0-9][^\s;,()]*)\s+or later/i);
  return m ? m[1] : '';
}
function tidyAction(action) {
  return clean(String(action || '')
    .replace(/\s*\(highest fixed version among [^)]*\)/gi, '')
    .replace(/;\s*\d+\s+advisor(?:y|ies)\s+publish(?:es)? no fixed version[^;.]*/gi, '')
    .replace(/;\s*this resolves (?:all )?\d+ fixable advisor(?:y|ies)/gi, '')
    .replace(/\(\s*\d+\s+advisor(?:y|ies)[^)]*\)/gi, ''));
}
function kindOf(f) {
  if (f.malicious) return 'Remove package';
  if (norm(f.confidence) === 'low') return 'Applicability review';
  if (!clean(f.fixedVersion) || f.vendorUnfixed) return 'No published fix';
  return 'Remediation';
}
const KIND_ORDER = { 'Remove package': 0, Remediation: 1, 'No published fix': 2, 'Applicability review': 3 };
const KIND_COLOR = { Remediation: C.green, 'No published fix': C.amber, 'Applicability review': C.grey, 'Remove package': C.red };
const linkOf = (f) => (f.references || []).find((u) => /^https:\/\//.test(u)) || (/^CVE-\d{4}-\d+$/.test(f.cve || '') ? `https://nvd.nist.gov/vuln/detail/${f.cve}` : '');
const sortF = (a, b) => (Number(!!b.exploited) - Number(!!a.exploited)) || ((RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9))
  || ((Number(b.cvss) || 0) - (Number(a.cvss) || 0)) || String(a.cve).localeCompare(String(b.cve));

/** One row per CVE + component; keeps the servers, installed versions and the strongest severity. */
function listOf(servers, pick) {
  const m = new Map();
  for (const s of servers) {
    if (s.status !== 'ok') continue;
    const sname = clean(s.name || s.host || s.assetId);
    for (const f of pick(s) || []) {
      const k = `${f.cve}|${norm(f.component)}`;
      let r = m.get(k);
      if (!r) { r = { ...f, servers: new Set(), installed: new Set() }; m.set(k, r); }
      r.servers.add(sname);
      if (f.installedVersion) r.installed.add(clean(f.installedVersion));
      if ((RANK[f.severity] ?? 9) < (RANK[r.severity] ?? 9)) r.severity = f.severity;
      if (f.exploited || f.malicious) r.exploited = true;
      if ((Number(f.cvss) || 0) > (Number(r.cvss) || 0)) r.cvss = f.cvss;
    }
  }
  return [...m.values()].sort(sortF);
}

function build(servers) {
  const groups = new Map();
  const affected = new Set(), cves = new Set();
  const out = { added: 0, removed: 0, critical: 0, high: 0, exploited: 0, failed: [], notes: [], perServer: [] };
  for (const s of servers || []) {
    const sid = String(s.assetId || s.host || s.name || 'unknown');
    const sname = clean(s.name || s.host || sid);
    if (s.status !== 'ok') { out.failed.push({ name: sname, error: clean(s.error || 'Collection did not succeed') }); out.perServer.push({ assetId: sid, name: sname, failed: true, error: clean(s.error || '') }); continue; }
    const add = s.added || [], rem = s.removed || [];
    out.removed += rem.length;
    if (s.note) out.notes.push({ name: sname, note: clean(s.note) });
    out.perServer.push({ assetId: sid, name: sname, added: add.length, removed: rem.length, critical: add.filter((f) => f.severity === 'Critical').length,
      high: add.filter((f) => f.severity === 'High').length, exploited: add.filter((f) => f.exploited || f.malicious).length, note: s.note });
    for (const f of add) {
      out.added++;
      affected.add(sid);
      if (f.cve) cves.add(f.cve);
      if (f.severity === 'Critical') out.critical++;
      if (f.severity === 'High') out.high++;
      if (f.exploited || f.malicious) out.exploited++;
      const component = clean(f.component || 'Unidentified component');
      const kind = kindOf(f);
      const target = kind === 'Remediation' ? (targetOf(f.fixAction) || clean(f.fixedVersion)) : kind === 'Applicability review' ? targetOf(f.fixAction) : '';
      const kb = kind === 'Remediation' && clean(f.kb) && !/release notes/i.test(f.kb) ? clean(f.kb) : '';
      const key = JSON.stringify([norm(component), kind, norm(target), norm(kb)]);
      let g = groups.get(key);
      if (!g) {
        let action;
        if (kind === 'No published fix') action = `No fixed ${component} version is published for these advisories yet. Check each vendor advisory for a workaround or mitigation, and monitor for an update.`;
        else if (kind === 'Remove package') action = tidyAction(f.fixAction) || `Remove ${component} and investigate the host.`;
        else action = tidyAction(f.fixAction) || (target ? `Update ${component} to ${target} or later.` : 'Verify applicability with the vendor advisory; no confirmed action was supplied.');
        g = { component, kind, target, kb, action, servers: new Map(), versions: new Map(), cves: new Set(), instances: 0, exploited: 0, severity: 'Unknown' };
        groups.set(key, g);
      }
      g.servers.set(sid, sname);
      if (f.cve) g.cves.add(f.cve);
      g.instances++;
      if (f.exploited || f.malicious) g.exploited++;
      if ((RANK[f.severity] ?? 9) < (RANK[g.severity] ?? 9)) g.severity = f.severity;
      const iv = clean(f.installedVersion);
      if (iv) g.versions.set(iv, (g.versions.get(iv) || 0) + 1);
    }
  }
  out.actions = [...groups.values()].sort((a, b) => (Number(b.exploited > 0) - Number(a.exploited > 0))
    || ((KIND_ORDER[a.kind] ?? 9) - (KIND_ORDER[b.kind] ?? 9)) || ((RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9))
    || (b.servers.size - a.servers.size) || a.component.localeCompare(b.component));
  out.perServer.sort((a, b) => Number(!!b.failed) - Number(!!a.failed) || (b.critical || 0) - (a.critical || 0) || (b.added || 0) - (a.added || 0) || a.name.localeCompare(b.name));
  // VC_ASSET_OWNERS_V23: assigned person per server (data\asset-owners.json)
  try { const own = require('./asset-owners').byAsset(); for (const p of out.perServer) p.person = own[p.assetId]?.name || ''; } catch { /* not installed */ }
  out.uniqueCves = cves.size;
  out.affected = affected.size;
  out.newList = listOf(servers || [], (s) => s.added);
  out.goneList = listOf(servers || [], (s) => s.removed);
  return out;
}

const KIND_TEXT = { daily: 'Daily scheduled scan', schedule: 'Scheduled scan', reverify: 'Re-check after a vulnerability data update', manual: 'Report sent from Scan jobs' };
const lim = (v, def, max) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), max) : def; };

function renderBody(servers, info = {}, env = {}) {
  const b = build(servers);
  const actLimit = lim(env.VAPT_MAIL_ACTION_LIMIT, 30, 100);
  const newLimit = lim(env.VAPT_MAIL_LIST_LIMIT, 150, 500);
  const goneLimit = lim(env.VAPT_MAIL_REMOVED_LIMIT, 100, 500);
  const when = formatIST(info.startedAt);
  const context = [KIND_TEXT[info.kind] || clean(info.kind || 'Scan report'), info.schedule && !/^(daily|manual)$/i.test(info.schedule) ? clean(info.schedule) : ''].filter(Boolean).join(' - ');
  const names = (arr, max = 4) => { const a = [...arr].sort((x, y) => x.localeCompare(y)); return a.slice(0, max).join(', ') + (a.length > max ? ` +${a.length - max} more` : ''); };
  const versions = (g) => [...g.versions].sort((x, y) => y[1] - x[1]).slice(0, 3).map(([v]) => v).join(', ') + (g.versions.size > 3 ? ` (+${g.versions.size - 3})` : '');

  // ---------- plain text ----------
  const text = ['VC VULNERABILITY CONSOLE - Vulnerability change report'];
  if (info.groupLabel || info.owner) text.push([info.groupLabel ? `Group: ${clean(info.groupLabel)}` : '', info.owner ? `Group responsible: ${clean(info.owner)}` : '', [...new Set(b.perServer.map((x) => x.person).filter(Boolean))].length ? `Assigned: ${[...new Set(b.perServer.map((x) => x.person).filter(Boolean))].join(', ')}` : ''].filter(Boolean).join(' | '));
  text.push(`${context}${when ? ` | ${when}` : ''}`, '',
    `New findings: ${b.added} on ${b.affected} server(s) (${b.uniqueCves} unique CVE/advisory IDs) | new critical ${b.critical} | new high ${b.high} | known exploited ${b.exploited}`,
    `No longer detected: ${b.removed} | servers not checked: ${b.failed.length} | new CVEs also published by CERT-In / JVN / JPCERT/CC: ${b.newList.filter((f) => Array.isArray(f.regional) && f.regional.length).length}`, '', 'CHANGES BY SERVER');
  for (const s of b.perServer) text.push(s.failed ? `  ${s.name}${(s.person || info.owner) ? ` (responsible: ${s.person || info.owner})` : ''}: NOT CHECKED - ${s.error}` : `  ${s.name}${(s.person || info.owner) ? ` (responsible: ${s.person || info.owner})` : ''}: +${s.added} new (${s.critical} critical, ${s.high} high), -${s.removed} no longer detected`);
  text.push('', `NEW VULNERABILITIES (${b.newList.length} unique)`);
  for (const f of b.newList.slice(0, newLimit)) text.push(`  [${f.severity || 'Unknown'}] ${f.cve}${Array.isArray(f.regional) && f.regional.length ? ` (${f.regional.map((r) => r.id).join(', ')})` : ''} ${f.component} ${[...f.installed].join('/')} -> ${f.fixedVersion || 'no fix published'} | ${f.servers.size} server(s): ${names(f.servers)}`);
  if (b.newList.length > newLimit) text.push(`  ... ${b.newList.length - newLimit} more in the attached file`);
  text.push('', `NO LONGER DETECTED (${b.goneList.length} unique)`);
  for (const f of b.goneList.slice(0, goneLimit)) text.push(`  [${f.severity || 'Unknown'}] ${f.cve} ${f.component} | ${f.servers.size} server(s): ${names(f.servers)}`);
  if (b.goneList.length > goneLimit) text.push(`  ... ${b.goneList.length - goneLimit} more in the attached file`);
  text.push('', 'REMEDIATION PLAN (one line per action; servers that need the same action are listed together)');
  b.actions.slice(0, actLimit).forEach((g, i) => text.push(`  ${i + 1}. ${g.component} - ${g.kind} - ${g.severity}${g.exploited ? ' - KNOWN EXPLOITED' : ''}`,
    `     ${g.action}`, `     Servers (${g.servers.size}): ${names(g.servers.values(), 12)}`, ''));
  if (!b.actions.length) text.push('  No new findings need action.');
  if (b.notes.length) text.push('', 'NOTES', ...b.notes.slice(0, 10).map((x) => `  ${x.name}: ${x.note}`));
  text.push('', 'The attached file lists every finding with its server, CVE, versions, severity and link.',
    '"No longer detected" means the scanner no longer matches the finding; it is not an independent proof of remediation.');

  // ---------- HTML (Outlook-safe: tables + bgcolor) ----------
  const font = "font-family:'Segoe UI',Arial,sans-serif;";
  const sevBadge = (s) => { const [fg, bg] = SEV[s] || [C.grey, '#eef1f5']; return `<span style="${font}display:inline-block;padding:2px 8px;background:${bg};color:${fg};font-size:11px;font-weight:700;border:1px solid ${fg}33;border-radius:10px;white-space:nowrap">${esc(s || 'Unknown')}</span>`; };
  const kindBadge = (k) => `<span style="${font}display:inline-block;padding:2px 8px;background:${KIND_COLOR[k] || C.grey};color:#ffffff;font-size:11px;font-weight:600;border-radius:10px;white-space:nowrap">${esc(k)}</span>`;
  const kev = (f) => (f.malicious ? ` <span style="${font}color:#ffffff;background:${C.red};font-size:10px;font-weight:700;padding:1px 5px">MALICIOUS</span>` : f.exploited ? ` <span style="${font}color:#ffffff;background:${C.red};font-size:10px;font-weight:700;padding:1px 5px">KEV</span>` : '');
  const th = (t, w = '') => `<th align="left" bgcolor="${C.navy}" style="${font}padding:8px 10px;color:#ffffff;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.3px;white-space:nowrap${w ? `;width:${w}` : ''}">${t}</th>`;
  const td = (t, i, extra = '') => `<td valign="top" bgcolor="${i % 2 ? C.zebra : '#ffffff'}" style="${font}padding:7px 10px;border-bottom:1px solid ${C.line};font-size:12.5px;color:${C.text};${extra}">${t}</td>`;
  const section = (title, accent, sub = '') => `<tr><td style="padding:22px 0 8px"><table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>
    <td width="4" bgcolor="${accent}" style="width:4px;font-size:0;line-height:0">&nbsp;</td>
    <td style="${font}padding:0 0 0 10px;font-size:16px;font-weight:700;color:${C.navy}">${title}${sub ? `<span style="font-size:12px;font-weight:400;color:${C.grey}"> &nbsp;${sub}</span>` : ''}</td></tr></table></td></tr>`;
  const tableWrap = (head, rows) => `<tr><td><table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="border-collapse:collapse;border:1px solid ${C.line}"><tr>${head}</tr>${rows}</table></td></tr>`;
  const tile = (v, label, fg, bg) => `<td width="16%" valign="top" bgcolor="${bg}" style="${font}padding:12px 12px;border:1px solid ${C.line};border-top:3px solid ${fg}">
    <div style="font-size:24px;font-weight:700;color:${fg};line-height:1.1">${num(v)}</div><div style="font-size:11px;color:${C.grey};padding-top:3px">${label}</div></td>`;
  const cveCell = (f) => { const l = linkOf(f); return `${l ? `<a href="${esc(l)}" style="color:${C.blue};text-decoration:none;font-weight:600">${esc(f.cve)}</a>` : `<b>${esc(f.cve)}</b>`}${kev(f)}`; };
  const REG = { 'CERT-In': '#d9640f', JVN: '#b0103a', 'JPCERT/CC': '#5b2fa8' };
  const regBadges = (f) => (Array.isArray(f.regional) && f.regional.length ? `<div style="padding-top:3px">${f.regional.slice(0, 4).map((r) => `<a href="${esc(/^https:\/\//.test(r.url || '') ? r.url : '#')}" title="${esc(r.id)}${r.title ? ` - ${esc(r.title)}` : ''}" style="${font}display:inline-block;margin:1px 3px 1px 0;padding:1px 6px;border-radius:8px;background:${REG[r.source] || C.grey};color:#ffffff;font-size:10px;font-weight:700;text-decoration:none">${esc(r.source === 'JPCERT/CC' ? 'JPCERT' : r.source)}</a>`).join('')}</div>` : '');
  const more = (n, what) => (n > 0 ? `<tr><td style="${font}padding:6px 2px 0;font-size:12px;color:${C.amber}">${num(n)} more ${what} are in the attached file.</td></tr>` : '');

  const serverRows = b.perServer.map((s, i) => `<tr>${td(`<b>${esc(s.name)}</b>${(s.person || info.owner) ? `<div style="font-size:11px;font-weight:600;padding-top:2px;color:#1b2738">Responsible: ${esc(s.person || info.owner)}</div>` : ''}`, i)}${s.failed
    ? td(`<span style="color:${C.red};font-weight:700">Not checked</span> <span style="color:${C.grey}">${esc(s.error)}</span>`, i, '" colspan="5')
    : td(s.added ? `<b style="color:${C.blue}">+${num(s.added)}</b>` : '<span style="color:#9aa6b6">0</span>', i, 'text-align:right')
      + td(s.critical ? `<b style="color:${C.red}">${num(s.critical)}</b>` : '<span style="color:#9aa6b6">0</span>', i, 'text-align:right')
      + td(s.high ? `<b style="color:${C.orange}">${num(s.high)}</b>` : '<span style="color:#9aa6b6">0</span>', i, 'text-align:right')
      + td(s.removed ? `<b style="color:${C.green}">-${num(s.removed)}</b>` : '<span style="color:#9aa6b6">0</span>', i, 'text-align:right')
      + td(s.note ? `<span style="color:${C.grey};font-size:11.5px">${esc(s.note)}</span>` : s.exploited ? `<span style="color:${C.red};font-weight:700">${num(s.exploited)} known exploited</span>` : '<span style="color:#9aa6b6">-</span>', i)}</tr>`).join('');
  const newRows = b.newList.slice(0, newLimit).map((f, i) => `<tr>${td(sevBadge(f.severity), i, 'white-space:nowrap')}${td(cveCell(f) + regBadges(f), i, 'white-space:nowrap')}${td(esc(f.component), i)}
    ${td(`<span style="font-family:Consolas,monospace;font-size:11.5px">${esc([...f.installed].slice(0, 2).join(', '))}</span>`, i)}${td(f.fixedVersion ? `<span style="font-family:Consolas,monospace;font-size:11.5px;color:${C.green}">${esc(f.fixedVersion)}</span>` : `<span style="color:${C.amber}">not published</span>`, i)}
    ${td(`<b>${f.servers.size}</b> <span style="color:${C.grey};font-size:11.5px">${esc(names(f.servers))}</span>`, i)}</tr>`).join('');
  const goneRows = b.goneList.slice(0, goneLimit).map((f, i) => `<tr>${td(sevBadge(f.severity), i, 'white-space:nowrap')}${td(cveCell(f), i, 'white-space:nowrap')}${td(esc(f.component), i)}
    ${td(`<b>${f.servers.size}</b> <span style="color:${C.grey};font-size:11.5px">${esc(names(f.servers))}</span>`, i)}</tr>`).join('');
  const actRows = b.actions.slice(0, actLimit).map((g, i) => `<tr>${td(`<b>${esc(g.component)}</b><br>${kindBadge(g.kind)}<br>${sevBadge(g.severity)}${g.exploited ? ` <span style="color:${C.red};font-size:11px;font-weight:700">KEV</span>` : ''}`, i, 'width:22%')}
    ${td(`${esc(g.action)}<div style="font-size:11px;color:${C.grey};padding-top:4px">${g.target ? `Target release: <b style="color:${C.green}">${esc(g.target)}</b>${g.kb ? ` &middot; KB ${esc(g.kb)}` : ''} &middot; ` : ''}Installed: ${esc(versions(g) || 'n/a')}</div>`, i)}
    ${td(`<b>${g.servers.size} server(s)</b><div style="font-size:11.5px;color:${C.grey}">${esc(names(g.servers.values(), 12))}</div>`, i, 'width:28%')}
    ${td(`<b>${num(g.cves.size)}</b> CVE(s)<div style="font-size:11px;color:${C.grey}">${num(g.instances)} finding(s)</div>`, i, 'white-space:nowrap')}</tr>`).join('');

  const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="light only"><meta name="supported-color-schemes" content="light"></head>
<body style="margin:0;padding:0;background:#eef2f8">
<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" bgcolor="#eef2f8"><tr><td align="center" style="padding:18px 10px">
<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="max-width:1100px">
<tr><td bgcolor="${C.navy}" style="${font}padding:18px 22px;color:#ffffff">
  <div style="font-size:11px;letter-spacing:2px;color:#9fc1ff;font-weight:700">VC &middot; VULNERABILITY CONSOLE</div>
  <div style="font-size:22px;font-weight:700;padding-top:4px;color:#ffffff">Vulnerability change report</div>
  ${info.groupLabel || info.owner ? `<div style="font-size:13px;padding-top:6px;color:#dce7fb">${info.groupLabel ? `Group: <b style="color:#ffffff">${esc(info.groupLabel)}</b>` : ''}${info.groupLabel && info.owner ? ' &nbsp;&middot;&nbsp; ' : ''}${info.owner ? `Group responsible: <b style="color:#ffffff">${esc(info.owner)}</b>` : ''}${[...new Set(b.perServer.map((x) => x.person).filter(Boolean))].length ? ` &nbsp;&middot;&nbsp; Assigned: <b style="color:#ffffff">${esc([...new Set(b.perServer.map((x) => x.person).filter(Boolean))].join(', '))}</b>` : ''}</div> <!-- VC_RESPONSIBLE_V24 -->` : ''}
  <div style="font-size:12px;padding-top:3px;color:#b9cbea">${esc(context)}${when ? ` &middot; ${esc(when)}` : ''}</div></td></tr>
<tr><td height="4" bgcolor="${C.red}" style="font-size:0;line-height:0;height:4px">&nbsp;</td></tr>
<tr><td bgcolor="#ffffff" style="padding:16px 18px 22px">
<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">
<tr><td><table role="presentation" cellpadding="0" cellspacing="6" border="0" width="100%"><tr>
  ${tile(b.added, `new findings on ${b.affected} server(s)`, C.blue, C.sky)}${tile(b.critical, 'new critical', C.red, C.redSoft)}${tile(b.high, 'new high', C.orange, C.orangeSoft)}
  ${tile(b.exploited, 'known exploited', C.red, '#ffffff')}${tile(b.removed, 'no longer detected', C.green, C.greenSoft)}${tile(b.failed.length, 'servers not checked', b.failed.length ? C.red : C.grey, '#ffffff')}
</tr></table></td></tr>
${section('Changes by server', C.blue, `${b.perServer.length} server(s)`)}
${tableWrap(th('Server') + th('New', '70px') + th('Critical', '70px') + th('High', '70px') + th('Resolved', '80px') + th('Notes'), serverRows || `<tr>${td('No servers in this report.', 0, '" colspan="6')}</tr>`)}
${section('New vulnerabilities', C.red, `${num(b.newList.length)} unique CVE/component (${num(b.added)} findings)${b.newList.some((f) => f.regional && f.regional.length) ? ` &middot; ${num(b.newList.filter((f) => f.regional && f.regional.length).length)} also published by CERT-In / JVN / JPCERT/CC` : ''}`)}
${b.newList.length ? tableWrap(th('Severity') + th('CVE / advisory') + th('Component') + th('Installed') + th('Fixed in') + th('Servers'), newRows) : `<tr><td style="${font}font-size:13px;color:${C.grey};padding:4px 2px">No new vulnerabilities.</td></tr>`}
${more(b.newList.length - newLimit, 'new vulnerabilities')}
${section('No longer detected', C.green, `${num(b.goneList.length)} unique CVE/component (${num(b.removed)} findings)`)}
${b.goneList.length ? tableWrap(th('Severity') + th('CVE / advisory') + th('Component') + th('Servers'), goneRows) : `<tr><td style="${font}font-size:13px;color:${C.grey};padding:4px 2px">Nothing was resolved since the last report.</td></tr>`}
${more(b.goneList.length - goneLimit, 'resolved findings')}
${section('Remediation plan', C.navy, 'actions for the new findings - servers that need the same action are listed together')}
${b.actions.length ? tableWrap(th('Component') + th('Required action') + th('Servers') + th('New'), actRows) : `<tr><td style="${font}font-size:13px;color:${C.grey};padding:4px 2px">No new findings need action.</td></tr>`}
${more(b.actions.length - actLimit, 'actions')}
${b.failed.length ? section('Servers that could not be checked', C.red) + `<tr><td style="${font}font-size:12.5px;color:${C.text}">${b.failed.slice(0, 20).map((x) => `<div style="padding:2px 0"><b>${esc(x.name)}</b>: <span style="color:${C.red}">${esc(x.error)}</span></div>`).join('')}</td></tr>` : ''}
<tr><td style="${font}padding-top:20px;font-size:12px;color:${C.text}">The attached file lists every finding with its server, CVE, versions, severity and link.</td></tr>
<tr><td style="${font}padding-top:4px;font-size:11px;color:${C.grey}">"No longer detected" means the scanner no longer matches the finding; it is not an independent proof of remediation.</td></tr>
</table></td></tr>
<tr><td bgcolor="${C.navy}" style="${font}padding:10px 22px;font-size:11px;color:#9fb3d6">VAPT Console &middot; automated report &middot; do not reply</td></tr>
</table></td></tr></table></body></html>`;
  return { html, text: text.join('\r\n') };
}

module.exports = { build, renderBody, formatIST, targetOf, tidyAction, kindOf, listOf };
