(() => {
'use strict';
// ---------- helpers ----------
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const e = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const content = $('#content');
const path = (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/dashboard';
const parts = path.split('/').filter(Boolean);
const page = parts[0] || 'dashboard';
const subId = parts[1] || null;
const params = new URLSearchParams(location.search);
let token = sessionStorage.getItem('vc-token') || '';
const timers = [];

function toast(msg) {
  const d = document.createElement('div');
  d.textContent = msg;
  $('#toast').appendChild(d);
  setTimeout(() => d.remove(), 6000);
}
async function api(url, opts = {}) {
  const res = await fetch(url, { method: opts.method || 'GET', headers: { 'Content-Type': 'application/json', 'x-api-token': token }, body: opts.body ? JSON.stringify(opts.body) : undefined });
  if (res.status === 401 && page !== 'settings') { location.href = typeof window.__vcLoginUrl === 'function' ? window.__vcLoginUrl('expired') : '/admin?needToken=1'; throw new Error('Sign-in required'); /* VC_V51 */ }
  const type = res.headers.get('content-type') || '';
  const data = type.includes('json') ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.error) || res.statusText);
  return data;
}
const fmtDate = (s) => (s ? new Date(s).toLocaleString() : '—');
const ago = (s) => {
  if (!s) return 'never';
  const m = Math.round((Date.now() - Date.parse(s)) / 60000);
  return m < 1 ? 'just now' : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} d ago`;
};
const sev = (s) => `<span class="sev ${e(s || 'Unknown')}">${e(s || 'Unknown')}</span>`;
const conf = (c) => `<span class="tag ${c === 'High' ? 'ok' : c === 'Low' ? 'warn' : 'info'}">${e(c)} conf.</span>`;
const stateTag = (s) => `<span class="state-${e(s)}">${e(String(s).toUpperCase())}</span>`;
const statusTag = (s) => `<span class="tag ${s === 'ok' || s === 'finished' ? 'ok' : /error|fail/.test(s || '') ? 'fail' : s === 'running' ? 'info' : 'warn'}">${e(s || '—')}</span>`;
const card = (title, body, extra = '') => `<section class="card">${title ? `<div class="row between"><h2>${e(title)}</h2><div class="row">${extra}</div></div>` : ''}${body}</section>`;
const table = (heads, rows, empty = 'Nothing here yet.') => `<div class="tbl"><table><thead><tr>${heads.map((h) => `<th>${e(h)}</th>`).join('')}</tr></thead><tbody>${rows.length ? rows.map((r) => `<tr>${r.map((c) => `<td>${c ?? ''}</td>`).join('')}</tr>`).join('') : `<tr><td colspan="${heads.length}" class="empty">${e(empty)}</td></tr>`}</tbody></table></div>`;
const kpi = (label, value, cls = '', href = '') => href ? `<a class="kpi ${cls}" href="${e(href)}"><b>${e(value)}</b><span>${e(label)}</span></a>` : `<div class="kpi ${cls}"><b>${e(value)}</b><span>${e(label)}</span></div>`;
function setTitle(t, crumb = 'VAPT Console', actions = '') { $('#title').textContent = t; $('#crumb').textContent = crumb; $('#top-actions').innerHTML = actions; document.title = `${t} | VAPT Console`; }
function banner(html, cls = 'info') { $('#banner').innerHTML = html ? `<div class="banner ${cls}">${html}</div>` : ''; }
function showDialog(html) { $('#dlg-body').innerHTML = html; $('#dlg').showModal(); }
$('#dlg-close').addEventListener('click', () => $('#dlg').close());
function busy(btn, fn) {
  return async (...a) => { if (btn) btn.disabled = true; try { await fn(...a); } catch (err) { toast(err.message); } finally { if (btn) btn.disabled = false; } };
}
async function download(url, name) {
  const res = await fetch(url, { headers: { 'x-api-token': token } });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Download failed');
  const blob = await res.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
async function openReport(assetId) {
  const res = await fetch(`/api/reports/asset/${encodeURIComponent(assetId)}`, { headers: { 'x-api-token': token } });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Report failed');
  const url = URL.createObjectURL(new Blob([await res.text()], { type: 'text/html' }));
  window.open(url, '_blank', 'noopener');
}
function poll(fn, ms) { const t = setInterval(() => fn().catch(() => {}), ms); timers.push(t); return t; }

$$('nav a').forEach((a) => { if (a.dataset.nav === page) a.classList.add('active'); });

// Global banner: feed / running state
async function globalBanner() {
  try {
    const d = await api('/api/dashboard' + (page === 'dashboard' && params.get('board') ? `?board=${encodeURIComponent(params.get('board'))}` : '')); /* VC_V53_SCOPE */
    $('#privacy-badge').textContent = d.privacyMode === 'airgapped' ? 'Air-gapped mode: no outbound connections' : 'Online feeds: public data in, nothing out';
    if (page === 'feeds') return d;
    if (!d.feed.ready) banner(`<b>No vulnerability data yet.</b> Download it once before scanning. <a class="btn primary" href="/feeds">Open feeds</a>`, 'warn');
    else if (d.feed.stale) banner(`Vulnerability data is <b>${d.feed.ageDays.toFixed(1)} days old</b> - results may miss new vulnerabilities. <a class="btn" href="/feeds">Update feeds</a>`, 'warn');
    else if (d.scanRunning && page !== 'scans') banner(`A scan is running. <a class="btn" href="/scans">Watch progress</a>`, 'info');
    return d;
  } catch { return null; }
}

// ---------- Dashboard ----------
async function pageDashboard() {
  setTitle('Dashboard', 'Overview', `<a class="btn" href="/assets">Manage assets</a><button class="primary" id="scan-all" type="button" data-feature="scan">Scan all assets</button>`);
  const d = await globalBanner();
  if (!d) throw new Error('Could not load dashboard');
  const t = d.totals;
  const feed = d.feed.ready ? `<span class="tag ${d.feed.stale ? 'warn' : 'ok'}">${d.feed.stale ? 'Stale' : 'Current'}</span> snapshot published ${e(ago(d.feed.manifest.publishedAt))} (${e(d.feed.manifest.origin || '')})` : '<span class="tag fail">Not loaded</span>';
  content.innerHTML = `<div id="v53-boards" data-board="${e(d.board || 'main')}"></div><!-- VC_V53_BOARDS -->
    <div class="kpis">
      ${kpi('Assets', t.assets, '', '/assets')}${kpi('Scanned', `${t.scanned}/${t.assets}`)}
      ${kpi('Critical', t.Critical, 'crit', '/findings?severity=Critical')}${kpi('High', t.High, 'high', '/findings?severity=High')}
      ${kpi('Known exploited', t.exploited, 'crit', '/findings?exploited=1')}${kpi('Malicious packages', t.malicious, t.malicious ? 'crit' : '', '/findings?priority=P1')}
      ${kpi('Newly exploited (since last check)', t.newlyExploited, t.newlyExploited ? 'crit' : '', '/findings?exploited=1')}${kpi('Low confidence (verify)', t.lowConfidence, 'warn', '/findings?confidence=Low')}${kpi('Config fails', t.configFail, 'warn')}
    </div>
    <div class="grid g2">
      ${card('Top remediation actions', table(['Action', 'Assets', 'Resolves', 'Critical', 'Exploited'], d.topActions.map((a) => [e(a.action), e(a.assets.slice(0, 4).join(', ') + (a.assets.length > 4 ? ` +${a.assets.length - 4}` : '')), a.count, a.Critical, a.exploited ? `<span class="tag kev">${a.exploited}</span>` : 0]), 'Run a scan to build the remediation plan.'), '<a class="btn" href="/remediation">Full plan</a>')}
      ${card('Data & jobs', `<dl class="kv"><dt>Vulnerability data</dt><dd>${feed}</dd><dt>Privacy mode</dt><dd>${d.privacyMode === 'airgapped' ? 'Air-gapped (bundle import only)' : 'Online feeds (downloads public data only)'}</dd><dt>Automatic re-check</dt><dd>After every data update, all assets are re-checked against the new data</dd><dt>Inventory older than 7 days</dt><dd>${t.oldInventory} <span class="small muted">(run a full scan to refresh what is installed)</span></dd><dt>Last scan failed</dt><dd>${t.failedLastScan}</dd></dl>
        <h3>Recent jobs</h3>${table(['Started', 'Trigger', 'Status', 'Progress'], d.recentJobs.map((j) => [`<a href="/scans/${e(j.id)}">${e(fmtDate(j.started_at))}</a>`, e(j.trigger), statusTag(j.status), `${j.done}/${j.total}`]), 'No scans yet.')}`)}
    </div>
    ${card('Assets', table(['Asset', 'OS', 'Last scan', 'Status', 'Critical', 'High', 'Exploited', 'Low conf.', 'Config fails'], d.assets.map((a) => [
      `<a href="/assets/${e(a.id)}">${e(a.name)}</a><div class="small muted">${e(a.host)}</div>`, e(a.os), e(ago(a.lastAt)), statusTag(a.lastStatus) + (a.lastError ? `<div class="small muted">${e(a.lastError.slice(0, 120))}</div>` : ''),
      a.summary ? `<b style="color:var(--crit)">${a.summary.Critical}</b>` : '—', a.summary?.High ?? '—', a.summary ? (a.summary.exploited ? `<span class="tag kev">${a.summary.exploited}</span>` : 0) : '—',
      a.summary?.confidence?.Low ?? '—', a.summary?.configFail ?? '—']), 'No assets yet. Add your servers on the Assets page.'))}`;
  $('#scan-all').addEventListener('click', busy($('#scan-all'), async () => {
    if (!confirm('Scan ALL assets now?')) return;
    const r = await api('/api/scans', { method: 'POST', body: { all: true } });
    location.href = `/scans/${r.jobId}`;
  }));
}

// ---------- Assets ----------
const assetForm = (a = {}) => `
  <form id="asset-form" class="form">
    <label class="f">Name<input name="name" required maxlength="100" value="${e(a.name)}" placeholder="SERVER01"></label>
    <label class="f">Host name (use the name for Windows/Kerberos)<input name="host" value="${e(a.ip && a.host === a.ip ? '' : a.host)}" placeholder="SERVER01"></label>
    <label class="f">IP address (used when there is no host name, or the name does not resolve)<input name="ip" value="${e(a.ip)}" placeholder="192.0.2.14" inputmode="decimal" autocomplete="off"></label><!-- VC_V53_IP -->
    <label class="f">Operating system<select name="os"><option value="windows"${a.os === 'windows' ? ' selected' : ''}>Windows (WinRM)</option><option value="linux"${a.os === 'linux' ? ' selected' : ''}>Linux (SSH)</option><option value="cisco"${a.os === 'cisco' ? ' selected' : ''}>Network switch - Cisco IOS / IOS-XE / NX-OS (SSH)</option></select></label>
    <label class="f">Username (optional for Windows; required for Linux)<input name="username" value="${e(a.username)}" placeholder="DOMAIN\\svc-vulnscan or ubuntu"></label>
    <label class="f row"><input type="checkbox" name="useSsl"${a.useSsl ? ' checked' : ''}> Windows: use WinRM HTTPS (5986)</label>
    <label class="f">Linux: SSH private key path<input name="sshKeyPath" value="${e(a.sshKeyPath)}" placeholder="D:\\VC\\keys\\id_ed25519"></label>
    <label class="f">Linux / switch: SSH port<input name="sshPort" type="number" min="1" max="65535" value="${e(a.sshPort || 22)}"></label>
    <label class="f">Tags<input name="tags" value="${e(a.tags)}" placeholder="prod, erp"></label>
    <label class="f wide">Node.js / .NET dependency folders or files (package-lock.json, pnpm-lock.yaml, packages.lock.json, *.deps.json, *.csproj, packages.config; separate with ;)<input name="nodeAppPaths" value="${e((a.nodeAppPaths || []).join(';'))}"></label>
 <label class="f wide">Python environment folders to check (the venv folder that contains Scripts\python.exe; separate with ;)<input name="pythonPaths" value="${e((a.pythonPaths || []).join(';'))}"></label>
 <label class="f wide">Executable (.exe / .dll) folders to analyse (separate with ;)<input name="exePaths" value="${e((a.exePaths || []).join(';'))}"></label>
    <label class="f wide">Notes<textarea name="notes" rows="2">${e(a.notes)}</textarea></label>
    <div class="wide row"><button class="primary" type="submit">Save asset</button></div>
  </form>`;
const formData = (f) => { const o = Object.fromEntries(new FormData(f)); o.useSsl = !!f.useSsl?.checked; return o; };

// VC_SWITCH_BULK_V152: "Add Cisco switches (bulk)" card on the Assets page
const switchBulkCard = () => `<p class="small muted">Paste switch IP addresses or host names, one per line (or <span class="mono">name,host</span>). They are added as <b>Network switch - Cisco</b>; hosts that already exist are reused. Enter the login once if all switches share it - it is stored encrypted (DPAPI) for each switch. Leave the password empty to add the switches now and enter passwords later.</p>
  <form id="swb" class="form">
    <label class="f wide">Switches<textarea name="hosts" rows="8" required placeholder="192.0.2.14&#10;192.0.2.15&#10;CORE-SW1,192.0.2.11"></textarea></label>
    <label class="f">Name prefix (name = prefix + IP)<input name="prefix" value="SW-" maxlength="30"></label>
    <label class="f">Tags<input name="tags" value="network, switch" maxlength="200"></label>
    <label class="f">SSH port<input name="sshPort" type="number" min="1" max="65535" value="22"></label>
    <label class="f">Username<input name="username" autocomplete="off" placeholder="admin"></label>
    <label class="f">Password<input name="password" type="password" autocomplete="new-password"></label>
    <label class="f">Enable password (leave empty if the account lands at #)<input name="enablePassword" type="password" autocomplete="new-password"></label>
    <label class="f row"><input type="checkbox" name="trust" checked> Test login and trust each switch's SSH host key</label>
    <label class="f row"><input type="checkbox" name="rename" checked> Rename new switches to their hostname after a successful test</label>
    <label class="f row"><input type="checkbox" name="overwrite"> Replace the credential of switches that already have one</label>
    <label class="f row"><input type="checkbox" name="scan"> Start a scan of the switches that passed</label>
    <div class="wide row"><button class="primary" type="submit">Add switches</button></div>
  </form><div id="swb-out" aria-live="polite"></div>`;
function bindSwitchBulk() {
  const f = $('#swb');
  if (!f) return;
  const lines = () => f.hosts.value.split(/\r?\n/).map((l) => l.replace(/#.*$/, '').trim()).filter(Boolean).length;
  f.hosts.addEventListener('input', () => { f.querySelector('button[type=submit]').textContent = `Add ${lines() || ''} switch${lines() === 1 ? '' : 'es'}`.replace('  ', ' '); });
  const tagFor = (s) => ({ ok: 'ok', trusted: 'ok', added: 'ok', failed: 'fail', error: 'fail', testing: 'info', waiting: '', queued: '', skipped: 'warn' }[s] ?? '');
  const draw = (j) => {
    const passed = j.items.filter((x) => x.status === 'ok' || x.status === 'trusted').length;
    const failed = j.items.filter((x) => x.status === 'failed' || x.status === 'error').length;
    $('#swb-out').innerHTML = `<h3 style="margin-top:16px">${j.finished ? 'Finished' : 'Working…'} - ${j.created} added, ${j.existing} already existed, ${j.credentials} credential(s) stored${j.trust ? `, tested ${j.done}/${j.items.filter((x) => x.status !== 'error').length}: <span class="tag ok">${passed} ok</span> ${failed ? `<span class="tag fail">${failed} failed</span>` : ''}` : ''}</h3>`
      + (j.trust && !j.finished ? `<progress max="${Math.max(1, j.total)}" value="${j.done}" style="width:100%"></progress>` : '')
      + (j.parseErrors?.length ? `<p class="small tag warn">${e(j.parseErrors.join(' | '))}</p>` : '')
      + (j.scanJobId ? `<p><a class="btn primary" href="/scans/${e(j.scanJobId)}">Open the scan job</a></p>` : '') + (j.note ? `<p class="small muted">${e(j.note)}</p>` : '') + (j.error ? `<p class="tag fail">${e(j.error)}</p>` : '')
      + table(['Switch', 'Host', 'Credential', 'Result', 'Detail'], j.items.map((x) => [x.assetId ? `<a href="/assets/${e(x.assetId)}">${e(x.name)}</a>` : e(x.name), e(x.host), e(x.credential || ''),
        `<span class="tag ${tagFor(x.status)}">${e(x.status)}</span>`, `<span class="small">${e(x.detail || '')}</span>`]));
  };
  f.addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    const o = Object.fromEntries(new FormData(f));
    for (const k of ['trust', 'rename', 'overwrite', 'scan']) o[k] = !!f[k].checked;
    if (o.password && !o.username) return toast('Enter the username too');
    if (!confirm(`Add ${lines()} switch(es)${o.password ? ' and store the credential' : ''}${o.trust ? ', then test the login and trust each host key' : ''}?`)) return;
    const r = await api('/api/switches/bulk', { method: 'POST', body: o });
    f.password.value = ''; f.enablePassword.value = '';
    let j = await api(`/api/switches/bulk/${encodeURIComponent(r.id)}`);
    draw(j);
    if (j.finished) return;
    const t = poll(async () => {
      try {
        j = await api(`/api/switches/bulk/${encodeURIComponent(r.id)}`);
        draw(j);
        if (j.finished) { clearInterval(t); toast('Bulk switch add finished - reload the page to see them in the list'); }
      } catch (err) { clearInterval(t); toast(err.message); }
    }, 2000);
  }));
}
async function pageAssets() {
  if (subId) return pageAsset(subId);
  setTitle('Assets', 'Assess', `<label class="row small" style="gap:6px;margin-right:10px" data-feature="scan email"><input type="checkbox" id="scan-mail"> E-mail report when finished</label><button id="scan-sel" type="button" data-feature="scan">Scan selected</button><button class="primary" id="scan-all" type="button" data-feature="scan">Scan all</button>`);
  await globalBanner();
  const list = await api('/api/assets');
  content.innerHTML = card(`${list.length} asset(s)`, table(['', 'Asset', 'Host', 'OS', 'Credential', 'Last scan', 'Critical', 'High', 'Exploited'], list.map((a) => [
    `<input type="checkbox" class="sel" value="${e(a.id)}" aria-label="Select ${e(a.name)}">`, `<a href="/assets/${e(a.id)}">${e(a.name)}</a>${a.tags ? `<div>${a.tags.split(',').map((t) => `<span class="tag">${e(t.trim())}</span>`).join('')}</div>` : ''}`,
    e(a.host) + (a.ip && a.ip !== a.host ? `<div class="small muted">IP ${e(a.ip)}</div>` : '') /* VC_V53_IP_LIST */, e(a.os), a.hasCredential ? `<span class="tag ok">stored (DPAPI)</span>` : a.os === 'windows' ? '<span class="muted small">app account</span>' : a.os === 'cisco' ? '<span class="muted small">none - network checks only</span>' : '<span class="muted small">SSH key</span>',
    a.last?.startedAt ? `${statusTag(a.last.status)} <span class="small muted">${e(ago(a.last.startedAt))}</span>` : '<span class="muted">never</span>',
    a.last?.summary?.Critical ?? '—', a.last?.summary?.High ?? '—', a.last?.summary?.exploited ?? '—']), 'No assets yet - add one below.'))
    + `<div class="grid g2">${card('Add asset', assetForm({ os: 'windows' }))}${card('Bulk import (CSV)', `<p class="small muted">One per line: <span class="mono">name,host,os[,username][,ip]</span> - os is windows, linux or cisco; host can be empty when the IP is given.<!-- VC_V53_IP_CSV --></p><textarea id="csv" rows="7" style="width:100%" placeholder="SERVER01,SERVER01,windows&#10;ZABBIX,192.0.2.51,linux,vulnscan"></textarea><div class="row" style="margin-top:8px"><button id="import" type="button">Import</button></div>`)}</div>` + card('Add Cisco switches (bulk)', switchBulkCard());
  const start = async (body) => { const r = await api('/api/scans', { method: 'POST', body: { ...body, mail: !!$('#scan-mail')?.checked } }); location.href = `/scans/${r.jobId}`; };
  $('#scan-all').addEventListener('click', busy($('#scan-all'), async () => { if (confirm('Scan ALL assets now?')) await start({ all: true }); }));
  $('#scan-sel').addEventListener('click', busy($('#scan-sel'), async () => {
    const ids = $$('.sel:checked').map((c) => c.value);
    if (!ids.length) return toast('Select at least one asset');
    await start({ assetIds: ids });
  }));
  $('#asset-form').addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    const a = await api('/api/assets', { method: 'POST', body: formData(ev.target) });
    location.href = `/assets/${a.id}?tab=connection&new=1`;
  }));
  bindSwitchBulk();
  $('#import').addEventListener('click', busy($('#import'), async () => {
    const r = await api('/api/assets/import', { method: 'POST', body: { csv: $('#csv').value } });
    toast(`Imported ${r.saved}.${r.errors.length ? ' Errors: ' + r.errors.join(' | ') : ''}`);
    if (r.saved) setTimeout(() => location.reload(), 900);
  }));
}

// VC_CISCO_V15: switch credential card (username, password, enable password) and its handlers
const ciscoCredCard = (a) => `<p class="small muted">Username, password and <b>enable password</b> used to log in to the switch over SSH. Only read-only <span class="mono">show</span> commands are sent. Stored encrypted with Windows DPAPI and never shown again. Without a credential, only network-side checks run (open ports, SSH version/algorithms, SNMP default community).</p>
  <p>Status: ${a.hasCredential ? `<span class="tag ok">stored for ${e(a.username)}</span> <button class="danger" id="del-cred-cisco" type="button" data-feature="connection">Remove</button>` : '<span class="muted">none - network-side checks only</span>'}</p>
  <form id="cred-cisco" class="form" data-feature="connection"><label class="f">Username<input name="username" required value="${e(a.username)}" autocomplete="off" placeholder="vapt-ro"></label>
  <label class="f">Password<input name="password" type="password" required autocomplete="new-password"></label>
  <label class="f">Enable password (asked after typing "enable"; leave empty if the account lands at #)<input name="enablePassword" type="password" autocomplete="new-password"></label>
  <div class="wide"><button class="primary" type="submit">Save encrypted credential</button></div></form>
  <p class="small muted">Next: <b>Test &amp; trust host key</b> once (pins the switch's SSH key), then <b>Scan now</b>.</p>`;
if (!window.__vcCiscoV15) {
  window.__vcCiscoV15 = true;
  document.addEventListener('submit', async (ev) => {
    if (ev.target.id !== 'cred-cisco') return;
    ev.preventDefault();
    const btn = ev.target.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      await api(`/api/assets/${encodeURIComponent(subId)}/credential`, { method: 'POST', body: Object.fromEntries(new FormData(ev.target)) });
      toast('Switch credential saved (encrypted)');
      setTimeout(() => location.reload(), 700);
    } catch (err) { toast(err.message); } finally { btn.disabled = false; }
  });
  document.addEventListener('click', async (ev) => {
    if (ev.target.id !== 'del-cred-cisco') return;
    if (!confirm('Remove the stored switch credential? Scans then run network-side checks only.')) return;
    try { await api(`/api/assets/${encodeURIComponent(subId)}/credential`, { method: 'DELETE' }); location.reload(); } catch (err) { toast(err.message); }
  });
}
async function pageAsset(id) {
  const d = await api(`/api/assets/${encodeURIComponent(id)}`);
  const a = d.asset, s = d.latestOk, last = d.latest;
  const tab = params.get('tab') || 'overview';
  setTitle(a.name, `Assets / ${a.os}`, `<button id="test" type="button" data-feature="connection">Test connection</button><button id="report" data-feature="reports" type="button"${s ? '' : ' disabled'}>Printable report</button><button id="reverify" data-feature="scan" type="button"${s ? '' : ' disabled'} title="Re-check the last collected inventory against the newest data, without connecting to the server">Re-verify (offline)</button><button class="primary" id="scan" type="button" data-feature="scan">Scan now</button>`);
  await globalBanner();
  const tabs = [['overview', 'Overview'], ['remediation', 'Remediation'], ['config', 'Configuration'], ['coverage', 'Coverage'], ['inventory', 'Inventory'], ['history', 'History'], ['connection', 'Connection & credential'], ['edit', 'Edit'], ['v51-files', 'Files'], ['v51-apps', 'Apps & URLs'], ['v51-alerts', 'Alerts']]; /* VC_V51 */
  let body = '';
  const m = s?.summary;
  if (tab === 'overview') {
    body = (last && last.status !== 'ok' ? `<div class="banner err" style="margin:0 0 14px">Last scan failed (${e(ago(last.startedAt))}): ${e(last.error)}</div>` : '')
      + (!s ? card('', '<div class="empty">No successful scan yet. Use <b>Test connection</b>, then <b>Scan now</b>.</div>') : `
      <div class="kpis">${kpi('Critical', m.Critical, 'crit', `/findings?asset=${a.id}&severity=Critical`)}${kpi('High', m.High, 'high', `/findings?asset=${a.id}&severity=High`)}${kpi('Medium', m.Medium, '', `/findings?asset=${a.id}&severity=Medium`)}
      ${kpi('Known exploited', m.exploited, 'crit', `/findings?asset=${a.id}&exploited=1`)}${kpi('Low confidence', m.confidence.Low, 'warn', `/findings?asset=${a.id}&confidence=Low`)}${kpi('Config fail / review', `${m.configFail} / ${m.configReview}`, 'warn', `/assets/${a.id}?tab=config`)}</div>
      <div class="grid g2">${card('Scan', `<dl class="kv"><dt>Last checked</dt><dd>${e(fmtDate(s.startedAt))} ${s.mode === 'reverify' ? '<span class="tag info">re-verified with new data</span>' : '<span class="tag ok">full scan</span>'}</dd><dt>Inventory collected</dt><dd>${e(fmtDate(s.inventoryAt))} ${Date.now() - Date.parse(s.inventoryAt) > 7 * 86400e3 ? '<span class="tag warn">older than 7 days - run a full scan</span>' : ''}</dd><dt>OS</dt><dd>${e(s.inventory?.os?.caption || s.inventory?.os?.PRETTY_NAME || '')}</dd>
        ${s.coverage?.windows?.build ? `<dt>Build</dt><dd>${e(s.coverage.windows.build)}${s.coverage.windows.latestKnownBuild ? ` <span class="small muted">(latest known ${e(s.coverage.windows.latestKnownBuild.build)} ${e(s.coverage.windows.latestKnownBuild.kb || '')})</span>` : ''}</dd>` : ''}
        <dt>Feed snapshot</dt><dd class="mono">${e(s.feedSnapshot)}</dd>
        <dt>Change vs previous</dt><dd>${s.comparison ? `${s.comparison.new} new, ${s.comparison.noLongerDetected} no longer detected${s.comparison.newlyExploited?.length ? ` <span class="tag kev">${s.comparison.newlyExploited.length} newly exploited</span>` : ''}${s.comparison.feedChanged ? ' <span class="tag warn">feed data changed</span>' : ''} <button class="link" id="diff" type="button">details</button>` : 'first scan'}</dd></dl>`)}
        ${card('Notes', (s.notes || []).length ? `<ul class="small">${s.notes.map((n) => `<li>${e(n)}</li>`).join('')}</ul>` : '<p class="muted">None</p>')}</div>
      ${card('Top findings', '<div id="top-f"></div>', `<a class="btn" href="/findings?asset=${e(a.id)}">All findings</a>`)}`);
  } else if (tab === 'remediation') {
    const g = s?.coverage?.remediation || [];
    body = card('Fixes grouped by action', table(['Action', 'Resolves', 'Critical', 'High', 'Exploited', 'Low conf.'], g.map((x) => [e(x.action), x.count, x.Critical, x.High, x.exploited ? `<span class="tag kev">${x.exploited}</span>` : 0, x.lowConfidence || 0]), 'No findings.'));
  } else if (tab === 'config') {
    const c = (s?.checks || []).slice().sort((x, y) => ({ fail: 0, review: 1, pass: 2 }[x.state] - { fail: 0, review: 1, pass: 2 }[y.state]));
    body = card('Security configuration', `<p class="small muted"><b>FAIL</b> = confirmed misconfiguration. <b>REVIEW</b> = could not be decided automatically (e.g. OS default, third-party antivirus) - check manually.</p>`
      + table(['Result', 'Severity', 'Check', 'Detail', 'Advice'], c.map((x) => [stateTag(x.state), sev(x.severity), e(x.title), e(x.detail), `<span class="small">${e(x.advice || '')}</span>`]), 'No scan yet.'));
  } else if (tab === 'coverage') {
    // VC_COVERAGE_V7: identification and assessment shown separately; every list has search/filters/pages (table-tools.js).
    if (typeof api === 'function') window.__vcApi = api;
    const cv = s?.coverage || {};
    const sw = cv.software || {}, pk = cv.packages || {};
    const CAT = { evaluated: ['Evaluated', 'ok'], 'evaluated-via-parent': ['Evaluated via parent', 'ok'], 'covered-by-parent': ['Covered by parent', 'info'], partial: ['Partial', 'warn'], 'source-conflict': ['Source conflict', 'fail'], 'missing-advisory-data': ['Missing advisory data', 'warn'], 'missing-inventory-evidence': ['Missing inventory evidence', 'warn'], 'evaluator-not-implemented': ['Evaluator not implemented', 'warn'], 'not-identified': ['Not identified', 'fail'] };
    const GAP = { 'missing-advisory-data': 'Missing advisory data', 'missing-inventory-evidence': 'Missing inventory evidence', 'evaluator-not-implemented': 'Evaluator not implemented' };
    const catLabel = (c) => (CAT[c] || [c || 'Unknown'])[0];
    const catTag = (c) => { const [l, cls] = CAT[c] || [c || 'unknown', '']; return `<span class="tag ${cls}">${e(l)}</span>`; };
    const items = sw.items || [];
    const legacy = items.length > 0 && !items[0].identity;
    const und = sw.skippedRanges || [], rev = sw.reviewRows || [], con = sw.conflictRows || [];
    const longText = (t, n = 220) => (String(t || '').length > n ? `<details><summary>${e(String(t).slice(0, n))}&hellip;</summary>${e(t)}</details>` : e(t));
    const needsName = (x) => ['not-identified', 'missing-advisory-data'].includes(x.category);
    const evidenceBlock = (x) => {
      const parts = [];
      if (x.evidenceSummary) parts.push(`<div><b>Executable versions:</b> ${e(x.evidenceSummary)}</div>`);
      if (x.facts && Object.keys(x.facts).length) parts.push(`<div><b>Host facts:</b> ${Object.entries(x.facts).map(([k, v]) => `${e(k)} = ${e(v)}`).join('; ')}</div>`);
      if (x.installLocation) parts.push(`<div><b>Install folder:</b> <span class="mono">${e(x.installLocation)}</span></div>`);
      if ((x.services || []).length) parts.push(`<div><b>Services in the install folder:</b> ${x.services.map((v) => `${e(v.name)} (${e(v.state)}, ${e(v.startMode)}, runs as ${e(v.startName)})`).join('; ')}</div>`);
      const sug = (x.suggestions || []).filter((g) => String(g.vendor || '').trim() && String(g.product || '').trim());
      if (sug.length) parts.push(`<div class="cov-suggest"><b>Similar names in the downloaded CVE List</b> - suggestions only. Use one only if it is the same product:<ul>${sug.map((g) => `<li>${e(g.vendor)} / ${e(g.product)} <span class="muted">(${g.records} records)</span> <button type="button" class="tt-btn" data-feature="naming" data-accept-name data-program="${e(x.name)}" data-vendor="${e(g.vendor)}" data-product="${e(g.product)}">Use this name</button></li>`).join('')}</ul></div>`);
      else if (needsName(x)) parts.push('<div class="muted">No similar name in the downloaded CVE List. Try the Name Finder below with other words (for example the vendor name).</div>');
      return parts.length ? `<details class="small"${sug.length && x.category === 'not-identified' ? ' open' : ''}><summary>Evidence${needsName(x) ? ' and names' : ''}</summary>${parts.join('')}</details>` : '';
    };
    const identCell = (x) => {
      if (!x.identity?.recognized) return legacy ? e(x.product || '-') : '<span class="muted">not identified</span>';
      const how = x.identity.auto ? ' <span class="tag info" title="Matched automatically: data-source name and vendor equal the program name and publisher">auto</span>' : x.identity.userAdded ? ' <span class="tag" title="Added from the Coverage tab">added</span>' : '';
      return `<div class="cov-ident">${e(x.identity.label)}${how}<details class="small"><summary>Names searched</summary>${(x.identity.sources || []).map(e).join('<br>')}</details></div>`;
    };
    const by = sw.byCategory || {};
    const chips = Object.entries(by).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<button type="button" class="tt-chip" data-tt-filter="cov-programs|Assessment|${e(catLabel(k))}">${e(catLabel(k))} <b>${n}</b></button>`).join('');
    const stat = (n, label) => `<div class="cov-stat"><b>${e(n)}</b><span>${e(label)}</span></div>`;
    const pct = sw.assessedPercent ?? 0;
    const programs = items.filter(needsName).map((x) => x.name);
    body = (sw.linuxPackages ? '<div class="banner info">Linux server: vulnerabilities are assessed from the OS packages (Ubuntu/Debian OSV data) - see Overview, Remediation and Findings. The installed-programs table applies to Windows servers only.</div>' : '') /* VC_V14_LINUX */ + (legacy ? '<div class="banner warn">This result was produced by an older scanner version. Click <b>Re-verify (offline)</b> to rebuild it with the current assessment.</div>' : '')
      + card('Coverage', `<p class="section-note">Assessed = evaluated, evaluated via parent product, covered by parent, partial or source conflict. Assessment uses only downloaded NVD and CVE List records; installed versions are compared exactly as collected. "Assessed" is not proof of safety.</p>
        <div class="cov-target"${sw.linuxPackages ? ' hidden' : ''}><b>${e(pct)}%</b><span class="muted">of programs assessed (${e(sw.assessedSoftware ?? 0)} of ${e(items.length)}) - target 80%</span><div class="cov-bar${pct >= 80 ? ' ok' : ''}" role="img" aria-label="${e(pct)} percent assessed"><span data-w="${e(Math.min(100, pct))}"></span><i data-l="80"></i></div></div>
        <div class="cov-summary">${stat(items.length, 'programs accounted')}${stat(sw.identifiedSoftware ?? 0, `identified (${sw.autoIdentified ?? 0} automatically)`)}${stat(und.length, 'undecided advisories')}${stat(rev.length, 'applicability reviews')}${stat(con.length, 'source conflicts')}${stat(sw.otherRelease ?? 0, 'other-release records set aside')}</div>
        <div class="tt-chips">${chips}</div>
        <dl class="kv cov-dl">
        ${cv.windows ? `<dt>Windows OS</dt><dd>${e(cv.windows.os)} ${e(cv.windows.product || '')}</dd>` : ''}
        <dt>CVE List data</dt><dd>${sw.cveListAvailable ? '<span class="tag ok">Loaded</span>' : '<span class="tag warn">Not loaded</span> update feeds (Settings: CVE List enabled)'}</dd>
        <dt>Packages</dt><dd>${e(pk.osPackages ?? 0)} OS source packages${pk.osBinaryPackages ? ` (${e(pk.osBinaryPackages)} binary)` : ''}${pk.noVendorFix ? `; ${e(pk.noVendorFix)} findings without a vendor fix yet` : ''}; ${e(pk.npmPackages ?? 0)} npm dependency entries; npm advisory data ${pk.npmFeedAvailable === true ? 'present' : pk.npmFeedAvailable === false ? '<b>missing</b>' : 'unknown'}</dd></dl>`)
      + card('Installed programs', `<div data-tt-id="cov-programs">${table(['Program', 'Installed', 'Identified as', 'Assessment', 'Decided', 'Undecided', 'Reviews', 'Reason and evidence'], items.map((x) => [
        e(x.name), `<span class="mono">${e(x.installedVersion)}</span>`, identCell(x),
        catTag(x.category || x.status), e(x.comparedAdvisories ?? 0), e(x.skippedRanges ?? 0), e(x.reviewCount ?? 0),
        `<div class="cov-reason small">${longText(x.reason)}${evidenceBlock(x)}</div>`]), 'Run Re-verify or Scan now to populate this table.')}</div>`)
      + '<div data-feature="naming">' + card('Name Finder', `<p class="section-note">Search the product names that exist in your downloaded CVE List (for example "management studio", "endpoint central", "connector odbc"). Assign a name to an installed program only if it is the same product; the program is then compared with those records after Re-verify.</p>
        <form class="nf-form" data-name-finder data-programs="${e(JSON.stringify(programs))}"><input type="search" placeholder="Words in the vendor or product name" aria-label="Search product names"><button type="submit" class="primary">Search</button></form><div class="nf-results small" data-no-enhance></div>`) + '</div>'
      + card('Undecided advisories', `<p class="section-note">One row per program and CVE. <b>Missing inventory evidence</b>: run Scan now or configure the host fact. <b>Missing advisory data</b>: the publisher did not state a usable version. <b>Evaluator not implemented</b>: the record uses a format this scanner cannot evaluate.</p>`
        + `<div data-tt-id="cov-undecided">${table(['Program', 'CVE', 'Sources', 'Gap', 'Record', 'Reason'], und.map((x) => [e(x.program), `<span class="mono">${e(x.cve)}</span>`, `<span class="small">${e(x.source || 'NVD')}</span>`, e(GAP[x.gap] || x.gap || ''), `<span class="mono small">${e(x.criteria || '')}</span>`, `<span class="small">${longText(x.reason, 180)}</span>`]), 'No undecided advisories.')}</div>`)
      + card('Applicability review', `<p class="section-note">These findings match by version, but the record also requires a condition this scanner did not verify (another product, platform or edition). They are reported with Low confidence.</p>`
        + `<div data-tt-id="cov-review">${table(['Program', 'CVE', 'Source', 'Condition to verify'], rev.map((x) => [e(x.program), `<span class="mono">${e(x.cve)}</span>`, e(x.source), `<span class="small">${e(x.reason)}</span>`]), 'No findings need an applicability review.')}</div>`)
      + card('Source conflicts', `<p class="section-note">The sources disagree. The finding is kept with Medium confidence; check the vendor advisory.</p>`
        + `<div data-tt-id="cov-conflicts">${table(['Program', 'CVE', 'Detail'], con.map((x) => [e(x.program), `<span class="mono">${e(x.cve)}</span>`, `<span class="small">${e(x.detail)}</span>`]), 'No source conflicts.')}</div>`)
      + card('npm lockfile collection', table(['Folder', 'Status', 'Dependency entries', 'Error'], (pk.lockfiles || []).map((x) => [e(x.app), e(x.status), e(x.packages), e(x.error || '')]), 'No lockfile diagnostics in this scan.'));
    setTimeout(() => {
      document.querySelectorAll('.cov-bar span[data-w]').forEach((x) => { x.style.width = `${x.dataset.w}%`; });
      document.querySelectorAll('.cov-bar i[data-l]').forEach((x) => { x.style.left = `${x.dataset.l}%`; });
    }, 0);
  } else if (tab === 'inventory') {
    const inv = s?.inventory || {};
    body = card('Listening ports', `<p>${[...new Set((inv.ports || []).map((p) => `${p.port}${p.process ? ` (${p.process})` : ''}`))].map((x) => `<span class="tag">${e(x)}</span>`).join('') || '—'}</p>`)
      + (inv.sqlInstances?.length ? card('SQL Server instances', table(['Instance', 'Version', 'Edition'], inv.sqlInstances.map((x) => [e(x.name), e(x.version), e(x.edition)]))) : '')
      + (inv.software?.length ? card(`Installed software (${inv.software.length})`, table(['Name', 'Version', 'Publisher'], inv.software.map((x) => [e(x.name), e(x.version), e(x.publisher)]))) : '')
      + (inv.hotfixes?.length ? card(`Installed updates (${inv.hotfixes.length})`, table(['Update', 'Installed'], inv.hotfixes.map((x) => [e(x.id), e(x.installedOn)]))) : '')
      + (inv.packageCount ? card('OS packages', `<p>${inv.packageCount} packages collected.</p>`) : '');
  } else if (tab === 'history') {
    body = card('Scan history (last 30 kept)', table(['Checked', 'Type', 'Status', 'Duration', 'Total', 'Critical', 'High', 'Exploited', 'Change', 'Findings' /* VC_V53_HISTORY */], d.history.map((h) => [e(fmtDate(h.startedAt)), h.mode === 'reverify' ? `<span class="tag info">re-verify</span><div class="small muted">inventory ${e(fmtDate(h.inventoryAt))}</div>` : '<span class="tag ok">full scan</span>', statusTag(h.status) + (h.error ? `<div class="small muted">${e(h.error.slice(0, 160))}</div>` : ''), `${h.durationSec ?? '—'} s`,
      h.summary?.total ?? '—', h.summary?.Critical ?? '—', h.summary?.High ?? '—', h.summary?.exploited ?? '—', h.comparison ? `+${h.comparison.new} / -${h.comparison.noLongerDetected}${h.comparison.newlyExploited?.length ? ` <span class="tag kev">${h.comparison.newlyExploited.length} newly exploited</span>` : ''}` : '—', h.status === 'ok' ? `<button type="button" class="link" data-v53-scan="${e(h.id)}" data-v53-at="${e(h.startedAt)}" data-v53-asset="${e(a.name)}">View</button>` : '' /* VC_V53_HISTORY_VIEW */])));
  } else if (tab === 'connection') {
    body = (params.get('new') ? `<div class="banner info" style="margin:0 0 14px">Asset saved. Next: test the connection, then scan.</div>` : '')
      + `<div class="grid g2">${card('Connection test', `<p class="small muted">${a.os === 'windows' ? 'Runs a read-only command over WinRM using the account below (or the Windows account running this app).' : (a.os === 'cisco' ? 'Logs in to the switch over SSH with the stored username/password (built-in client), checks the enable password and reads "show version". The first time, the switch host key must be trusted.' : 'Connects with ssh.exe and the private key. The first time, the server host key must be trusted.')}</p>
      <div class="row" data-feature="connection"><button id="test2" class="primary" type="button">Test connection</button>${a.os !== 'windows' ? '<button id="trust" type="button">Test &amp; trust host key</button>' : ''}</div><div id="test-out" class="log" style="margin-top:10px">No test run yet.</div>`)}
      ${card('Credential', a.os === 'cisco' ? ciscoCredCard(a) : a.os === 'windows' ? `<p class="small muted">Leave empty to use the Windows account running this app (recommended with Kerberos). A stored password is encrypted with Windows DPAPI for that account and is never shown again.</p>
        <p>Status: ${a.hasCredential ? `<span class="tag ok">stored for ${e(a.username)}</span> <button class="danger" id="del-cred" type="button" data-feature="connection">Remove</button>` : '<span class="muted">none - using app account</span>'}</p>
        <form id="cred" class="form" data-feature="connection"><label class="f">Username<input name="username" required value="${e(a.username)}" placeholder="DOMAIN\\svc-vulnscan"></label><label class="f">Password<input name="password" type="password" required autocomplete="new-password"></label><div class="wide"><button class="primary" type="submit">Save encrypted credential</button></div></form>`
        : '<p class="small muted">Linux uses SSH key login. Set the username and key path on the Edit tab.</p>')}</div>`;
  } else if (/^v51-/.test(tab)) { /* VC_V51: filled by requests.js */
    body = `<div id="v51-asset-tab" data-asset="${e(a.id)}" data-tab="${e(tab)}"><p class="muted">Loading&hellip;</p></div>`;
  } else if (tab === 'edit') {
    body = card('Edit asset', assetForm(a)) + `<div data-admin-only>${card('Danger zone', '<button class="danger" id="delete" type="button">Delete asset and its scan history</button>')}</div><div data-user-only>${card('Delete asset', '<p class="small muted">Only an administrator can delete an asset. <a href="/admin">Administrator sign-in</a></p>')}</div>` /* VC_ADMIN_V30 */;
  }
  content.innerHTML = `<div class="tabs">${tabs.map(([k, v]) => `<a href="/assets/${e(a.id)}?tab=${k}" class="${k === tab ? 'active' : ''}"${k === 'edit' ? ' data-feature="assetEdit"' : ''}>${v}</a>`).join('')}</div>${body}`;

  $('#scan').addEventListener('click', busy($('#scan'), async () => { const r = await api('/api/scans', { method: 'POST', body: { assetIds: [a.id] } }); location.href = `/scans/${r.jobId}`; }));
  $('#reverify').addEventListener('click', busy($('#reverify'), async () => { const r = await api('/api/reverify', { method: 'POST', body: { assetIds: [a.id] } }); location.href = `/scans/${r.jobId}`; }));
  $('#report').addEventListener('click', busy($('#report'), () => openReport(a.id)));
  const runTest = (trust) => busy(null, async () => {
    if (trust && !confirm('Only trust the host key if you are sure this is the correct server. Continue?')) return;
    const out = $('#test-out');
    if (out) out.textContent = 'Testing…';
    const r = await api(`/api/assets/${a.id}/test`, { method: 'POST', body: { trustHostKey: !!trust } });
    const text = r.ok ? `OK\n${JSON.stringify(r.result, null, 2)}` : `FAILED\n${r.error}`;
    if (out) out.textContent = text; else showDialog(`<h2>Connection test</h2><div class="log">${e(text)}</div>`);
  });
  $('#test').addEventListener('click', runTest(false));
  $('#test2')?.addEventListener('click', runTest(false));
  $('#trust')?.addEventListener('click', runTest(true));
  $('#cred')?.addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    await api(`/api/assets/${a.id}/credential`, { method: 'POST', body: Object.fromEntries(new FormData(ev.target)) });
    toast('Credential encrypted and saved'); setTimeout(() => location.reload(), 700);
  }));
  $('#del-cred')?.addEventListener('click', busy(null, async () => { await api(`/api/assets/${a.id}/credential`, { method: 'DELETE' }); location.reload(); }));
  $('#asset-form')?.addEventListener('submit', busy(null, async (ev) => { ev.preventDefault(); await api(`/api/assets/${a.id}`, { method: 'PUT', body: formData(ev.target) }); toast('Saved'); setTimeout(() => (location.href = `/assets/${a.id}`), 500); }));
  $('#delete')?.addEventListener('click', busy(null, async () => { if (!confirm(`Delete ${a.name} and all its scans?`)) return; await api(`/api/assets/${a.id}`, { method: 'DELETE' }); location.href = '/assets'; }));
  $('#diff')?.addEventListener('click', busy(null, async () => {
    const x = await api(`/api/scans/${s.id}/diff`);
    showDialog(`<h2>Changes since ${e(fmtDate(x.baselineAt))}</h2>${x.feedChanged ? '<p class="tag warn">Vulnerability data changed between the scans - differences can come from new data, not only from patching.</p>' : ''}
      <h3>New (${x.new.length})</h3><div class="log">${e(x.new.join('\n') || '—')}</div><h3>No longer detected (${x.noLongerDetected.length})</h3><div class="log">${e(x.noLongerDetected.join('\n') || '—')}</div>`);
  }));
  if (tab === 'overview' && s) {
    const f = await api(`/api/findings?asset=${a.id}&limit=10`);
    $('#top-f').innerHTML = findingsTable(f.items, false);
  }
}

// ---------- Scans ----------
async function pageScans() { /* VC_V53_JOBS: filters and "load more" */
  if (subId) return pageJob(subId);
  setTitle('Scan jobs', 'Assess', '<a class="btn primary" href="/assets" data-feature="scan">Start a scan</a>');
  await globalBanner();
  const f = { status: params.get('status') || '', from: params.get('from') || '', to: params.get('to') || '', q: params.get('q') || '' };
  const limit = Math.min(1000, Math.max(100, Number(params.get('limit')) || 100));
  const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v)); qs.set('limit', String(limit));
  const list = await api(`/api/jobs?${qs}`);
  const opt = (v, l) => `<option value="${e(v)}"${v === f.status ? ' selected' : ''}>${e(l)}</option>`;
  const more = new URLSearchParams(qs); more.set('limit', String(limit + 100));
  content.innerHTML = card('', `<form id="jobs-filter" class="row wrap">
      <label class="f">Status<select name="status">${opt('', 'Any')}${opt('running', 'Running')}${opt('finished', 'Finished')}${opt('finished-with-errors', 'Finished with errors')}${opt('failed', 'Failed / cancelled / interrupted')}</select></label>
      <label class="f">From<input type="date" name="from" value="${e(f.from)}"></label>
      <label class="f">To<input type="date" name="to" value="${e(f.to)}"></label>
      <label class="f">Search<input name="q" value="${e(f.q)}" placeholder="schedule name, manual, job id"></label>
      <div class="row v53-end"><button class="primary" type="submit">Apply</button><a class="btn" href="/scans">Reset</a></div></form>`)
    + card(`Jobs (logs are kept permanently) - ${list.length} shown`, table(['Started', 'Trigger', 'Status', 'Progress', 'Finished', ''], list.map((j) => [e(fmtDate(j.started_at)), e(j.trigger), statusTag(j.status), `${j.done}/${j.total}`, e(fmtDate(j.finished_at)), `<a href="/scans/${e(j.id)}">Open</a>${j.status === 'running' ? '' : ` &nbsp;<a href="/scans/${e(j.id)}?mail=1" data-feature="email">E-mail</a>`}`]), 'No scan jobs match.')
      + (list.length >= limit ? `<p><a class="btn" href="/scans?${e(more)}">Show 100 more</a></p>` : ''));
  $('#jobs-filter').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const q = new URLSearchParams([...new FormData(ev.target)].filter(([, v]) => v));
    location.href = `/scans${q.toString() ? `?${q}` : ''}`;
  });
  if (list.some((j) => j.status === 'running')) poll(async () => location.reload(), 8000);
}

// VC_JOB_MAIL_V141: report e-mail for one scan job (same format and groups as the daily report)
async function jobMailUi(id) {
  const host = document.createElement('div');
  host.id = 'jm-card';
  host.dataset.feature = 'email'; // VC_ADMIN_V30
  content.appendChild(host);
  let compare = 'reported', force = false, timer = null;
  const who = (g) => `${e(g.to.join(', ') || '(no recipients!)')}${g.cc.length ? `<div class="small muted">Cc: ${e(g.cc.join(', '))}</div>` : ''}`;
  const draw = async () => {
    const p = await api(`/api/jobs/${encodeURIComponent(id)}/mail?compare=${compare}`);
    const running = p.job?.status === 'running' || p.job?.status === 'queued';
    const rows = p.groups.map((g) => [
      `<b>${e(g.label)}</b>`, who(g),
      g.servers.map((s) => `${e(s.name)} <span class="small muted">${s.status !== 'ok' ? e(s.status) : s.note ? 'first scan' : `+${s.added} / -${s.removed}${s.basis ? ` vs ${e(s.basis)}` : ''}`}</span>`).join('<br>'),
      running ? '—' : `<b style="color:${g.added ? '#b4183a' : 'inherit'}">+${g.added}</b>${g.critical ? ` <span class="small muted">(${g.critical} critical)</span>` : ''}${g.exploited ? ' <span class="tag kev">KEV</span>' : ''}`,
      running ? '—' : `<span style="color:#23764a">-${g.removed}</span>`,
      running ? '—' : (!g.to.length ? '<span class="tag fail">no recipients</span>' : g.added || g.removed || force || p.always ? '<span class="tag ok">will be sent</span>' : '<span class="tag">nothing changed - skipped</span>'),
    ]);
    host.innerHTML = card('Report e-mail', `${!p.smtpReady ? '<p class="tag warn">SMTP_HOST / MAIL_FROM are not set in .env - e-mails cannot be sent.</p>' : ''}
      <p class="small muted">Same e-mail as the daily report (new vulnerabilities, no longer detected, CSV attachment), sent per server group to the recipients in .env.</p>
      ${running ? `<label class="row" style="gap:8px"><input type="checkbox" id="jm-onfinish"${p.onFinish ? ' checked' : ''}> <b>E-mail the report when this job finishes</b></label>
        <p class="small muted">Kept even if you close this page. Not sent twice if the automatic report (VAPT_MAIL_MODE) already went out.</p>`
      : `<div class="row" style="gap:14px;flex-wrap:wrap;align-items:center">
        <label class="row" style="gap:6px">Compare with <select id="jm-compare"><option value="reported"${compare === 'reported' ? ' selected' : ''}>last report e-mail</option><option value="previous"${compare === 'previous' ? ' selected' : ''}>previous scan</option></select></label>
        <label class="row" style="gap:6px"><input type="checkbox" id="jm-force"${force ? ' checked' : ''}> Send even if nothing changed</label>
        <button class="primary" id="jm-send" type="button"${p.smtpReady ? '' : ' disabled'}>Send report e-mail</button></div>`}
      <div style="margin-top:10px">${table(['Group', 'Recipients', 'Servers', 'New', 'Resolved', 'E-mail'], rows, 'No scan results in this job yet.')}</div>
      <div id="jm-result"></div>`);
    $('#jm-onfinish')?.addEventListener('change', busy(null, async (ev) => {
      await api(`/api/jobs/${encodeURIComponent(id)}/mail-on-finish`, { method: 'POST', body: { on: ev.target.checked } });
      toast(ev.target.checked ? 'The report e-mail will be sent when the job finishes' : 'Report e-mail on finish cancelled');
    }));
    $('#jm-compare')?.addEventListener('change', (ev) => { compare = ev.target.value; draw(); });
    $('#jm-force')?.addEventListener('change', (ev) => { force = ev.target.checked; draw(); });
    $('#jm-send')?.addEventListener('click', busy($('#jm-send'), async () => {
      const n = p.groups.filter((g) => g.to.length && (g.added || g.removed || force || p.always)).length;
      if (!n) return toast('Nothing to send - no changes. Tick "Send even if nothing changed" to send anyway.');
      if (!confirm(`Send the report e-mail to ${n} group(s)?`)) return;
      const r = await api(`/api/jobs/${encodeURIComponent(id)}/mail`, { method: 'POST', body: { force, compare } });
      $('#jm-result').innerHTML = `<h3 style="margin-top:14px">Result</h3>${table(['Group', 'Status', 'Detail'], r.results.map((x) => [e(x.group), `<span class="tag ${x.status === 'sent' ? 'ok' : x.status === 'failed' ? 'fail' : ''}">${e(x.status)}</span>`, e(x.detail)]))}`;
      toast(r.sent ? `Report e-mail sent to ${r.sent} group(s)` : 'No e-mail sent - see the result');
    }));
    if (running && !timer) timer = setInterval(async () => { const j = await api(`/api/jobs/${encodeURIComponent(id)}`); if (j.job.status !== 'running') { clearInterval(timer); timer = null; setTimeout(draw, 1500); } }, 4000);
  };
  try { await draw(); } catch (err) { host.innerHTML = card('Report e-mail', `<p class="tag fail">${e(err.message)}</p>`); }
  if (new URLSearchParams(location.search).get('mail') === '1') host.scrollIntoView({ behavior: 'smooth' });
}
async function pageJob(id) {
  setTitle('Scan job', 'Assess / Scan jobs', '<button class="danger" id="cancel" type="button" data-feature="scan" hidden>Cancel job</button>');
  await globalBanner();
  content.innerHTML = `${card('', '<div id="job-head"></div><progress id="prog" max="1" value="0"></progress>')}<div class="grid g2">${card('Live log', '<div id="log" class="log" aria-live="polite"></div>')}${card('Results', '<div id="results"></div>')}</div>`;
  let after = 0;
  const logEl = $('#log');
  const refresh = async () => {
    const d = await api(`/api/jobs/${encodeURIComponent(id)}?after=${after}`);
    const j = d.job;
    $('#job-head').innerHTML = `<div class="row between"><div>${statusTag(j.status)} <b>${j.done}/${j.total}</b> asset(s) - ${e(j.trigger)} - started ${e(fmtDate(j.started_at))}</div><div class="small muted">heartbeat ${e(ago(j.heartbeat_at))}</div></div>`;
    $('#prog').max = Math.max(1, j.total); $('#prog').value = j.done;
    if (d.logs.length) {
      const atBottom = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 20;
      logEl.textContent += d.logs.map((l) => `${new Date(l.ts).toLocaleTimeString()}  ${l.message}`).join('\n') + '\n';
      after = d.logs[d.logs.length - 1].id;
      if (atBottom) logEl.scrollTop = logEl.scrollHeight;
    }
    $('#results').innerHTML = table(['Asset', 'Status', 'Time', 'Critical', 'High', 'Exploited'], d.results.map((r) => [`<a href="/assets/${e(r.asset_id)}">${e(r.name || r.asset_id)}</a>`, statusTag(r.status) + (r.error ? `<div class="small muted">${e(r.error)}</div>` : ''), `${r.duration_sec}s`, r.summary?.Critical ?? '—', r.summary?.High ?? '—', r.summary?.exploited ?? '—']), 'Waiting for the first result…');
    $('#cancel').hidden = j.status !== 'running';
    return j.status === 'running';
  };
  $('#cancel').addEventListener('click', busy($('#cancel'), async () => { if (confirm('Cancel this job? Running collections are stopped.')) await api(`/api/jobs/${id}/cancel`, { method: 'POST' }); }));
  jobMailUi(id); /* VC_JOB_MAIL_V141 */
  if (await refresh()) { const t = poll(async () => { if (!(await refresh())) clearInterval(t); }, 2000); }
}

// ---------- Findings ----------
function findingsTable(items, showAsset = true) {
  return table([...(showAsset ? ['Asset'] : []), 'Priority', 'Severity', 'CVE / advisory', 'Component', 'Installed', 'Fix', 'Confidence', 'Review'], items.map((f, i) => [
    ...(showAsset ? [`<a href="/assets/${e(f.assetId)}">${e(f.assetName)}</a>`] : []), `<span class="small">${e(f.priority)}</span>`, `${sev(f.severity)} <span class="small muted">${e(f.cvss ?? '')}</span>`,
    `<button class="link" type="button" data-i="${i}">${e(f.cve)}</button>${f.malicious ? ' <span class="tag kev">MALICIOUS</span>' : f.exploited ? ' <span class="tag kev">KEV</span>' : ''}`,
    e(f.component), `<span class="mono">${e(f.installedVersion)}</span>`, `<span class="mono">${e(f.fixedVersion || '')}</span>${f.kb ? `<div class="small muted">${e(f.kb)}</div>` : ''}`, conf(f.confidence), `<span class="small">${e(f.review?.status)}</span>`]), 'No findings match.');
}
function findingDetail(f, states, onSaved) {
  showDialog(`<h2>${e(f.cve)} ${sev(f.severity)} ${conf(f.confidence)}</h2>
    <p>${e(f.title || '')}</p>${f.description && f.description !== f.title ? `<p class="small muted">${e(f.description)}</p>` : ''}
    <dl class="kv"><dt>Asset</dt><dd>${e(f.assetName || '')}</dd><dt>Component</dt><dd>${e(f.component)} <span class="mono">${e(f.installedVersion)}</span></dd>
    <dt>Recommended action</dt><dd><b>${e(f.fixAction || '')}</b></dd><dt>Fixed in</dt><dd class="mono">${e(f.fixedVersion || '—')} ${e(f.kb || '')}</dd>
    <dt>How it was detected</dt><dd>${e(f.basis)}</dd><dt>Priority</dt><dd>${e(f.priority)}</dd>
    <dt>Score</dt><dd>${e(f.cvss ?? 'n/a')} ${f.scoreSource ? `<span class="small muted">(${e(f.scoreSource)})</span>` : ''}${(f.allScores || []).length > 1 ? `<div class="small muted">Other scores: ${f.allScores.map((s) => `${e(s.score)} by ${e(s.source)} (v${e(s.version)})`).join('; ')}</div>` : ''}</dd>
    <dt>Sources</dt><dd>${(f.sources || []).map((s) => `<span class="tag">${e(s)}</span>`).join('')}${f.evidence ? `<div class="small muted">${e(f.evidence)}</div>` : ''}</dd>
    <dt>NVD status</dt><dd>${e(f.nvdStatus)}</dd>
    <dt>Known exploited</dt><dd>${f.kev ? `<span class="tag kev">CISA KEV</span> added ${e(f.kev.dateAdded)}, due ${e(f.kev.dueDate || '')}${f.kev.ransomware === 'Known' ? ' <span class="tag kev">ransomware</span>' : ''}<div class="small">${e(f.kev.requiredAction || '')}</div>` : f.msrcExploited ? '<span class="tag kev">Microsoft: exploited</span>' : 'Not listed (absence is not proof of safety)'}</dd>
    <dt>EPSS</dt><dd>${f.epss ? `${(f.epss.score * 100).toFixed(2)}% chance of exploitation in 30 days (percentile ${(f.epss.percentile * 100).toFixed(0)})` : 'n/a'}</dd>
    <dt>References</dt><dd class="small">${(f.references || []).map((r) => /^https:\/\//.test(r) ? `<a href="${e(r)}" target="_blank" rel="noopener noreferrer">${e(r)}</a>` : e(r)).join('<br>')}</dd></dl>
    <div data-feature="reviews"><h3>Review</h3><form id="rv" class="form"><label class="f">Status<select name="status">${states.map((s) => `<option${s === f.review.status ? ' selected' : ''}>${e(s)}</option>`).join('')}</select></label>
    <label class="f wide">Note<textarea name="note" rows="3">${e(f.review.note)}</textarea></label><div class="wide"><button class="primary" type="submit">Save review</button></div></form></div>`);
  if (typeof window.__vcOnFinding === 'function') { try { window.__vcOnFinding(f, onSaved); } catch (err) { console.error(err); } } /* VC_VC_V42 */
    $('#rv').addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    const b = Object.fromEntries(new FormData(ev.target));
    await api('/api/reviews', { method: 'POST', body: { assetId: f.assetId, cve: f.cve, component: f.component, ...b } });
    toast('Review saved'); $('#dlg').close(); onSaved && onSaved();
  }));
}

async function pageFindings() {
  setTitle('Findings', 'Assess', '<button id="csv" type="button" data-feature="reports">Export CSV</button>');
  await globalBanner();
  const [assets, states, vcGroups] = await Promise.all([api('/api/assets'), api('/api/review-states'), api('/api/asset-groups').catch(() => ({ groups: [] }))]); /* VC_V53_FINDINGS_GROUP */
  const f = { group: params.get('group') || '', board: params.get('board') || '', type: params.get('type') || '', asset: params.get('asset') || '', severity: /* VC_FINDING_TYPES_V1 */ params.get('severity') || '', confidence: params.get('confidence') || '', priority: params.get('priority') || '', exploited: params.get('exploited') || '', review: params.get('review') || '', q: params.get('q') || '' };
  const offset = Number(params.get('offset')) || 0;
  const opt = (v, l, cur) => `<option value="${e(v)}"${v === cur ? ' selected' : ''}>${e(l)}</option>`;
  content.innerHTML = card('', `<form id="filters" class="row wrap">
      <label class="f">Asset<select name="asset">${opt('', 'All assets', f.asset)}${assets.map((a) => opt(a.id, a.name, f.asset)).join('')}</select></label>
      <label class="f">Group<select name="group">${opt('', 'All groups', f.group)}${(vcGroups.groups || []).map((g) => opt(g.key, g.label || g.key, f.group)).join('')}</select></label>${f.board ? `<input type="hidden" name="board" value="${e(f.board)}">` : ''}<!-- VC_V53_FINDINGS_FILTER -->
      <label class="f">Vulnerability type<select name="type">${opt('', 'All types', f.type)}${[['exe','EXE / DLL / OCX'],['python','Python'],['node','Node.js'],['dotnet','.NET'],['other','Other']].map(([v,l])=>opt(v,l,f.type)).join('')}</select></label> <!-- VC_FINDING_TYPES_V1 -->
 <label class="f">Severity<select name="severity">${opt('', 'Any', f.severity)}${['Critical', 'High', 'Medium', 'Low', 'Unknown'].map((s) => opt(s, s, f.severity)).join('')}</select></label>
      <label class="f">Confidence<select name="confidence">${opt('', 'Any', f.confidence)}${['High', 'Medium', 'Low'].map((s) => opt(s, s, f.confidence)).join('')}</select></label>
      <label class="f">Priority<select name="priority">${opt('', 'Any', f.priority)}${['P1', 'P2', 'P3', 'P4', 'P5'].map((s) => opt(s, s, f.priority)).join('')}</select></label>
      <label class="f">Review<select name="review">${opt('', 'Any', f.review)}${states.map((s) => opt(s, s, f.review)).join('')}</select></label>
      <label class="f">Search<input name="q" value="${e(f.q)}" placeholder="CVE, component, asset"></label>
      <label class="f row" style="align-self:end"><input type="checkbox" name="exploited" value="1"${f.exploited ? ' checked' : ''}> Known exploited only</label>
      <div style="align-self:end" class="row"><button class="primary" type="submit">Apply</button><a class="btn" href="/findings">Reset</a></div></form>`)
    + card('', '<div id="ft"></div><div class="pager" id="pager"></div>');
  $('#filters').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const q = new URLSearchParams([...new FormData(ev.target)].filter(([, v]) => v));
    location.href = `/findings?${q}`;
  });
  const q = new URLSearchParams(Object.entries(f).filter(([, v]) => v)); q.set('limit', '50'); q.set('offset', String(offset));
  const r = await api(`/api/findings?${q}`);
  $('#ft').innerHTML = findingsTable(r.items);
  const pq = (o) => { const p = new URLSearchParams(Object.entries(f).filter(([, v]) => v)); p.set('offset', String(o)); return `/findings?${p}`; };
  $('#pager').innerHTML = `<span class="muted small">${r.total ? `${offset + 1}-${Math.min(offset + 50, r.total)} of ${r.total}` : '0 results'}</span>${offset > 0 ? `<a class="btn" href="${e(pq(Math.max(0, offset - 50)))}">Previous</a>` : ''}${offset + 50 < r.total ? `<a class="btn" href="${e(pq(offset + 50))}">Next</a>` : ''}`;
  $('#ft').addEventListener('click', (ev) => { const i = ev.target.dataset.i; if (i !== undefined) findingDetail(r.items[Number(i)], states, () => location.reload()); });
  $('#csv').addEventListener('click', busy($('#csv'), () => download(`/api/reports/findings.csv${f.asset ? `?asset=${encodeURIComponent(f.asset)}` : ''}`, 'vulnerability-findings.csv')));
}
// detail dialog also used on asset overview
window.__vcFindingDetail = findingDetail; // VC_ASSET_POPUP_V13: used by asset-findings.js for the full findings list
document.addEventListener('click', async (ev) => {
  if (page !== 'assets' || !ev.target.closest('#top-f') || ev.target.dataset.i === undefined) return;
  const [states, r] = await Promise.all([api('/api/review-states'), api(`/api/findings?asset=${subId}&limit=10`)]);
  findingDetail(r.items[Number(ev.target.dataset.i)], states, () => location.reload());
});

// ---------- Remediation ----------
async function pageRemediation() {
  setTitle('Remediation plan', 'Assess');
  await globalBanner();
  const list = await api(`/api/remediation${params.get('asset') ? `?asset=${encodeURIComponent(params.get('asset'))}` : ''}`);
  content.innerHTML = `<p class="muted">One action usually fixes many CVEs. Start at the top of each list: known-exploited and critical first. Re-scan after patching to confirm.</p>`
    + (list.length ? list.map((a) => card(a.assetName, a.groups.length ? table(['Action', 'Resolves', 'Critical', 'High', 'Exploited', 'Low conf.'], a.groups.map((g) => [e(g.action), g.count, g.Critical, g.High, g.exploited ? `<span class="tag kev">${g.exploited}</span>` : 0, g.lowConfidence || 0])) : `<p class="muted">${a.scannedAt ? 'No findings.' : 'Not scanned yet.'}</p>`,
      `<a class="btn" href="/findings?asset=${e(a.assetId)}">Findings</a>`)).join('') : card('', '<div class="empty">No assets yet.</div>'));
}

// ---------- Feeds ----------
// VC_REGIONAL_FEEDS_V33: CERT-In / JVN / JPCERT/CC as normal rows of "Sources in this snapshot"
function vcRegionalRows(r) {
  if (!r || !Array.isArray(r.sources)) return [];
  const CHECK = { 'CERT-In': 'TLS + advisory page parsing', JVN: 'TLS + RDF/XML parsing', 'JPCERT/CC': 'TLS + RSS parsing' };
  return r.sources.filter((x) => x.enabled !== false).map((x) => {
    const years = Object.keys(x.years || {}).sort().map((y) => `${y}: ${x.years[y]}`).join(', ');
    const err = x.state === 'warn' && (x.lastError || (x.failingYears || []).length)
      ? ` <span class="tag warn" title="${e(x.lastError || '')}">last update failed${(x.failingYears || []).length ? ` (${e(x.failingYears.join(', '))})` : ''}</span>` : '';
    return [e(x.source), `<span title="${e(years)}">${x.records === null || x.records === undefined ? '—' : e(x.records)}</span>`, `${e(CHECK[x.source] || 'TLS')}${err}`, e(fmtDate(x.checkedAt))];
  });
}
const vcRowName = (row) => String(row[0] || '').replace(/<[^>]+>/g, '');
function vcRegionalFields(c) {
  if (!c) return '';
  const y = c.historyUnit !== 'months';
  return `<fieldset class="wide vc-regional"><legend class="small muted">Regional advisories - updated every day together with the feeds above</legend>
    ${['CERT-In', 'JVN', 'JPCERT/CC'].map((s) => `<label class="row"><input type="checkbox" name="regional" value="${e(s)}"${c.enabled[s] ? ' checked' : ''}> ${e(s)} <span class="small muted">${s === 'CERT-In' ? '(India)' : '(Japan)'}</span></label>`).join('')}
    <label class="f">Regional history to download<span class="row"><input type="number" name="regionalHistory" min="1" max="${y ? c.maxYears : c.maxMonths}" value="${e(c.historyValue)}" required><select name="regionalUnit"><option value="years"${y ? ' selected' : ''}>years</option><option value="months"${y ? '' : ' selected'}>months</option></select></span></label>
    <p class="small muted">Now: ${e(c.historyValue)} ${y ? 'year(s)' : 'month(s)'} = from ${e(c.fromYear)} to today. 1 year = this year only; 3 years = this year and the 2 before. The sources publish per calendar year, so whole years are downloaded. Years already downloaded are kept; new earlier years are fetched on the next update.</p></fieldset>`;
}
function vcRegionalCollect(x) {
  const unit = x.regionalUnit?.value === 'months' ? 'months' : 'years';
  const n = Math.round(Number(x.regionalHistory?.value) || 1);
  const on = new Set($$('input[name=regional]:checked', x).map((c) => c.value));
  return { historyValue: Math.min(unit === 'years' ? 20 : 240, Math.max(1, n)), historyUnit: unit, enabled: { 'CERT-In': on.has('CERT-In'), JVN: on.has('JVN'), 'JPCERT/CC': on.has('JPCERT/CC') } };
}
async function pageFeeds() {
  setTitle('Vulnerability feeds', 'Data', '');
  await globalBanner(); banner('');
  const d = await api('/api/feeds'); const vcRegional = await api('/api/feeds/regional').catch(() => null); // VC_REGIONAL_VIEW_V31
  const st = d.status, air = d.privacyMode === 'airgapped';
  const lastRun = d.runs[0];
  content.innerHTML = `
    <div class="banner ${air ? 'info' : 'info'}" style="margin:0 0 16px">${air ? '<b>Air-gapped mode.</b> This computer makes no outbound connections. Import a verified bundle exported from a connected copy of this app.'
      : '<b>Online feed mode.</b> This computer downloads complete public datasets from 5 approved publishers. No server names, IPs, software lists or results are ever sent - see the outbound log below.'}</div>
    <div class="grid g2">
      ${card('Current snapshot', st.ready ? `<dl class="kv"><dt>Status</dt><dd><span class="tag ${st.stale ? 'warn' : 'ok'}">${st.stale ? 'Stale' : 'Current'}</span> published ${e(fmtDate(st.manifest.publishedAt))} (${e(ago(st.manifest.publishedAt))})</dd>
        <dt>Origin</dt><dd>${e(st.manifest.origin)}${st.manifest.origin === 'bundle-import' ? (st.manifest.signed ? ' <span class="tag ok">signature verified</span>' : ' <span class="tag warn">unsigned bundle</span>') : ''}</dd>
        <dt>File</dt><dd class="mono">${e(st.manifest.file)}</dd><dt>SHA-256</dt><dd class="mono small">${e(st.manifest.sha256 || '')}</dd></dl>` : `<p>${e(st.message)}</p>`,
        `<button id="rv-all" data-feature="scan" type="button"${st.ready ? '' : ' disabled'}>Re-verify all assets</button>` + (air ? '' : `<button class="primary" id="upd" type="button"${d.running ? ' disabled' : ''}>${d.running ? 'Updating…' : 'Update now'}</button>${d.running ? '<button class="danger" id="cancel" type="button">Cancel</button>' : ''}`))}
      ${card('Update settings', `<dl class="kv"><dt>Automatic update</dt><dd>${air ? 'off (air-gapped)' : d.config.autoUpdate ? `daily at ${e(d.config.updateTime)}` : 'off'}</dd><dt>NVD years</dt><dd>${e(d.config.startYear)} - now (SHA-256 verified)</dd>
        <dt>Microsoft bulletins</dt><dd>last ${e(d.config.msrcMonths)} months</dd><dt>OSV ecosystems</dt><dd>${e(d.config.osvEcosystems.join(', '))}</dd><dt>CVE List</dt><dd>${d.config.cveListEnabled === false ? 'disabled' : 'enabled (CVEProject/cvelistV5 daily release)'}</dd><dt>Safety check</dt><dd>reject if a source shrinks by more than ${e(d.config.maxDropPercent)}%</dd><dt>After each update</dt><dd>${d.config.reverifyAfterUpdate ? '<span class="tag ok">all assets re-checked automatically</span>' : '<span class="tag">no automatic re-check</span>'}</dd></dl><p><a href="/settings">Change in Settings</a></p>`)}
    </div>
    ${st.ready ? card('Sources in this snapshot', table(['Source', 'Records', 'Integrity check', 'Checked'], [...st.sources.filter((x) => x.source !== 'VERIFY').map((x) => [e(x.source), e(x.count ?? ''), e(x.integrity || ''), e(fmtDate(x.checkedAt))]), ...vcRegionalRows(vcRegional)].sort((a, b) => vcRowName(a).localeCompare(vcRowName(b)))))
      + card('Verification results', table(['Check', 'Result', 'Detail'], ((st.sources.find((x) => x.source === 'VERIFY') || {}).checks || st.manifest.verification || []).map((c) => [e(c.name), `<span class="tag ${c.level === 'pass' ? 'ok' : c.level === 'warn' ? 'warn' : 'fail'}">${e(c.level)}</span>`, e(c.detail)]), 'No verification data (snapshot imported from an older bundle).'))
      + `<details class="card"><summary>NVD yearly files (${st.nvdYears.length})</summary>${table(['Year', 'Records', 'SHA-256'], st.nvdYears.map((y) => [e(y.year), e(y.count ?? ''), `<span class="mono small">${e(y.sha256 || '')}</span>`]))}</details>` : ''}
    ${card(lastRun ? `Last run: ${lastRun.kind} - ${lastRun.status}` : 'Update log', '<div id="flog" class="log">No runs yet.</div>')}
    ${card('Run history', table(['Started', 'Kind', 'Status', 'Message', 'Snapshot'], d.runs.map((r) => [e(fmtDate(r.started_at)), e(r.kind), statusTag(r.status === 'ok' ? 'ok' : r.status), e(r.message || ''), `<span class="mono small">${e(r.snapshot || '')}</span>`])))}
    <div class="grid g2">
      ${card('Export bundle (for an air-gapped computer)', `<p class="small muted">Copies the verified snapshot and a manifest to a folder (e.g. a USB drive). ${d.bundleSigning ? 'The manifest is signed with your bundle key.' : 'Set a bundle signing key in Settings to sign it.'}</p>
        <form id="exp" class="row"><input name="folder" placeholder="E:\\FeedTransfer" style="flex:1" required><button type="submit"${st.ready ? '' : ' disabled'}>Export</button></form>`)}
      ${card('Import bundle', `<p class="small muted">Select the <span class="mono">*.manifest.json</span> path. The SHA-256 is verified${d.bundleSigning ? ' and the signature must match your bundle key' : ''}; a bad file is rejected and the current snapshot stays active.</p>
        <form id="imp" class="row"><input name="manifestPath" placeholder="E:\\FeedTransfer\\vc-feeds-....manifest.json" style="flex:1" required><button type="submit">Import</button></form>`)}
    </div>
    ${card('Outbound requests made by this app', '<p class="small muted">Every connection the feed updater made. Scans never connect to the internet.</p><div id="outb"></div>')}`;
  const loadOutbound = async () => {
    const o = await api('/api/feeds/outbound');
    $('#outb').innerHTML = table(['Time', 'Host', 'Path', 'Status', 'Bytes'], o.slice(0, 100).map((x) => [e(fmtDate(x.ts)), e(x.host), `<span class="mono small">${e(x.path)}</span>`, e(x.status), e(x.bytes ?? '')]), 'No outbound requests recorded.');
  };
  await loadOutbound();
  let after = 0;
  const runId = lastRun?.id;
  const loadLog = async () => {
    if (!runId) return false;
    const l = await api(`/api/feeds/runs/${runId}/logs?after=${after}`);
    if (l.length) {
      const el = $('#flog');
      if (!after) el.textContent = '';
      el.textContent += l.map((x) => `${new Date(x.ts).toLocaleTimeString()}  ${x.message}`).join('\n') + '\n';
      el.scrollTop = el.scrollHeight;
      after = l[l.length - 1].id;
    }
    return true;
  };
  await loadLog();
  if (d.running) { const t = poll(async () => { await loadLog(); const s = await api('/api/feeds'); if (!s.running) { clearInterval(t); setTimeout(() => location.reload(), 800); } }, 2000); }
  $('#upd')?.addEventListener('click', busy($('#upd'), async () => {
    let force = false;
    if (lastRun && lastRun.status === 'failed' && /record count/i.test(lastRun.message || '')) force = confirm('The last update failed the record-count safety check. Force accept this time?');
    await api('/api/feeds/update', { method: 'POST', body: { force } });
    toast('Feed update started. The first download can take a long time.'); setTimeout(() => location.reload(), 800);
  }));
  $('#rv-all')?.addEventListener('click', busy($('#rv-all'), async () => { const r = await api('/api/reverify', { method: 'POST', body: { all: true } }); location.href = `/scans/${r.jobId}`; }));
  $('#cancel')?.addEventListener('click', busy($('#cancel'), async () => { await api('/api/feeds/cancel', { method: 'POST' }); setTimeout(() => location.reload(), 800); }));
  $('#exp').addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    const r = await api('/api/feeds/export', { method: 'POST', body: Object.fromEntries(new FormData(ev.target)) });
    showDialog(`<h2>Bundle exported</h2><dl class="kv"><dt>Manifest</dt><dd class="mono">${e(r.manifestPath)}</dd><dt>Database</dt><dd class="mono">${e(r.databasePath)}</dd><dt>SHA-256</dt><dd class="mono small">${e(r.sha256)}</dd><dt>Signed</dt><dd>${r.signed ? 'yes' : 'no'}</dd></dl><p>Copy BOTH files to the other computer and import the manifest there.</p>`);
  }));
  $('#imp').addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    const r = await api('/api/feeds/import', { method: 'POST', body: Object.fromEntries(new FormData(ev.target)) });
    toast(`Imported ${r.manifest.file} (${r.signed ? 'signature verified' : 'unsigned, SHA-256 verified'})${r.reverifyJobId ? ' - re-verifying all assets' : ''}`); setTimeout(() => (location.href = r.reverifyJobId ? `/scans/${r.reverifyJobId}` : '/feeds'), 1200);
  }));
}

// ---------- Schedules ----------
async function pageSchedules() {
  setTitle('Schedules', 'Automation');
  await globalBanner();
  const [list, assets] = await Promise.all([api('/api/schedules'), api('/api/assets')]);
  const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const name = (id) => assets.find((a) => a.id === id)?.name || id;
  content.innerHTML = `<p class="muted">Schedules run inside this app while it is running (use the autostart installer so it runs after reboots). Feed updates are scheduled in Settings.</p>`
    + card('Scan schedules', table(['Name', 'When', 'Assets', 'Enabled', 'Last run', ''], list.map((s) => [e(s.name), s.frequency === 'weekly' ? `${days[s.weekday]} ${e(s.time)}` : `Daily ${e(s.time)}`,
      s.assetIds === 'all' ? 'All assets' : e(s.assetIds.map(name).join(', ')), s.enabled ? '<span class="tag ok">yes</span>' : '<span class="tag">no</span>', e(s.last_slot || '—'),
      `<button class="link" data-edit="${e(s.id)}" type="button">Edit</button> <button class="link danger" data-del="${e(s.id)}" type="button">Delete</button>`]), 'No schedules.'))
    + card('Add / edit schedule', `<form id="sf" class="form"><input type="hidden" name="id">
      <label class="f">Name<input name="name" required placeholder="Nightly production"></label>
      <label class="f">Frequency<select name="frequency"><option value="daily">Daily</option><option value="weekly">Weekly</option></select></label>
      <label class="f">Time (this computer's clock)<input name="time" type="time" required value="01:30"></label>
      <label class="f">Weekday (weekly)<select name="weekday">${days.map((d, i) => `<option value="${i}">${d}</option>`).join('')}</select></label>
      <label class="f row"><input type="checkbox" name="enabled" checked> Enabled</label>
      <label class="f row"><input type="checkbox" name="all" checked> All assets (including ones added later)</label>
      <fieldset class="wide" id="pick" disabled style="border:1px solid var(--line);border-radius:8px"><legend class="small muted">Or pick assets</legend>${assets.map((a) => `<label class="row small"><input type="checkbox" name="asset" value="${e(a.id)}"> ${e(a.name)}</label>`).join('') || '<span class="muted">No assets</span>'}</fieldset>
      <div class="wide"><button class="primary" type="submit">Save schedule</button></div></form>`);
  const f = $('#sf');
  f.all.addEventListener('change', () => { $('#pick').disabled = f.all.checked; });
  f.addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    const b = { id: f.id.value || undefined, name: f.name.value, frequency: f.frequency.value, time: f.time.value, weekday: Number(f.weekday.value), enabled: f.enabled.checked,
      assetIds: f.all.checked ? 'all' : $$('input[name=asset]:checked', f).map((x) => x.value) };
    await api('/api/schedules', { method: 'POST', body: b }); location.reload();
  }));
  content.addEventListener('click', busy(null, async (ev) => {
    if (ev.target.dataset.del) { if (confirm('Delete schedule?')) { await api(`/api/schedules/${ev.target.dataset.del}`, { method: 'DELETE' }); location.reload(); } }
    if (ev.target.dataset.edit) {
      const s = list.find((x) => x.id === ev.target.dataset.edit);
      f.id.value = s.id; f.name.value = s.name; f.frequency.value = s.frequency; f.time.value = s.time; f.weekday.value = s.weekday ?? 0; f.enabled.checked = s.enabled;
      f.all.checked = s.assetIds === 'all'; $('#pick').disabled = f.all.checked;
      $$('input[name=asset]', f).forEach((x) => { x.checked = s.assetIds !== 'all' && s.assetIds.includes(x.value); });
      f.scrollIntoView({ behavior: 'smooth' });
    }
  }));
}

// ---------- Reports ----------
async function pageReports() {
  setTitle('Reports', 'Assess');
  await globalBanner();
  const assets = await api('/api/assets');
  content.innerHTML = card('All assets', `<p class="small muted">CSV of every finding from each asset's latest successful scan, plus failed/review configuration checks, review status and notes. Contains internal details - share according to policy.</p><button class="primary" id="all" type="button">Download CSV (all assets)</button>`)
    + card('Per asset', table(['Asset', 'Last scan', 'Findings', ''], assets.map((a) => [e(a.name), e(ago(a.last?.startedAt)), a.last?.summary?.total ?? '—',
      `<button type="button" data-csv="${e(a.id)}" data-name="${e(a.name)}">CSV</button> <button type="button" data-rep="${e(a.id)}"${a.last?.summary ? '' : ' disabled'}>Printable report</button>`]), 'No assets.'))
    + card('Prometheus / Grafana', `<p>Metrics endpoint: <span class="mono">${e(location.origin)}/metrics</span> (needs the API token header if a token is set). Metric names match the previous version: <span class="mono">vulnscan_findings</span>, <span class="mono">vulnscan_exploited_findings</span>, <span class="mono">vulnscan_last_scan_success</span>, <span class="mono">vulnscan_last_scan_timestamp_seconds</span>, plus <span class="mono">vulnscan_feed_snapshot_timestamp_seconds</span>.</p>`);
  $('#all').addEventListener('click', busy($('#all'), () => download('/api/reports/findings.csv', 'vulnerability-findings.csv')));
  content.addEventListener('click', busy(null, async (ev) => {
    if (ev.target.dataset.csv) await download(`/api/reports/findings.csv?asset=${encodeURIComponent(ev.target.dataset.csv)}`, `${ev.target.dataset.name}-findings.csv`);
    if (ev.target.dataset.rep) await openReport(ev.target.dataset.rep);
  }));
}

// ---------- Settings ----------
async function pageSettings() {
  setTitle('Settings', 'System', '<button id="restart" type="button" data-feature="settings">Restart app</button><button class="danger" id="stop" type="button" data-feature="settings">Stop app</button>');
  const tokenCard = card('API token for this browser', `${params.get('needToken') ? '<div class="banner warn" style="margin:0 0 10px">This app requires an API token.</div>' : ''}<form id="tok" class="row"><input type="password" id="tokv" autocomplete="off" placeholder="Token" style="flex:1"><button type="submit">Use token</button></form><p class="small muted">Stored only for this browser tab session.</p>`);
  let d;
  try { d = await api('/api/settings'); } catch (err) { content.innerHTML = tokenCard; bindToken(); return; }
  const s = d.settings, f = s.feeds; const rcfg = await api('/api/feeds/regional-config').catch(() => null); // VC_REGIONAL_FEEDS_V33
  content.innerHTML = `<form id="set">
    ${card('Privacy mode', `<label class="row"><input type="radio" name="privacyMode" value="online-feeds"${s.privacyMode === 'online-feeds' ? ' checked' : ''}> <span><b>Online feeds</b> - this computer downloads complete public vulnerability datasets. Nothing about your servers is sent.</span></label>
      <label class="row" style="margin-top:6px"><input type="radio" name="privacyMode" value="airgapped"${s.privacyMode === 'airgapped' ? ' checked' : ''}> <span><b>Air-gapped</b> - no outbound connections at all. Feeds are imported as a verified bundle from another computer.</span></label>`)}
    ${card('Vulnerability feeds', `<div class="form">
      <label class="f row"><input type="checkbox" name="autoUpdate"${f.autoUpdate ? ' checked' : ''}> Update automatically every day</label>
      <label class="f">Daily update time<input type="time" name="updateTime" value="${e(f.updateTime)}"></label>
      <label class="f row wide"><input type="checkbox" name="cveListEnabled"${f.cveListEnabled === false ? '' : ' checked'}> Download the CVE List (publisher-supplied affected versions for products without NVD names). Large download; only fetched when a new daily release exists.</label>
      <label class="f row wide"><input type="checkbox" name="reverifyAfterUpdate"${f.reverifyAfterUpdate ? ' checked' : ''}> After every update, automatically re-check all assets against the new data (uses stored inventory, no server connection)</label>
      <label class="f">NVD start year<input type="number" name="startYear" min="2002" value="${e(f.startYear)}"></label>
      <label class="f">Microsoft bulletin months<input type="number" name="msrcMonths" min="1" max="240" value="${e(f.msrcMonths)}"></label>${vcRegionalFields(rcfg)}
      <label class="f">Warn when data older than (days)<input type="number" name="staleDays" min="1" max="60" value="${e(f.staleDays)}"></label>
      <label class="f">Reject update if a source shrinks by more than (%)<input type="number" name="maxDropPercent" min="1" max="90" value="${e(f.maxDropPercent)}"></label>
      <fieldset class="wide" style="border:1px solid var(--line);border-radius:8px"><legend class="small muted">OSV package ecosystems</legend>${['npm', 'Ubuntu', 'Debian', 'PyPI', 'NuGet', 'Go', 'crates.io'].map((x) => `<label class="row"><input type="checkbox" name="osv" value="${x}"${f.osvEcosystems.includes(x) ? ' checked' : ''}> ${x}</label>`).join('')}</fieldset>
      <label class="f wide">HTTPS proxy (optional, no credentials)<input name="proxy" value="${e(f.proxy)}" placeholder="http://proxy.company.local:8080">${d.proxySupported ? '' : '<span class="small" style="color:var(--warn)">Proxy support needs Node.js 24.5 or later.</span>'}</label></div>`)}
    ${card('Scanning', `<div class="form"><label class="f">Assets scanned in parallel<input type="number" name="concurrency" min="1" max="8" value="${e(s.scan.concurrency)}"></label>
      <label class="f">Timeout per asset (minutes)<input type="number" name="timeoutMinutes" min="2" max="240" value="${e(s.scan.timeoutMinutes)}"></label></div>`)}
    ${card('Access & security', `<div class="form"><label class="f">Listen address (127.0.0.1 = this computer only)<input name="host" value="${e(s.host)}"></label>
      <label class="f">Port<input type="number" name="port" min="1024" max="65535" value="${e(s.port)}"></label>
      <label class="f">API token (required if not 127.0.0.1; min 16 chars)<input type="password" name="apiToken" value="${e(s.apiToken)}" autocomplete="new-password"></label>
      <label class="f">Feed bundle signing key (min 16 chars, same on both computers)<input type="password" name="bundleKey" value="${e(s.bundleKey)}" autocomplete="new-password"></label></div>
      <p class="small muted">Changing address or port needs a restart. Data folder: <span class="mono">${e(d.dataDir)}</span> - Node.js ${e(d.node)} - version ${e(d.version)}</p>`)}
    <div class="row" style="margin-bottom:16px"><button class="primary" type="submit">Save settings</button></div></form>
    ${tokenCard}
    ${card('Audit log', '<div id="audit"></div>')}`;
  bindToken();
  $('#set').addEventListener('submit', busy(null, async (ev) => {
    ev.preventDefault();
    const x = ev.target;
    const body = { privacyMode: x.privacyMode.value, host: x.host.value.trim(), port: Number(x.port.value), apiToken: x.apiToken.value, bundleKey: x.bundleKey.value,
      feeds: { autoUpdate: x.autoUpdate.checked, cveListEnabled: x.cveListEnabled.checked, reverifyAfterUpdate: x.reverifyAfterUpdate.checked, updateTime: x.updateTime.value, startYear: Number(x.startYear.value), msrcMonths: Number(x.msrcMonths.value), staleDays: Number(x.staleDays.value),
        maxDropPercent: Number(x.maxDropPercent.value), osvEcosystems: $$('input[name=osv]:checked', x).map((c) => c.value), proxy: x.proxy.value.trim() },
      scan: { concurrency: Number(x.concurrency.value), timeoutMinutes: Number(x.timeoutMinutes.value) } };
    const r = await api('/api/settings', { method: 'PUT', body }); const rr = rcfg ? await api('/api/feeds/regional-config', { method: 'PUT', body: vcRegionalCollect(x) }) : null; if (rr && rr.restartRequired) toast('Regional history saved - restart the app (Settings > Restart app) to apply it.');
    if (body.apiToken && body.apiToken !== '********') { token = body.apiToken; sessionStorage.setItem('vc-token', token); }
    toast(r.restartRequired ? 'Saved. Restart the app to apply the new address/port.' : 'Settings saved');
  }));
  $('#restart').addEventListener('click', busy($('#restart'), async () => {
    if (!confirm('Restart the app? Running scans will be interrupted.')) return;
    await api('/api/system/restart', { method: 'POST' });
    toast('Restarting…');
    setTimeout(() => location.reload(), 4000);
  }));
  $('#stop').addEventListener('click', busy($('#stop'), async () => {
    if (!confirm('Stop the app? Double-click START-Scanner.cmd to start it again.')) return;
    await api('/api/system/stop', { method: 'POST' });
    content.innerHTML = card('', '<div class="empty">The app has been stopped. Double-click <b>START-Scanner.cmd</b> to start it again.</div>');
  }));
  const au = await api('/api/audit');
  $('#audit').innerHTML = table(['Time', 'Action', 'Detail'], au.slice(0, 100).map((a) => [e(fmtDate(a.ts)), e(a.action), `<span class="small">${e(a.detail)}</span>`]));
}
function bindToken() {
  $('#tok')?.addEventListener('submit', (ev) => { ev.preventDefault(); token = $('#tokv').value; sessionStorage.setItem('vc-token', token); location.href = '/settings'; });
}

// ---------- Help ----------
async function pageHelp() {
  setTitle('Help & privacy', 'System');
  await globalBanner();
  content.innerHTML = card('First-time setup (no commands needed)', `<ol>
      <li><b>Vulnerability feeds</b> &rarr; <b>Update now</b>. The first download is large and can take a long time; later updates only fetch what changed.</li>
      <li><b>Assets</b> &rarr; add your servers (use the Windows <b>hostname</b>, not the IP, so Kerberos works).</li>
      <li>Open the asset &rarr; <b>Connection &amp; credential</b> &rarr; <b>Test connection</b>.</li>
      <li><b>Scan now</b>. Watch progress on <b>Scan jobs</b> - logs are saved, so refreshing or restarting is safe.</li>
      <li>Work through the <b>Remediation plan</b>; mark findings in <b>Findings</b> (e.g. False positive, Accepted risk).</li>
      <li>Every day the app downloads the newest data and <b>re-checks all assets automatically</b> using their last collected inventory - new CVEs and newly exploited ones appear without rescanning. A weekly <b>full scan</b> (Schedules) refreshes what is installed.</li>
      <li><b>Schedules</b> &rarr; add a weekly full scan. Run <b>INSTALL-Autostart.cmd</b> once so the app starts with Windows.</li></ol>`)
    + card('What leaves this computer', `<table><tbody>
      <tr><td><b>Scans</b></td><td>Nothing goes to the internet. Matching runs in a separate process with all network functions disabled. Collection talks only to the target server (WinRM 5985/5986 or SSH 22).</td></tr>
      <tr><td><b>Feed updates (online mode)</b></td><td>Generic downloads of complete public datasets from nvd.nist.gov, api.msrc.microsoft.com, www.cisa.gov, epss.empiricalsecurity.com and storage.googleapis.com (OSV), and the CVE List releases on github.com. No server names, IPs, software lists, CVE lists or results are included. The publishers can see that this computer's public IP downloaded public files. Every request is listed on the Feeds page.</td></tr>
      <tr><td><b>Air-gapped mode</b></td><td>No outbound connections at all. Feed bundles are verified by SHA-256 and optionally an HMAC signature.</td></tr></tbody></table>`)
    + card('How to read results', `<ul><li><b>Confidence High</b>: exact build/version comparison (e.g. Windows build below Microsoft's fixed build, version inside a bounded range).</li>
      <li><b>Medium</b>: NVD range without a lower bound, or an unverified platform condition.</li>
      <li><b>Low (P5 - verify)</b>: likely not applicable, e.g. an open-ended range that belongs to a different major branch. Check the vendor advisory before acting.</li>
      <li><b>Configuration REVIEW</b> means the app could not decide (OS default, third-party antivirus) - not a failure.</li>
      <li>Windows findings usually collapse into one action: install the latest cumulative update.</li></ul>`)
    + card('Limits', `<ul><li>Version/configuration matching only - no exploit testing, no automatic patching.</li><li>Third-party Windows software is checked only when it has a product mapping (see each asset's Coverage tab).</li>
      <li>SQL Server, Exchange and Office patch levels are not evaluated yet. Linux packages: Debian/Ubuntu only. npm needs lockfile v2/v3.</li><li>Keep running your periodic VAPT; this tool complements it.</li></ul>`);
}

// ---------- router ----------
const pages = { admin: () => (typeof window.__vcAdminPage === 'function' ? window.__vcAdminPage() : Promise.resolve()), /* VC_ADMIN_V30 */ dashboard: pageDashboard, assets: pageAssets, scans: pageScans, findings: pageFindings, remediation: pageRemediation, feeds: pageFeeds, schedules: pageSchedules, reports: pageReports, settings: pageSettings, help: pageHelp, 'security-alerts': () => window.__vcV51Page('alerts'), applications: () => window.__vcV51Page('apps'), executables: () => window.__vcV51Page('files'), requests: () => window.__vcV51Page('requests') }; /* VC_V51 */
// VC_ADMIN_V30: a page an administrator switched off shows a short note instead (the server also blocks its data)
const VC_PAGE_FEATURE = { scans: 'scanJobs', findings: 'findings', remediation: 'remediation', reports: 'reports', feeds: 'feeds', schedules: 'schedules', 'security-alerts': 'securityAlerts', applications: 'applications', executables: 'executables' }; /* VC_V51 */
async function vcRoute() {
  let me = null;
  try { me = await (window.__vcMe || Promise.resolve(null)); } catch { me = null; }
  const f = VC_PAGE_FEATURE[page];
  if (me && me.role !== 'admin' && f && me.features && me.features[f] === false) {
    setTitle('Not available', 'VAPT Console');
    content.innerHTML = card('', '<div class="empty"><b>This page has been turned off by the administrator.</b><br><span class="small muted">Ask an administrator if you need it.</span></div>');
    return;
  }
  return (pages[page] || pageDashboard)();
}
vcRoute().catch((err) => {
  content.innerHTML = card('', `<div class="empty">Could not load this page: ${e(err.message)}</div>`);
});
window.addEventListener('pagehide', () => timers.forEach(clearInterval));
})();

/* VC_FAST_LINK_V2 - "Fast view" button in the page header, next to the page actions. Styles are in theme.css
   (the page's security policy blocks inline styles, which made the old floating button an unstyled, full-height link). */
(() => {
  const CFG = Object.assign({"port":8790,"url":"","token":"Fast-view-go"}, (window.__VC_CONFIG && window.__VC_CONFIG.fastView) || {}); /* VC_SPLIT_V42 */
  if (window.__vcFastLink) return;
  window.__vcFastLink = true;
  const base = () => (CFG.url ? CFG.url.replace(/\/+$/, '') : `http://${location.hostname}:${CFG.port}`);
  const TABS = ['overview', 'remediation', 'findings', 'configuration', 'inventory', 'coverage'];
  function target() {
    const parts = (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").split('/').filter(Boolean).map(decodeURIComponent);
    const q = new URLSearchParams(location.search);
    let hash = '#/';
    if (parts[0] === 'assets' && parts[1]) {
      const t = [parts[2], q.get('tab'), (location.hash || '').replace(/^#\/?/, '')].map((x) => String(x || '').toLowerCase()).find((x) => TABS.includes(x)) || 'overview';
      hash = `#/asset/${encodeURIComponent(parts[1])}/${t}`;
    } else if (parts[0] === 'assets') hash = '#/assets';
    else if (parts[0] === 'scans' && parts[1]) hash = `#/jobs/${encodeURIComponent(parts[1])}`;
    else if (parts[0] === 'scans' || parts[0] === 'jobs') hash = '#/jobs';
    else if (parts[0] === 'findings') hash = '#/findings';
    return `${base()}/${CFG.token ? `?token=${encodeURIComponent(CFG.token)}` : ''}${hash}`;
  }
  const add = () => {
    document.querySelectorAll('#vc-fast-btn').forEach((x) => x.remove());
    const top = document.querySelector('header.top');
    if (!top) return;
    const a = document.createElement('a');
    a.id = 'vc-fast-btn';
    a.className = 'fast-view-btn';
    a.dataset.feature = 'fastView'; // VC_ADMIN_V30
    a.target = '_blank';
    a.rel = 'noopener';
    a.title = 'Open this page in the VC Fast viewer (read-only, much faster). Scanning and editing stay here.';
    a.textContent = 'Fast view';
    a.href = target();
    const upd = () => { a.href = target(); };
    for (const ev of ['mouseenter', 'focus', 'mousedown', 'click']) a.addEventListener(ev, upd);
    top.appendChild(a);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', add); else add();
})();
/* /VC_FAST_LINK_V2 */
