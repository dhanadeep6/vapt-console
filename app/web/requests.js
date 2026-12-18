/* VC VAPT update 51 - deep scans and security testing inside the console (VC_V51_CONSOLE).
   Uses the console's own look (card, kpis, tbl, tag, sev, tabs, #dlg) - table-tools.js adds search, filters, sorting,
   paging and Export CSV to every list. Data comes from the deep-scan engine through the console (/api/v50/*).
   1. Pages: Security alerts, Applications & URLs, Files & executables, Requests & approvals (app.js router calls
      window.__vcV51Page).
   2. Asset page tabs: Files, Apps & URLs, Alerts (+ deep scan runs and executable changes).
   3. Scan buttons (Scan all, Scan selected, Scan now) ask: Standard scan or Full-length scan.
   4. Dashboard "Security testing" card, Admin page approval cards, Schedules page "Daily full-length scan" card,
      pending count on "Requests & approvals".
   Loaded before app.js. No inline styles or scripts (page CSP). */
(() => {
  'use strict';
  if (window.__vcV51) return;
  window.__vcV51 = true;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const num = (n) => (n === null || n === undefined || n === '' ? '\u2014' : Number(n).toLocaleString());
  const fmt = (s) => { if (!s) return '\u2014'; const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString(); };
  const ago = (s) => {
    if (!s) return 'never';
    const m = Math.round((Date.now() - Date.parse(s)) / 60000);
    if (!Number.isFinite(m)) return String(s);
    return m < 1 ? 'just now' : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} d ago`;
  };
  const path = (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/dashboard';
  const parts = path.split('/').filter(Boolean);
  const page = parts[0] || 'dashboard';
  const params = new URLSearchParams(location.search);
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  const loginUrl = () => (typeof window.__vcLoginUrl === 'function' ? window.__vcLoginUrl('expired') : '/login');

  async function api(url, body) {
    // VC_V531_SCOPE: on a page opened for one dashboard (?board=), deep-scan numbers and lists are for that dashboard
    const brd = params.get('board');
    if (brd && body === undefined && url.startsWith('/api/v50/') && !/[?&]board=/.test(url)) url += `${url.includes('?') ? '&' : '?'}board=${encodeURIComponent(brd)}`;
    const r = await fetch(url, {
      method: body !== undefined ? 'POST' : 'GET', credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'x-api-token': token() },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) { location.href = loginUrl(); throw new Error('Sign in first'); }
    if (!r.ok) throw Object.assign(new Error(j.error || `HTTP ${r.status}`), { status: r.status, engineDown: !!j.engineDown });
    return j;
  }
  const getMe = async () => { try { return await window.__vcMe; } catch { return null; } };
  const toast = (m) => { const t = $('#toast'); if (!t) return; const d = document.createElement('div'); d.textContent = m; t.appendChild(d); setTimeout(() => d.remove(), 7000); };
  const card = (title, body, extra = '', attrs = '') => `<section class="card"${attrs}>${title ? `<div class="row between"><h2>${esc(title)}</h2><div class="row">${extra}</div></div>` : ''}${body}</section>`;
  const table = (heads, rows, empty = 'Nothing here yet.') => `<div class="tbl"><table><thead><tr>${heads.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.length
    ? rows.map((r) => `<tr>${r.map((c) => `<td>${c ?? ''}</td>`).join('')}</tr>`).join('') : `<tr><td colspan="${heads.length}" class="empty">${esc(empty)}</td></tr>`}</tbody></table></div>`;
  const kpi = (label, value, cls = '', href = '') => (href ? `<a class="kpi ${cls}" href="${esc(href)}"><b>${esc(value)}</b><span>${esc(label)}</span></a>` : `<div class="kpi ${cls}"><b>${esc(value)}</b><span>${esc(label)}</span></div>`);
  const sev = (s) => `<span class="sev ${esc(s || 'Unknown')}">${esc(s || 'Unknown')}</span>`;
  const L = {
    pending_admin: 'Waiting for approval', approved: 'Approved', rejected: 'Rejected', running: 'Running', done: 'Done', partial: 'Done (partial)', failed: 'Failed', cancelled: 'Cancelled',
    pending: 'Waiting for approval', open: 'Open', under_review: 'Under investigation', false_positive: 'False positive', risk_accepted: 'Accepted risk',
    awaiting_verification: 'Fixed - awaiting rescan', verified_resolved: 'Verified resolved', not_seen: 'Not seen in last scan', queued: 'Queued', ok: 'OK', error: 'Error', skipped: 'Skipped',
    remediated: 'Fixed - verify by rescan', investigate: 'Investigate', standard: 'Standard', full: 'Full-length', manual: 'Manual', daily: 'Daily',
  };
  const label = (k) => esc(L[k] || k || '\u2014');
  const TAG = { open: 'fail', under_review: 'warn', awaiting_verification: 'info', verified_resolved: 'ok', risk_accepted: 'warn', pending_admin: 'warn', pending: 'warn',
    approved: 'ok', rejected: 'fail', running: 'info', done: 'ok', partial: 'warn', failed: 'fail', ok: 'ok', error: 'fail', queued: 'info' };
  const stTag = (k) => `<span class="tag ${TAG[k] || ''}">${label(k)}</span>`;
  function setTitle(t, crumb, actions = '') { $('#title').textContent = t; $('#crumb').textContent = crumb; $('#top-actions').innerHTML = actions; document.title = `${t} | VAPT Console`; }
  const content = () => $('#content');
  const engineMsg = (e) => /Deep scan is disabled/i.test(e.message) ? '<div class="banner"><b>Deep scan is disabled</b><p>The optional local engine is unavailable. Standard inventory scans remain available from Assets.</p><a class="btn" href="/assets">Open assets</a></div>' : `<div class="banner ${e.engineDown ? 'warn' : 'err'}">${esc(e.message)}</div>`;

  let assetsP = null;
  const consoleAssets = () => (assetsP || (assetsP = api('/api/assets').then((l) => l.map((a) => ({ id: a.id, name: a.name, host: a.host, os: a.os }))).catch(() => [])));
  const assetOpts = (list, cur, all = 'All servers') => `<option value="">${esc(all)}</option>${list.map((a) => `<option value="${esc(a.id)}"${a.id === cur ? ' selected' : ''}>${esc(a.name)}</option>`).join('')}`;
  const assetLink = (id, name, tab) => `<a href="/assets/${esc(id)}${tab ? `?tab=${esc(tab)}` : ''}">${esc(name || id)}</a>`;
  const SIGN = { Valid: ['Valid', 'ok'], NotSigned: ['Not signed', ''], HashMismatch: ['Hash mismatch', 'fail'], NotTrusted: ['Not trusted', 'fail'], UnknownError: ['Unknown error', 'warn'], Error: ['Could not check', 'warn'] };
  const signTag = (s) => { if (!s) return '\u2014'; const [l, c] = SIGN[s] || [s, 'warn']; return `<span class="tag ${c}">${esc(l)}</span>`; };
  const EVK = { path: 'Path', why: 'Why it matters', signature: 'Signature', signer: 'Signer', version: 'Version', product: 'Product', company: 'Company', process: 'Process', port: 'Port',
    address: 'Address', url: 'URL', title: 'Page title', brand: 'Brand mentioned', host: 'Host', expired: 'Expired on', expires: 'Expires on', subject: 'Certificate', negotiated: 'Negotiated' };
  function evidence(ev) {
    if (!ev || typeof ev !== 'object') return '';
    const rows = Object.entries(ev).filter(([, v]) => v !== null && v !== undefined && v !== '')
      .map(([k, v]) => `<dt>${esc(EVK[k] || k)}</dt><dd${k === 'path' || k === 'url' ? ' class="mono"' : ''}>${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</dd>`).join('');
    return rows ? `<details class="v51-ev"><summary>Evidence</summary><dl class="kv">${rows}</dl></details>` : '';
  }
  /** Server-paged list: wrapper keeps its loader; Previous / Next buttons call it. */
  const pager = (r) => (r.total > r.limit || r.offset > 0 ? `<div class="pager" data-pager><span class="muted small">${r.total ? `${num(r.offset + 1)}-${num(Math.min(r.total, r.offset + r.limit))} of ${num(r.total)}` : '0 results'}</span>
    <button type="button" data-v51-off="${Math.max(0, r.offset - r.limit)}"${r.offset > 0 ? '' : ' disabled'}>Previous</button>
    <button type="button" data-v51-off="${r.offset + r.limit}"${r.offset + r.limit < r.total ? '' : ' disabled'}>Next</button></div>` : '');
  document.addEventListener('click', (ev) => {
    const b = ev.target.closest && ev.target.closest('button[data-v51-off]');
    if (!b) return;
    const box = b.closest('[data-v51-box]');
    if (box && typeof box._v51load === 'function') box._v51load(Number(b.dataset.v51Off) || 0);
  });

  // ================================================================ lists used on pages and asset tabs
  async function alertsInto(box, f, showAsset, offset = 0) {
    box.dataset.v51Box = '1';
    box._v51load = (o) => alertsInto(box, f, showAsset, o);
    const p = new URLSearchParams();
    for (const k of ['status', 'severity', 'asset']) if (f[k]) p.set(k, f[k]);
    p.set('limit', '100'); p.set('offset', String(offset));
    let r;
    try { r = await api(`/api/v50/alerts?${p}`); } catch (e) { box.innerHTML = engineMsg(e); return; }
    box.innerHTML = `<div data-server-paged>${table([...(showAsset ? ['Server'] : []), 'Severity', 'Alert', 'Status', 'First seen', 'Last seen', ''], r.items.map((x) => [
      ...(showAsset ? [assetLink(x.asset_id, x.asset_name, 'v51-alerts')] : []), sev(x.severity),
      `<b>${esc(x.title)}</b><div class="mono small">${esc(x.target)}</div>${evidence(x.evidence)}`,
      stTag(x.status) + (x.risk_expires_at ? `<div class="small muted">until ${esc(fmt(x.risk_expires_at))}</div>` : ''),
      `<span class="small">${esc(fmt(x.first_seen_at))}</span>`, `<span class="small">${esc(fmt(x.last_seen_at))}</span>`,
      x.pending_resolution ? `<span class="tag warn">${label(x.pending_kind)} - waiting</span>`
        : `<button type="button" data-feature="resolutions" data-v51-res="${esc(x.alert_id)}" data-title="${esc(x.title)}" data-target="${esc(x.target)}">Request resolution</button>`,
    ]), 'No security alerts match.')}</div>${pager(r)}`;
  }
  const SRC = { 'iis-binding': 'IIS binding', probe: 'found by probing the port', none: '' };
  async function endpointsInto(box, f, showAsset) {
    const p = new URLSearchParams();
    for (const k of ['asset', 'q']) if (f[k]) p.set(k, f[k]);
    let r;
    try { r = await api(`/api/v50/endpoints?${p}`); } catch (e) { box.innerHTML = engineMsg(e); return; }
    const urls = r.items.filter((x) => x.url && x.reachable).length;
    box.innerHTML = `<p class="small muted">${num(r.items.length)} listening port(s) / site binding(s), <b>${num(urls)}</b> URL(s) answering. URLs are shown as text - open unknown ones with care.</p>`
      + table([...(showAsset ? ['Server'] : []), 'Port', 'Program / site', 'URL', 'Response', 'TLS', 'First seen', 'Last seen'], r.items.map((x) => [
        ...(showAsset ? [`${assetLink(x.asset_id, x.asset_name, 'v51-apps')}<div class="small muted">${esc(x.host || '')}</div>`] : []),
        `<b>${esc(x.port ?? '')}</b><div class="small muted">${esc(x.local_address || '')}</div>`,
        `${esc(x.site_name ? `IIS site: ${x.site_name}` : x.process_name || '\u2014')}${x.process_path ? `<div class="mono small">${esc(x.process_path)}</div>` : ''}${x.services ? `<div class="small muted">service: ${esc(x.services)}</div>` : ''}`,
        x.url ? `<span class="mono">${esc(x.url)}</span><div class="small muted">${esc(SRC[x.url_source] || '')}</div>`
          : `<span class="small muted">${/^(127\.|::1)/.test(x.local_address || '') ? 'this server only (not probed)' : 'no web service found'}</span>`,
        x.status_code ? `<span class="tag ${x.status_code < 400 ? 'ok' : 'warn'}">${esc(x.status_code)}</span> ${esc(x.title || '')}${x.server_header ? `<div class="small muted">${esc(x.server_header)}</div>` : ''}` : (x.url ? '<span class="tag">no answer</span>' : ''),
        `${esc(x.tls_protocol || '')}${x.cert_expires ? `<div class="small muted">certificate until ${esc(fmt(x.cert_expires))}</div>` : ''}${x.cert_subject ? `<div class="small muted">${esc(x.cert_subject)}</div>` : ''}`,
        `<span class="small">${esc(fmt(x.first_seen_at))}</span>`, `<span class="small">${esc(fmt(x.last_seen_at))}</span>`,
      ]), 'Nothing found yet. Run a full-length scan.');
  }
  async function filesInto(box, f, showAsset, offset = 0) {
    box.dataset.v51Box = '1';
    box._v51load = (o) => filesInto(box, f, showAsset, o);
    const p = new URLSearchParams();
    for (const k of ['asset', 'q', 'sign']) if (f[k]) p.set(k, f[k]);
    p.set('limit', '100'); p.set('offset', String(offset));
    let r;
    try { r = await api(`/api/v50/files?${p}`); } catch (e) { box.innerHTML = engineMsg(e); return; }
    box.innerHTML = `<div data-server-paged>${table([...(showAsset ? ['Server'] : []), 'Path', 'Version', 'Product / company', 'Signature', 'Size', 'Last seen'], r.items.map((x) => [
      ...(showAsset ? [assetLink(x.asset_id, x.asset_name, 'v51-files')] : []), `<span class="mono small">${esc(x.path)}</span>`,
      `<span class="mono">${esc(x.file_version || '')}</span>`, `${esc(x.product_name || '\u2014')}<div class="small muted">${esc(x.company || '')}</div>`,
      `${signTag(x.sign_status)}${x.signer ? `<div class="small muted">${esc(x.signer)}</div>` : ''}`, num(x.size), `<span class="small">${esc(ago(x.last_seen_at))}</span>`,
    ]), 'No files inventoried yet. Run a full-length scan.')}</div>${pager(r)}`;
  }
  async function requestsInto(box, kind, f = {}) {
    const me = await getMe();
    const admin = !!(me && me.role === 'admin');
    const names = new Map((await consoleAssets()).map((a) => [a.id, a.name]));
    try {
      if (kind === 'scan') {
        const r = await api(`/api/v50/scan-requests${f.status ? `?status=${encodeURIComponent(f.status)}` : ''}`);
        box.innerHTML = table(['#', 'Scan', 'Servers', 'Requested by', 'Reason', 'Requested', 'Status', 'Progress', 'Decision', ''], r.items.map((x) => {
          const ids = Array.isArray(x.asset_ids) ? x.asset_ids : [];
          const shown = ids.slice(0, 4).map((id) => esc(names.get(id) || id)).join(', ') + (ids.length > 4 ? ` +${ids.length - 4}` : '');
          return [esc(x.request_id), `${label(x.mode)}<div class="small muted">${label(x.source)}</div>`, `<b>${num(ids.length)}</b><div class="small muted">${shown}</div>`,
            `${esc(x.requested_name || x.requested_by)}<div class="small muted">${esc(x.requested_role)}</div>`, `<span class="small">${esc(x.reason || '')}</span>`,
            `<span class="small">${esc(fmt(x.requested_at))}</span>`, stTag(x.status), x.runs_total ? `${num(x.runs_done)} / ${num(x.runs_total)}` : '\u2014',
            x.decided_by ? `<span class="small">${esc(x.decided_by)}${x.decision_note ? `: ${esc(x.decision_note)}` : ''}</span>` : '\u2014',
            admin && x.status === 'pending_admin' ? `<button type="button" class="primary" data-v51-decide="scan" data-id="${esc(x.request_id)}" data-what="${esc(`${L[x.mode] || x.mode} scan of ${ids.length} server(s), requested by ${x.requested_name || x.requested_by}`)}">Decide</button>` : ''];
        }), f.status === 'pending_admin' ? 'No scan requests are waiting.' : 'No scan requests yet.');
      } else {
        const r = await api(`/api/v50/resolutions${f.status ? `?status=${encodeURIComponent(f.status)}` : ''}`);
        box.innerHTML = table(['#', 'Alert', 'Server', 'Request', 'Explanation', 'Requested by', 'Status', ''], r.items.map((x) => [
          esc(x.resolution_id), `${sev(x.severity)} <b>${esc(x.title)}</b><div class="mono small">${esc(x.target)}</div>`, assetLink(x.asset_id, x.asset_name, 'v51-alerts'),
          label(x.kind), `<span class="small">${esc(x.justification)}</span>`, `${esc(x.requested_name || x.requested_by)}<div class="small muted">${esc(fmt(x.requested_at))}</div>`,
          stTag(x.status) + (x.decided_by ? `<div class="small muted">${esc(x.decided_by)}: ${esc(x.decision_note || '')}</div>` : '') + (x.risk_expires_at ? `<div class="small muted">until ${esc(fmt(x.risk_expires_at))}</div>` : ''),
          admin && x.status === 'pending' ? `<button type="button" class="primary" data-v51-decide="res" data-id="${esc(x.resolution_id)}" data-kind="${esc(x.kind)}" data-what="${esc(`${L[x.kind] || x.kind}: ${x.title} on ${x.asset_name || x.asset_id}`)}">Decide</button>` : '',
        ]), f.status === 'pending' ? 'No resolution requests are waiting.' : 'No resolution requests yet.');
      }
    } catch (e) { box.innerHTML = engineMsg(e); }
  }
  async function runsInto(box, assetId) {
    let r;
    try { r = await api(`/api/v50/history?asset=${encodeURIComponent(assetId)}`); } catch (e) { box.innerHTML = engineMsg(e); return; }
    box.innerHTML = card('Deep scans of this server', table(['Run', 'Scan', 'Status', 'Finished', 'Files', 'Folders denied', 'URLs', 'New alerts', 'Executable changes', 'Note'], r.runs.map((x) => {
      const c = x.coverage || {}; const ch = c.changes || {};
      return [esc(x.run_id), label(x.mode), stTag(x.status), `<span class="small">${esc(fmt(x.finished_at))}</span>`,
        `${num(x.files_inventoried)}${x.truncated ? '<div class="small muted">file limit reached</div>' : ''}`, num(x.folders_denied), num(x.urls), num(x.alerts_new),
        x.baseline ? '<span class="tag info">first inventory</span>' : `+${num(ch.added || 0)} / changed ${num(ch.changed || 0)} / -${num(ch.removed || 0)}`,
        `<span class="small">${esc(x.error || (x.mode === 'full' && c.complete === false ? 'Not every folder was read - removals are not counted for this run' : ''))}</span>`];
    }), 'No deep scan of this server yet.'))
      + card('Executable changes', `<p class="small muted">Added, changed (version, size or signature) and removed program files between full-length scans. Removals are only recorded when a full-length scan read every approved folder.</p>`
        + table(['Run', 'Change', 'Path', 'Version', 'Signature', 'When'], r.changes.map((x) => [esc(x.run_id),
          `<span class="tag ${x.change_type === 'added' ? 'warn' : x.change_type === 'removed' ? 'ok' : 'info'}">${esc(x.change_type)}</span>`, `<span class="mono small">${esc(x.path)}</span>`,
          `<span class="mono">${esc(x.old_version || '')}${x.old_version && x.new_version ? ' &rarr; ' : ''}${esc(x.new_version || '')}</span>`,
          `${esc(x.old_sign || '')}${x.old_sign && x.new_sign ? ' &rarr; ' : ''}${esc(x.new_sign || '')}`, `<span class="small">${esc(fmt(x.recorded_at))}</span>`]), 'No changes recorded yet.'));
  }

  // ================================================================ pages (called by app.js's router)
  const SEC_NOTE = 'Things a deep scan observed that need a person to look at them: invalid or missing signatures, programs in user-writable folders, disguised file names, programs that start automatically, downloadable .git / .env files, weak TLS, expiring certificates and possible phishing (password) pages. An alert is evidence for review, not proof of compromise.';
  async function pageAlerts() {
    setTitle('Security alerts', 'Security testing');
    const list = await consoleAssets();
    const f = { status: params.get('status') || 'active', severity: params.get('severity') || '', asset: params.get('asset') || '' };
    const opt = (v, l, cur) => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(l)}</option>`;
    content().innerHTML = card('', `<p class="small muted">${esc(SEC_NOTE)}</p><form id="v51-af" class="row wrap">
        <label class="f">Status<select name="status">${[['active', 'Active (open, investigating, awaiting rescan)'], ['all', 'All'], ['open', 'Open'], ['under_review', 'Under investigation'], ['awaiting_verification', 'Fixed - awaiting rescan'],
          ['false_positive', 'False positive'], ['risk_accepted', 'Accepted risk'], ['verified_resolved', 'Verified resolved'], ['not_seen', 'Not seen in last scan']].map(([v, l]) => opt(v, l, f.status)).join('')}</select></label>
        <label class="f">Severity<select name="severity">${opt('', 'Any', f.severity)}${['High', 'Medium', 'Low'].map((s) => opt(s, s, f.severity)).join('')}</select></label>
        <label class="f">Server<select name="asset">${assetOpts(list, f.asset)}</select></label>
        <div class="row v51-end"><button class="primary" type="submit">Apply</button><a class="btn" href="/security-alerts">Reset</a></div></form>`)
      + card('', '<div id="v51-al"><p class="muted">Loading&hellip;</p></div>');
    $('#v51-af').addEventListener('submit', (ev) => { ev.preventDefault(); const p = new URLSearchParams([...new FormData(ev.target)].filter(([, v]) => v)); location.href = `/security-alerts?${p}`; });
    await alertsInto($('#v51-al'), f, true);
  }
  async function pageApps() {
    setTitle('Applications & URLs', 'Security testing');
    const list = await consoleAssets();
    const f = { asset: params.get('asset') || '', q: params.get('q') || '' };
    content().innerHTML = card('', `<p class="small muted">Every listening port on the scanned Windows servers with the program behind it, IIS sites and their bindings, and the URL found for each web service (response, page title, TLS version and certificate). Collected by deep scans.</p>
      <form id="v51-pf" class="row wrap"><label class="f">Server<select name="asset">${assetOpts(list, f.asset)}</select></label>
        <label class="f">Search<input name="q" value="${esc(f.q)}" maxlength="200" placeholder="URL, program, page title, service"></label>
        <div class="row v51-end"><button class="primary" type="submit">Apply</button><a class="btn" href="/applications">Reset</a></div></form>`)
      + card('', '<div id="v51-ep"><p class="muted">Loading&hellip;</p></div>');
    $('#v51-pf').addEventListener('submit', (ev) => { ev.preventDefault(); const p = new URLSearchParams([...new FormData(ev.target)].filter(([, v]) => v)); location.href = `/applications?${p}`; });
    await endpointsInto($('#v51-ep'), f, true);
  }
  async function pageFiles() {
    setTitle('Files & executables', 'Security testing');
    const list = await consoleAssets();
    const f = { asset: params.get('asset') || '', q: params.get('q') || '', sign: params.get('sign') || '' };
    const opt = (v, l, cur) => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(l)}</option>`;
    content().innerHTML = card('', `<p class="small muted">EXE, DLL, OCX, drivers, installers and scripts found by full-length scans in every approved folder, with file version, product, company and digital-signature status.</p>
      <form id="v51-ff" class="row wrap"><label class="f">Server<select name="asset">${assetOpts(list, f.asset)}</select></label>
        <label class="f">Search<input name="q" value="${esc(f.q)}" maxlength="200" placeholder="path, product, company, version"></label>
        <label class="f">Signature<select name="sign">${opt('', 'Any', f.sign)}${opt('Valid', 'Valid', f.sign)}${opt('NotSigned', 'Not signed', f.sign)}${opt('problem', 'Invalid / not trusted', f.sign)}</select></label>
        <div class="row v51-end"><button class="primary" type="submit">Apply</button><a class="btn" href="/executables">Reset</a></div></form>`)
      + card('', '<div id="v51-fl"><p class="muted">Loading&hellip;</p></div>');
    $('#v51-ff').addEventListener('submit', (ev) => { ev.preventDefault(); const p = new URLSearchParams([...new FormData(ev.target)].filter(([, v]) => v)); location.href = `/executables?${p}`; });
    await filesInto($('#v51-fl'), f, true);
  }
  async function pageRequests() {
    const me = await getMe();
    const admin = !!(me && me.role === 'admin');
    const tab = params.get('tab') === 'res' ? 'res' : 'scan';
    const show = params.get('show') === 'all' ? 'all' : (admin ? 'waiting' : 'all');
    setTitle('Requests & approvals', 'Security testing');
    const href = (t, s) => `/requests?tab=${t}&show=${s}`;
    content().innerHTML = `<div class="tabs"><a href="${href('scan', show)}"${tab === 'scan' ? ' class="active"' : ''}>Full-length scan requests</a><a href="${href('res', show)}"${tab === 'res' ? ' class="active"' : ''}>Resolution requests</a></div>`
      + card('', `<div class="row between v51-reqhead"><p class="small muted">${admin
        ? 'Approve or reject requests from users. You cannot decide your own request - another administrator must. Every decision is recorded in the audit trail.'
        : 'The requests you sent to the administrators and their decisions.'}</p><div class="ag-seg" role="group" aria-label="Show">
        <a class="btn${show === 'waiting' ? ' on' : ''}" href="${href(tab, 'waiting')}">Waiting</a><a class="btn${show === 'all' ? ' on' : ''}" href="${href(tab, 'all')}">All</a></div></div><div id="v51-rq"><p class="muted">Loading&hellip;</p></div>`);
    await requestsInto($('#v51-rq'), tab, { status: show === 'waiting' ? (tab === 'scan' ? 'pending_admin' : 'pending') : '' });
  }
  window.__vcV51Page = (which) => ({ alerts: pageAlerts, apps: pageApps, files: pageFiles, requests: pageRequests }[which] || pageAlerts)();

  // ================================================================ asset page tabs (app.js renders #v51-asset-tab)
  async function assetTab(el) {
    if (el.dataset.v51Done) return;
    el.dataset.v51Done = '1';
    const id = el.dataset.asset, tab = el.dataset.tab;
    const deepBtn = `<button type="button" class="primary" data-feature="deepScan" data-v51-deep="${esc(id)}">Full-length scan of this server</button>`;
    if (tab === 'v51-apps') {
      el.innerHTML = card('Applications & URLs on this server', '<div id="v51-t"><p class="muted">Loading&hellip;</p></div>', deepBtn);
      await endpointsInto($('#v51-t'), { asset: id }, false);
    } else if (tab === 'v51-alerts') {
      const st = params.get('status') || 'active';
      el.innerHTML = card('Security alerts on this server', `<p class="small muted">${esc(SEC_NOTE)}</p><div class="row v51-gap"><label class="f row">Show <select id="v51-ast"><option value="active"${st === 'active' ? ' selected' : ''}>Active</option><option value="all"${st === 'all' ? ' selected' : ''}>All</option></select></label></div><div id="v51-t"><p class="muted">Loading&hellip;</p></div>`, deepBtn);
      $('#v51-ast').addEventListener('change', (ev) => { const p = new URLSearchParams(location.search); p.set('status', ev.target.value); location.search = p.toString(); });
      await alertsInto($('#v51-t'), { asset: id, status: st }, false);
    } else {
      el.innerHTML = '<div id="v51-runs"><p class="muted">Loading&hellip;</p></div>'
        + card('Files & executables on this server', `<form id="v51-aff" class="row wrap"><label class="f">Search<input name="q" maxlength="200" placeholder="path, product, company, version"></label>
          <label class="f">Signature<select name="sign"><option value="">Any</option><option value="Valid">Valid</option><option value="NotSigned">Not signed</option><option value="problem">Invalid / not trusted</option></select></label>
          <div class="row v51-end"><button type="submit">Apply</button></div></form><div id="v51-t"><p class="muted">Loading&hellip;</p></div>`, deepBtn);
      $('#v51-aff').addEventListener('submit', (ev) => { ev.preventDefault(); const fd = Object.fromEntries(new FormData(ev.target)); filesInto($('#v51-t'), { asset: id, q: fd.q, sign: fd.sign }, false); });
      await Promise.all([runsInto($('#v51-runs'), id), filesInto($('#v51-t'), { asset: id }, false)]);
    }
  }

  // ================================================================ dialogs (#dlg from shell.html)
  function dialog(html) { $('#dlg-body').innerHTML = html; $('#dlg').showModal(); return $('#dlg-body'); }
  function resolutionDialog(alertId, title, target, onDone) {
    const body = dialog(`<h2>Request resolution</h2><p><b>${esc(title)}</b></p><p class="mono small">${esc(target)}</p>
      <form id="v51-rf" class="form" novalidate>
        <label class="f wide">What should happen?<select name="kind">
          <option value="remediated">It is fixed - verify it with the next scan</option>
          <option value="false_positive">It is not a problem (false positive)</option>
          <option value="risk_accepted">Accept the risk for a period</option>
          <option value="investigate">Mark it as under investigation</option></select></label>
        <label class="f wide">Explanation for the administrator<textarea name="justification" rows="4" maxlength="2000" placeholder="What did you check or change? e.g. removed the old tool on 10 Dec, the vendor confirmed the file is signed by them ..."></textarea></label>
        <p class="adm-msg wide" role="alert"></p>
        <div class="wide row"><button type="submit" class="primary">Send for approval</button></div></form>
      <p class="small muted">An administrator approves or rejects the request. "Fixed" stays <i>awaiting rescan</i> until a later scan no longer sees the problem.</p>`);
    const f = $('#v51-rf', body);
    f.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const msg = f.querySelector('.adm-msg'), btn = f.querySelector('button[type=submit]');
      const just = f.justification.value.trim();
      if (just.length < 10) { msg.textContent = 'Explain the request (at least 10 characters).'; f.justification.focus(); return; }
      btn.disabled = true; msg.textContent = '';
      try { const r = await api('/api/v50/resolutions', { alertId: Number(alertId), kind: f.kind.value, justification: just }); $('#dlg').close(); toast(r.message || 'Sent for approval'); if (onDone) onDone(); }
      catch (e) { msg.textContent = e.message; btn.disabled = false; }
    });
  }
  function decideDialog(type, id, kind, what, onDone) {
    const body = dialog(`<h2>Decide request #${esc(id)}</h2><p>${esc(what)}</p>
      <form id="v51-df" class="form" novalidate>
        ${kind === 'risk_accepted' ? '<label class="f">Accept the risk for (days)<input name="riskDays" type="number" min="1" max="365" value="90"></label>' : ''}
        <label class="f wide">Note to the requester${type === 'scan' ? ' (required when rejecting)' : ''}<textarea name="note" rows="3" maxlength="1000"></textarea></label>
        <p class="adm-msg wide" role="alert"></p>
        <div class="wide row"><button type="button" class="primary" data-v51-dec="approved">Approve</button><button type="button" class="danger" data-v51-dec="rejected">Reject</button></div></form>`);
    const f = $('#v51-df', body);
    f.addEventListener('click', async (ev) => {
      const b = ev.target.closest('[data-v51-dec]');
      if (!b) return;
      const msg = f.querySelector('.adm-msg');
      const note = f.note.value.trim();
      if ((b.dataset.v51Dec === 'rejected' || type === 'res') && note.length < 3) { msg.textContent = 'Add a short note for the requester.'; f.note.focus(); return; }
      f.querySelectorAll('button').forEach((x) => { x.disabled = true; });
      try {
        await api(type === 'scan' ? '/api/v50/scan-requests/decide' : '/api/v50/resolutions/decide',
          { id: Number(id), decision: b.dataset.v51Dec, note, riskDays: f.riskDays ? Number(f.riskDays.value) || 90 : undefined });
        $('#dlg').close(); toast(`Request ${b.dataset.v51Dec}`); if (onDone) onDone(); badge();
      } catch (e) { msg.textContent = e.message; f.querySelectorAll('button').forEach((x) => { x.disabled = false; }); }
    });
  }
  document.addEventListener('click', (ev) => {
    const t = ev.target.closest && ev.target.closest('[data-v51-res], [data-v51-decide], [data-v51-deep]');
    if (!t) return;
    const reload = () => {
      const box = t.closest('[data-v51-box]');
      if (box && box._v51load) box._v51load(0); else if (page === 'requests' || page === 'admin') location.reload();
    };
    if (t.dataset.v51Res) resolutionDialog(t.dataset.v51Res, t.dataset.title, t.dataset.target, reload);
    else if (t.dataset.v51Decide) decideDialog(t.dataset.v51Decide, t.dataset.id, t.dataset.kind, t.dataset.what, reload);
    else if (t.dataset.v51Deep) scanDialog({ ids: [t.dataset.v51Deep], deepOnly: true }).catch((e) => toast(e.message));
  });

  // ================================================================ "Standard or Full-length?" on the scan buttons
  let deepAllowed = false, isAdminNow = false;
  getMe().then((me) => { isAdminNow = !!(me && me.role === 'admin'); deepAllowed = isAdminNow || !(me && me.features && me.features.deepScan === false); });
  async function scanDialog({ btn = null, ids = null, deepOnly = false }) {
    const all = await consoleAssets();
    let chosen;
    if (ids) chosen = all.filter((a) => ids.includes(a.id));
    else if (btn && btn.id === 'scan-sel') { const sel = new Set($$('.sel:checked').map((c) => c.value)); chosen = all.filter((a) => sel.has(a.id)); }
    else if (btn && btn.id === 'scan') chosen = all.filter((a) => a.id === parts[1]);
    else chosen = all;
    const win = chosen.filter((a) => String(a.os).toLowerCase() === 'windows');
    let cfg = null;
    try { cfg = await api('/api/v50/config'); } catch { cfg = null; }
    const roots = cfg && Array.isArray(cfg.roots) ? cfg.roots.join(', ') : 'the approved folders';
    const body = dialog(`<h2>${deepOnly ? 'Full-length scan' : 'Start a scan'}</h2>
      <p class="small muted">${num(chosen.length)} server(s) selected, ${num(win.length)} of them Windows.</p>
      <form id="v51-sf" class="v51-scanform" novalidate>
        <fieldset class="v51-modes"><legend>Scan length</legend>
          ${deepOnly ? '' : `<label class="v51-mode"><input type="radio" name="mode" value="standard" checked><span><b>Standard scan</b><span class="small muted">The normal vulnerability scan: installed software, patches, packages and configuration checks. Usually a few minutes per server.</span></span></label>`}
          <label class="v51-mode${cfg ? '' : ' v51-off'}"><input type="radio" name="mode" value="full"${deepOnly ? ' checked' : ''}${cfg ? '' : ' disabled'}><span><b>Full-length scan</b><span class="small muted">${deepOnly ? '' : 'The standard scan, plus '}a deep scan of every approved folder from start to finish (${esc(roots)}): every EXE / DLL / OCX and script with version and digital signature, running applications and their URLs, and safe web security checks (certificates, TLS, exposed .git / .env, directory listings, possible phishing pages). Windows servers only. Can take hours per server; runs at low priority.</span>
          ${cfg ? '' : '<span class="small v51-warn">The deep-scan engine is not running - only the standard scan is available.</span>'}</span></label>
        </fieldset>
        <label class="f v51-reason" hidden>Reason for the administrators ${isAdminNow ? '(optional)' : '(required)'}<textarea name="reason" rows="2" maxlength="1000" placeholder="e.g. new application installed, suspicious behaviour, monthly review"></textarea></label>
        <p class="small muted v51-note" hidden>${isAdminNow ? 'As an administrator, the full-length scan starts straight away.' : 'A full-length scan needs an administrator\'s approval; it starts after approval.'}${deepOnly ? '' : ' The standard scan starts now.'}</p>
        <p class="adm-msg" role="alert"></p>
        <div class="row"><button type="submit" class="primary">Start scan</button></div>
      </form>`);
    const f = $('#v51-sf', body);
    const sync = () => {
      const full = (f.querySelector('input[name=mode]:checked') || {}).value === 'full';
      f.querySelector('.v51-reason').hidden = !full; f.querySelector('.v51-note').hidden = !full;
    };
    f.addEventListener('change', sync); sync();
    f.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const msg = f.querySelector('.adm-msg'), go = f.querySelector('button[type=submit]');
      const full = (f.querySelector('input[name=mode]:checked') || {}).value === 'full';
      msg.textContent = '';
      if (full) {
        const reason = f.reason.value.trim();
        if (!win.length) { msg.textContent = 'None of the selected servers is a Windows server - full-length scans need Windows.'; return; }
        if (!isAdminNow && reason.length < 5) { msg.textContent = 'Give a short reason for the administrators.'; f.reason.focus(); return; }
        go.disabled = true; go.textContent = 'Sending...';
        try {
          const ids2 = win.map((a) => a.id);
          let last = null;
          for (let i = 0; i < ids2.length; i += 200) last = await api('/api/v50/scan-requests', { mode: 'full', assetIds: ids2.slice(i, i + 200), reason });
          toast(last && last.message ? `Full-length scan: ${last.message}` : 'Full-length scan requested');
        } catch (e) { msg.textContent = e.message; go.disabled = false; go.textContent = 'Start scan'; return; }
      }
      $('#dlg').close();
      if (!deepOnly && btn) { btn.dataset.v51Go = '1'; btn.click(); } else if (full) badge();
    });
  }
  document.addEventListener('click', (ev) => {
    const btn = ev.target.closest && ev.target.closest('#scan-all, #scan-sel, #scan');
    if (!btn || btn.disabled) return;
    if (btn.dataset.v51Go === '1') { delete btn.dataset.v51Go; return; }
    if (!deepAllowed) return;
    if (btn.id === 'scan-sel' && !$$('.sel:checked').length) return;
    ev.preventDefault(); ev.stopImmediatePropagation();
    scanDialog({ btn }).catch((e) => toast(e.message));
  }, true);

  // ================================================================ dashboard card, admin cards, schedules card, badge
  async function badge() {
    const me = await getMe();
    const b = $('.side nav a[data-nav="requests"] .v51-badge');
    if (!b || !me || me.role !== 'admin') return;
    try { const s = await api('/api/v50/summary'); const n = (s.pending_scans || 0) + (s.pending_resolutions || 0); b.textContent = String(n); b.hidden = !n; } catch { b.hidden = true; }
  }
  async function dashboardCard() {
    const c = content();
    const kpis = c && c.querySelector(':scope > .kpis');
    if (!kpis || $('#v51-dash')) return;
    const sec = document.createElement('section');
    sec.className = 'card'; sec.id = 'v51-dash';
    const bq = params.get('board') ? `board=${encodeURIComponent(params.get('board'))}` : ''; // VC_V531_SCOPE
    const wb = (h) => (bq ? `${h}${h.includes('?') ? '&' : '?'}${bq}` : h);
    sec.innerHTML = `<div class="row between"><h2>Security testing${bq ? ' <span class="small muted">(this dashboard)</span>' : ''}</h2><div class="row"><a class="btn" href="${wb('/security-alerts')}">Security alerts</a><a class="btn" href="${wb('/applications')}">Applications &amp; URLs</a></div></div><div class="v51-dash-body"><p class="muted">Loading&hellip;</p></div>`;
    ($('#hc-card') || kpis).after(sec);
    let s;
    try { s = await api('/api/v50/summary'); }
    catch (e) { sec.querySelector('.v51-dash-body').innerHTML = `<p class="small muted">${esc(e.message)}</p>`; return; }
    const a = s.alerts || {};
    sec.querySelector('.v51-dash-body').innerHTML = `<div class="kpis v51-kpis">
        ${kpi('High security alerts', a.High || 0, (a.High || 0) ? 'crit' : '', wb('/security-alerts?severity=High'))}${kpi('Medium security alerts', a.Medium || 0, (a.Medium || 0) ? 'high' : '', wb('/security-alerts?severity=Medium'))}
        ${kpi('URLs answering', s.urls || 0, '', wb('/applications'))}${kpi('Executables inventoried', s.files || 0, '', wb('/executables'))}
        ${kpi('Deep scans running / queued', `${s.running_runs || 0} / ${s.queued_runs || 0}`, '', '/requests?tab=scan&show=all')}${kpi('Waiting for approval', (s.pending_scans || 0) + (s.pending_resolutions || 0), (s.pending_scans || s.pending_resolutions) ? 'warn' : '', '/requests')}
      </div><p class="small muted">Daily full-length scan: <b>${s.daily && s.daily.enabled ? `on, every day after ${esc(s.daily.time)}` : 'off'}</b>${s.lastDaily ? ` &middot; last: request #${esc(s.lastDaily.request_id)} ${label(s.lastDaily.status)} (${esc(ago(s.lastDaily.requested_at))})` : ''} &middot; <a href="/schedules">change on Schedules</a></p>`;
  }
  let admBusy = false, schedBusy = false;
  async function adminCards() {
    if (admBusy || $('#v51-adm')) return;
    if (!($('#vc-card') || $('#adm-feat'))) return;
    admBusy = true;
    const me = await getMe();
    if (!me || me.role !== 'admin' || $('#v51-adm')) { admBusy = false; return; }
    const anchor = $('#vc-card') || ($('#adm-feat') && $('#adm-feat').closest('section.card'));
    if (!anchor) { admBusy = false; return; }
    const sec = document.createElement('section');
    sec.className = 'card'; sec.id = 'v51-adm';
    sec.innerHTML = `<div class="row between"><h2>Security testing approvals</h2><div class="row"><a class="btn" href="/requests?tab=scan&show=all">All security requests</a></div></div>
      <h3>Full-length scan requests</h3><div id="v51-adm-scan"><p class="muted">Loading&hellip;</p></div>
      <h3>Resolution requests (security alerts)</h3><div id="v51-adm-res"><p class="muted">Loading&hellip;</p></div>`;
    anchor.after(sec);
    admBusy = false;
    await Promise.all([requestsInto($('#v51-adm-scan'), 'scan', { status: 'pending_admin' }), requestsInto($('#v51-adm-res'), 'res', { status: 'pending' })]);
  }
  async function schedulesCard() {
    if (schedBusy || $('#v51-sched')) return;
    const c = content();
    if (!c || !c.querySelector('#sf')) return;
    schedBusy = true;
    const me = await getMe();
    const admin = !!(me && me.role === 'admin');
    const sec = document.createElement('section');
    sec.className = 'card'; sec.id = 'v51-sched';
    sec.innerHTML = '<div class="row between"><h2>Daily full-length scan</h2></div><div class="v51-sched-body"><p class="muted">Loading&hellip;</p></div>';
    const first = c.querySelector(':scope > p.muted');
    if (first) first.after(sec); else c.prepend(sec);
    schedBusy = false;
    const box = sec.querySelector('.v51-sched-body');
    let s;
    try { s = await api(admin ? '/api/v50/admin/settings' : '/api/v50/config'); } catch (e) { box.innerHTML = engineMsg(e); return; }
    const daily = admin ? { enabled: s.dailyEnabled, time: s.dailyTime } : (s.daily || {});
    const info = `<p class="small muted">Every day after the set time, every Windows server gets a full-length scan: every approved folder from start to finish (${esc((s.roots || []).join(', '))}), EXE / DLL / OCX and scripts, running applications and URLs, and safe web checks. Runs in the deep-scan engine at low priority, ${esc(s.maxParallel || '')} server(s) at a time. The normal scan schedules below are not changed.</p>`;
    if (!admin) { box.innerHTML = `${info}<p>Status: <b>${daily.enabled ? `on, every day after ${esc(daily.time)}` : 'off'}</b>. Only an administrator can change this.</p>`; return; }
    box.innerHTML = `${info}<form id="v51-dsf" class="form" novalidate>
        <label class="f row"><input type="checkbox" name="dailyEnabled"${s.dailyEnabled ? ' checked' : ''}> Run the daily full-length scan</label>
        <label class="f">Start after (this server's clock)<input type="time" name="dailyTime" value="${esc(s.dailyTime || '01:30')}" required></label>
        <label class="f">Servers scanned at the same time<input type="number" name="maxParallel" min="1" max="8" value="${esc(s.maxParallel || 2)}"></label>
        <label class="f row"><input type="checkbox" name="webChecks"${s.webChecks ? ' checked' : ''}> Safe web security checks on the URLs found</label>
        <p class="adm-msg wide" role="alert"></p>
        <div class="wide row"><button type="submit" class="primary">Save</button><span class="small muted">Excluded folders and the scan roots are set in .env (V50_SCAN_ROOTS, V50_SCAN_EXCLUDE).</span></div></form>`;
    const f = $('#v51-dsf');
    f.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const msg = f.querySelector('.adm-msg'), b = f.querySelector('button[type=submit]');
      const mp = Math.round(Number(f.maxParallel.value));
      if (!/^\d{2}:\d{2}$/.test(f.dailyTime.value)) { msg.textContent = 'Enter a time like 01:30.'; return; }
      if (!(mp >= 1 && mp <= 8)) { msg.textContent = 'Servers at the same time: 1 to 8.'; return; }
      b.disabled = true; msg.textContent = '';
      try { await api('/api/v50/admin/settings', { dailyEnabled: f.dailyEnabled.checked, dailyTime: f.dailyTime.value, maxParallel: mp, webChecks: f.webChecks.checked }); toast('Daily full-length scan settings saved'); }
      catch (e) { msg.textContent = e.message; }
      finally { b.disabled = false; }
    });
  }
  function mount() {
    if (page === 'dashboard') dashboardCard();
    else if (page === 'admin') adminCards();
    else if (page === 'schedules') schedulesCard();
    const t = $('#v51-asset-tab');
    if (t) assetTab(t);
  }
  const start = () => {
    mount(); badge();
    const c = content();
    if (c) new MutationObserver(() => mount()).observe(c, { childList: true, subtree: page === 'admin' });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
