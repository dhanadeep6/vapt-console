/* VC VAPT update 53 (VC_V53) + update 53.1 (VC_V531).
   1. Dashboard: a bar with the dashboards this person can open (Main, the custom dashboards, and for administrators
      "All assets"). Links from the dashboard to Findings keep the chosen dashboard.
      53.1: the same dashboards are listed in the side menu under "Dashboard" on every page.
   2. Admin page: "Dashboards and group visibility" card - per report group: counted on the main dashboard or not,
      visible to normal users or not; create, edit, order and archive dashboards made of groups.
   3. Asset page -> History tab: "View" opens the findings of that stored scan (filters + paging) and its changes.
   4. 53.1: Security alerts / Applications / Files pages opened from a dashboard show which dashboard they are limited to.
   No inline styles or scripts (page CSP); styles are in dashboards.css and dashboard-layout.css. */
(() => {
  'use strict';
  if (window.__vcV53) return;
  window.__vcV53 = true;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  async function api(url, opts = {}) {
    const r = await fetch(url, { method: opts.method || 'GET', credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'x-api-token': token() }, body: opts.body ? JSON.stringify(opts.body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(j.error || `HTTP ${r.status}`), { status: r.status });
    return j;
  }
  const toast = (m) => { const t = document.getElementById('toast'); if (!t) return; const d = document.createElement('div'); d.textContent = m; t.appendChild(d); setTimeout(() => d.remove(), 6000); };
  const fmt = (s) => { if (!s) return '-'; const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString(); };
  const pathNow = () => (location.pathname.replace(/^\/vapt(?=\/|$)/, '') || '/').replace(/\/+$/, '') || '/';
  const getMe = async () => { try { return await window.__vcMe; } catch { return null; } };
  const boardNow = () => new URLSearchParams(location.search).get('board') || '';

  // 53.1 styles (loaded from here so the HTML pages need no extra tag)
  if (!document.querySelector('link[data-v531]')) {
    const l = document.createElement('link');
    l.rel = 'stylesheet'; l.href = '/static/dashboard-layout.css?v=531'; l.dataset.v531 = '1';
    document.head.appendChild(l);
  }

  // one request for the dashboard list, shared by the bar, the side menu and the scope note
  let boardsP = null;
  const boardsList = () => (boardsP = boardsP || api('/api/dashboards/boards').catch(() => null));

  // ============================================================ 1a. side menu (VC_V531_SIDE)
  async function sideMenu() {
    const main = $('nav a[data-nav="dashboard"]');
    if (!main || $('nav a.v53-side')) return;
    const r = await boardsList();
    if (!r || !r.boards || $('nav a.v53-side')) return;
    const extra = r.boards.filter((b) => !b.main);
    if (!extra.length) return;
    const onDash = pathNow() === '/dashboard';
    const cur = boardNow();
    let after = main;
    for (const b of extra) {
      const a = document.createElement('a');
      a.href = `/dashboard?board=${encodeURIComponent(b.id)}`;
      a.className = `v53-side${b.all ? ' v53-side-admin' : ''}`;
      a.dataset.v53Board = b.id;
      a.textContent = b.name;
      if (b.description) a.title = b.description;
      if (onDash && cur === b.id) { a.classList.add('active'); a.setAttribute('aria-current', 'page'); }
      after.after(a);
      after = a;
    }
    if (onDash && cur && cur !== 'main') { main.classList.remove('active'); main.removeAttribute('aria-current'); }
  }

  // ============================================================ 1b. dashboard bar
  let boardsDone = false;
  async function boardsBar() {
    const host = document.getElementById('v53-boards');
    if (!host || boardsDone) return;
    boardsDone = true;
    const cur = host.dataset.board || 'main';
    const r = await boardsList();
    if (!r) { host.remove(); return; }
    const boards = r.boards || [];
    if (boards.length <= 1 && !r.admin) { host.remove(); return; }
    const b = boards.find((x) => x.id === cur) || boards[0];
    host.className = 'v53-boards';
    host.innerHTML = `<div class="v53-pills" role="navigation" aria-label="Dashboards">${boards.map((x) => `<a class="v53-pill${x.id === cur ? ' on' : ''}${x.all ? ' v53-admin' : ''}" href="/dashboard${x.id === 'main' ? '' : `?board=${encodeURIComponent(x.id)}`}"${x.id === cur ? ' aria-current="page"' : ''}>${esc(x.name)}</a>`).join('')}</div>`
      + `<p class="small muted v53-board-note">${cur === 'main' ? 'Main dashboard: every group that an administrator has not moved to its own dashboard.'
        : b && b.all ? 'Every asset, including groups that are hidden from normal users or kept off the main dashboard.'
        : `${b && b.description ? `${esc(b.description.replace(/[.\s]+$/, ''))}. ` : ''}${b && b.groups && b.groups.length ? `Groups: ${b.groups.map(esc).join(', ')}.` : ''}${b && r.admin ? (b.visibleToUsers ? ' Visible to normal users.' : ' Administrators only.') : ''}`} Security testing numbers on this page are for the same servers.${r.admin ? ' <a href="/admin#v53-card">Manage dashboards</a>' : ''}</p>`;
    if (cur !== 'main') {
      for (const a of $$('#content a[href^="/findings"]')) {
        const u = new URL(a.getAttribute('href'), location.origin);
        if (!u.searchParams.get('board')) { u.searchParams.set('board', cur); a.setAttribute('href', `${u.pathname}${u.search}`); }
      }
      const t = document.getElementById('title');
      if (t && b) t.textContent = `Dashboard - ${b.name}`;
    }
  }

  // ============================================================ 1c. scope note on security-testing pages (VC_V531_SCOPE)
  async function scopeNote() {
    const p = pathNow();
    const cur = boardNow();
    if (!cur || !['/security-alerts', '/applications', '/executables'].includes(p)) return;
    const c = document.getElementById('content');
    if (!c || $('.v531-scope', c) || !c.firstElementChild) return;
    const r = await boardsList();
    const b = r && r.boards && r.boards.find((x) => x.id === cur);
    if ($('.v531-scope', c)) return;
    const u = new URL(location.href); u.searchParams.delete('board');
    const d = document.createElement('div');
    d.className = 'v531-scope';
    d.innerHTML = `<span>Showing servers of the dashboard <b>${esc(b ? b.name : cur)}</b> only.</span><a href="${esc(u.pathname + u.search)}">Show all servers I can see</a>`;
    c.prepend(d);
  }

  // ============================================================ 2. Admin card
  let st = null, saved = '';
  const groupLabel = (k) => { const g = st && st.groups.find((x) => x.key === k); return g ? (g.label || g.key) : k; };
  function adminHtml() {
    const g = st.groups;
    const rows = g.map((x) => `<tr data-key="${esc(x.key)}">
        <td><b>${esc(x.label || x.key)}</b><div class="small muted mono">${esc(x.key)}${x.isDefault ? ' (general)' : ''}</div></td>
        <td class="right">${esc(x.assets)}</td><td>${esc(x.owner || '-')}</td>
        <td><label class="v53-chk"><input type="checkbox" data-f="inMain"${x.inMain ? ' checked' : ''}> Counted on main dashboard</label></td>
        <td><label class="v53-chk"><input type="checkbox" data-f="userVisible"${x.userVisible ? ' checked' : ''}> Normal users can see it</label></td>
        <td class="small">${(x.boards || []).map(esc).join(', ') || '<span class="muted">-</span>'}</td></tr>`).join('');
    const boards = st.boards.map((b, i) => `<fieldset class="v53-board${b.archived ? ' v53-archived' : ''}" data-i="${i}">
        <legend>${esc(b.name || 'New dashboard')}${b.archived ? ' <span class="tag">archived</span>' : ''}</legend>
        <div class="v53-board-grid">
          <label class="f">Name<input data-b="name" maxlength="60" value="${esc(b.name)}" required></label>
          <label class="f">Order<input data-b="order" type="number" min="0" max="999" value="${esc(b.order ?? i)}"></label>
          <label class="f v53-wide">Description (optional)<input data-b="description" maxlength="200" value="${esc(b.description || '')}"></label>
          <div class="f v53-wide"><span>Groups on this dashboard</span><div class="v53-groups">${g.map((x) => `<label class="v53-chk"><input type="checkbox" data-bg="${esc(x.key)}"${(b.groups || []).includes(x.key) ? ' checked' : ''}> ${esc(x.label || x.key)} <span class="small muted">(${esc(x.assets)})</span></label>`).join('')}</div></div>
          <label class="v53-chk"><input type="checkbox" data-b="visibleToUsers"${b.visibleToUsers ? ' checked' : ''}> Normal users can open this dashboard</label>
          <label class="v53-chk"><input type="checkbox" data-b="archived"${b.archived ? ' checked' : ''}> Archived (hidden, settings kept)</label>
          <div class="v53-board-actions">${b.id ? `<a class="btn" href="/dashboard?board=${encodeURIComponent(b.id)}">Open</a>` : ''}<button type="button" class="danger" data-v53-del="${i}">Remove</button></div>
        </div></fieldset>`).join('');
    return `<p class="small muted">Each <b>report group</b> (Assets &rarr; Report groups) can stay on the main dashboard or be moved to its own dashboard. A group that is <b>not counted on the main dashboard</b> is left out of the main dashboard's numbers, charts, security-testing card and recent jobs; it still appears on Assets and Findings. A group that <b>normal users cannot see</b> is hidden from them everywhere in the console, including the security-testing pages. Administrators always see everything and have an <b>All assets</b> dashboard. Dashboards are also listed in the side menu.</p>
      <p class="small muted">Not filtered: the report e-mails, which keep their own group recipients.</p>
      <h3>Groups</h3>
      <div class="tbl" data-no-enhance><table><thead><tr><th>Group</th><th class="right">Assets</th><th>Responsible</th><th>Main dashboard</th><th>Visibility</th><th>Own dashboards</th></tr></thead><tbody>${rows || '<tr><td colspan="6" class="empty">No groups.</td></tr>'}</tbody></table></div>
      <div class="row between v53-h"><h3>Dashboards</h3><button type="button" data-v53-add>Add dashboard</button></div>
      <div class="v53-boards-list">${boards || '<p class="muted small">No custom dashboards yet. Use <b>Add dashboard</b>, choose its groups, then Save.</p>'}</div>
      <p class="vc-msg v53-msg" role="alert"></p>
      <div class="adm-bar"><span class="small muted">${st.updatedAt ? `Last saved ${esc(fmt(st.updatedAt))}${st.updatedBy ? ` by ${esc(st.updatedBy)}` : ''}` : 'Not changed yet - every group is on the main dashboard and visible to everybody'}</span>
        <span class="tt-spacer"></span><button type="button" data-v53-undo>Undo changes</button><button type="button" class="primary" data-v53-save>Save</button></div>`;
  }
  function collect(sec) {
    const groups = {};
    for (const tr of $$('tbody tr[data-key]', sec)) groups[tr.dataset.key] = { inMain: $('[data-f="inMain"]', tr).checked, userVisible: $('[data-f="userVisible"]', tr).checked };
    const boards = $$('fieldset.v53-board', sec).map((fs) => {
      const b = st.boards[Number(fs.dataset.i)] || {};
      return { id: b.id || '', name: $('[data-b="name"]', fs).value.trim(), description: $('[data-b="description"]', fs).value.trim(), order: Number($('[data-b="order"]', fs).value) || 0,
        groups: $$('[data-bg]', fs).filter((c) => c.checked).map((c) => c.dataset.bg), visibleToUsers: $('[data-b="visibleToUsers"]', fs).checked, archived: $('[data-b="archived"]', fs).checked };
    });
    return { groups, boards };
  }
  function draw(sec) { sec.querySelector('.v53-body').innerHTML = adminHtml(); }
  async function loadAdmin(sec) {
    try { st = await api('/api/admin/dashboards/config'); saved = JSON.stringify(st); draw(sec); }
    catch (e) { sec.querySelector('.v53-body').innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; }
  }
  async function onAdminClick(ev, sec) {
    const b = ev.target.closest('button');
    if (!b || !st) return;
    if (b.hasAttribute('data-v53-add')) {
      const cur = collect(sec);
      st.boards = cur.boards.map((x, i) => ({ ...st.boards[i], ...x }));
      st.groups = st.groups.map((g) => ({ ...g, ...(cur.groups[g.key] || {}) }));
      st.boards.push({ id: '', name: '', description: '', groups: [], visibleToUsers: false, order: st.boards.length, archived: false });
      draw(sec);
      $$('fieldset.v53-board', sec).pop()?.querySelector('[data-b="name"]')?.focus();
    } else if (b.dataset.v53Del !== undefined) {
      const i = Number(b.dataset.v53Del);
      const name = st.boards[i]?.name || 'this dashboard';
      if (!confirm(`Remove ${name}? Its groups go back to their main-dashboard setting. (Tick "Archived" instead to keep it.)`)) return;
      const cur = collect(sec);
      st.boards = cur.boards.map((x, k) => ({ ...st.boards[k], ...x })).filter((_, k) => k !== i);
      st.groups = st.groups.map((g) => ({ ...g, ...(cur.groups[g.key] || {}) }));
      draw(sec);
    } else if (b.hasAttribute('data-v53-undo')) {
      st = JSON.parse(saved); draw(sec);
    } else if (b.hasAttribute('data-v53-save')) {
      const msg = $('.v53-msg', sec);
      const body = collect(sec);
      const bad = body.boards.find((x) => !x.name || (!x.archived && !x.groups.length));
      if (bad) { msg.textContent = !bad.name ? 'Every dashboard needs a name.' : `"${bad.name}": choose at least one group (or tick Archived).`; return; }
      const offMain = Object.entries(body.groups).filter(([, v]) => !v.inMain).map(([k]) => k);
      const onBoard = new Set(body.boards.filter((x) => !x.archived).flatMap((x) => x.groups));
      const orphan = offMain.filter((k) => !onBoard.has(k));
      if (orphan.length && !confirm(`${orphan.map(groupLabel).join(', ')} ${orphan.length > 1 ? 'are' : 'is'} not counted on the main dashboard and on no other dashboard. Save anyway?`)) return;
      b.disabled = true; msg.textContent = '';
      try {
        st = await api('/api/admin/dashboards/config', { method: 'PUT', body }); saved = JSON.stringify(st); draw(sec); toast('Dashboards saved');
        // VC_V531_SIDE: refresh the side menu at once
        $$('nav a.v53-side').forEach((a) => a.remove()); boardsP = null; sideMenu();
      } catch (e) { msg.textContent = e.message; }
      finally { b.disabled = false; }
    }
  }
  async function adminCard() {
    if (pathNow() !== '/admin') return;
    const me = await getMe();
    if (!me || me.role !== 'admin') return;
    const mount = () => {
      const feat = document.getElementById('adm-feat');
      if (!feat || document.getElementById('v53-card')) return;
      const sec = document.createElement('section');
      sec.className = 'card v53-card';
      sec.id = 'v53-card';
      sec.innerHTML = '<div class="row between"><h2>Dashboards and group visibility</h2></div><div class="v53-body"><p class="muted">Loading&hellip;</p></div>';
      (feat.closest('section.card') || feat).after(sec);
      sec.addEventListener('click', (ev) => onAdminClick(ev, sec));
      loadAdmin(sec);
      if (location.hash === '#v53-card') setTimeout(() => sec.scrollIntoView({ behavior: 'smooth', block: 'start' }), 300);
    };
    mount();
    const c = document.getElementById('content');
    if (c) new MutationObserver(mount).observe(c, { childList: true, subtree: true });
  }

  // ============================================================ 3. history: findings of a stored scan
  const SEV = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
  async function scanDialog(scanId, at, assetName) {
    const dlg = document.getElementById('dlg'), body = document.getElementById('dlg-body');
    if (!dlg || !body) return;
    const f = { severity: '', q: '', exploited: false, offset: 0 };
    body.innerHTML = `<h2>${esc(assetName || 'Asset')} - scan of ${esc(fmt(at))}</h2>
      <form class="row wrap v53-sf" novalidate>
        <label class="f">Severity<select name="severity"><option value="">Any</option>${SEV.map((s) => `<option>${s}</option>`).join('')}</select></label>
        <label class="f">Search<input name="q" placeholder="CVE or component" maxlength="100"></label>
        <label class="v53-chk v53-end"><input type="checkbox" name="exploited"> Known exploited only</label>
        <div class="row v53-end"><button type="submit" class="primary">Apply</button><button type="button" data-v53-diff>Changes vs previous scan</button></div>
      </form>
      <div class="v53-sum small muted"></div><div class="v53-list"><p class="muted">Loading&hellip;</p></div><div class="pager v53-pager"></div><div class="v53-diff"></div>`;
    const form = $('form', body);
    const load = async () => {
      const q = new URLSearchParams({ limit: '50', offset: String(f.offset) });
      if (f.severity) q.set('severity', f.severity); if (f.q) q.set('q', f.q); if (f.exploited) q.set('exploited', '1');
      try {
        const r = await api(`/api/scans/${encodeURIComponent(scanId)}/findings?${q}`);
        $('.v53-sum', body).textContent = `Stored findings of this scan: ${SEV.map((s) => `${s} ${r.bySeverity[s] || 0}`).join(' | ')}`;
        $('.v53-list', body).innerHTML = r.items.length ? `<div class="tbl" data-no-enhance><table><thead><tr><th>Priority</th><th>CVE / advisory</th><th>Severity</th><th>Component</th><th>Installed</th><th>Fixed in</th></tr></thead><tbody>${r.items.map((x) => `<tr><td>${esc(x.priority || '')}</td><td class="mono">${esc(x.cve)}${x.exploited ? ' <span class="tag kev">KEV</span>' : ''}</td><td><span class="sev ${esc(x.severity || 'Unknown')}">${esc(x.severity || 'Unknown')}</span></td><td>${esc(x.component)}</td><td class="mono">${esc(x.installedVersion || '')}</td><td class="mono">${esc(x.fixedVersion || '')} ${esc(x.kb || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No findings match.</div>';
        const end = Math.min(f.offset + 50, r.total);
        $('.v53-pager', body).innerHTML = `<span class="muted small">${r.total ? `${f.offset + 1}-${end} of ${r.total}` : '0 results'}</span>${f.offset > 0 ? '<button type="button" data-v53-prev>Previous</button>' : ''}${end < r.total ? '<button type="button" data-v53-next>Next</button>' : ''}`;
      } catch (e) { $('.v53-list', body).innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; }
    };
    form.addEventListener('submit', (ev) => { ev.preventDefault(); f.severity = form.severity.value; f.q = form.q.value.trim(); f.exploited = form.exploited.checked; f.offset = 0; load(); });
    body.addEventListener('click', async (ev) => {
      const b = ev.target.closest('button');
      if (!b) return;
      if (b.hasAttribute('data-v53-prev')) { f.offset = Math.max(0, f.offset - 50); load(); }
      else if (b.hasAttribute('data-v53-next')) { f.offset += 50; load(); }
      else if (b.hasAttribute('data-v53-diff')) {
        const box = $('.v53-diff', body);
        try {
          const x = await api(`/api/scans/${encodeURIComponent(scanId)}/diff`);
          box.innerHTML = `<h3>Changes since ${esc(fmt(x.baselineAt))}</h3>${x.feedChanged ? '<p class="tag warn">Vulnerability data changed between the scans - differences can come from new data, not only from patching.</p>' : ''}
            <h3>New (${x.new.length})</h3><div class="log">${esc(x.new.join('\n') || '-')}</div><h3>No longer detected (${x.noLongerDetected.length})</h3><div class="log">${esc(x.noLongerDetected.join('\n') || '-')}</div>`;
          box.scrollIntoView({ behavior: 'smooth', block: 'start' });
        } catch (e) { box.innerHTML = `<p class="small muted">${esc(e.status === 404 ? 'This was the first stored scan of the asset - nothing to compare with.' : e.message)}</p>`; }
      }
    });
    if (!dlg.open) dlg.showModal();
    await load();
  }
  document.addEventListener('click', (ev) => {
    const b = ev.target.closest && ev.target.closest('[data-v53-scan]');
    if (!b) return;
    ev.preventDefault();
    scanDialog(b.dataset.v53Scan, b.dataset.v53At, b.dataset.v53Asset).catch((e) => toast(e.message));
  });

  // ============================================================ start
  const start = () => {
    sideMenu();
    adminCard();
    const c = document.getElementById('content');
    if (c && pathNow() === '/dashboard') { boardsBar(); new MutationObserver(() => boardsBar()).observe(c, { childList: true, subtree: true }); }
    if (c && boardNow()) { scopeNote(); new MutationObserver(() => scopeNote()).observe(c, { childList: true }); }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
