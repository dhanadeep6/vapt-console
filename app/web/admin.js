/* VC VAPT - role, feature access and the Admin page (VC_ADMIN_V30, sign-in for everyone VC_AUTH_V51).
   Loaded FIRST (before app.js). It:
   - asks the server who is signed in (GET /api/me) and exposes the answer as window.__vcMe (a Promise)
   - marks <html data-role="admin|user" data-off="feature keys switched off"> so admin.css can hide controls
   - shows the signed-in person, the role and Sign out in the left menu
   - renders /admin: the administration panel for administrators
   VAPT_AUTH_MODE=local: update 30 behaviour (local administrator accounts).
   No inline styles or scripts (the page's security policy blocks them). */
(() => {
  'use strict';
  if (window.__vcAdmin) return;
  window.__vcAdmin = true;
  const root = document.documentElement;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  const loginPage = () => ((window.__VC_CONFIG && window.__VC_CONFIG.login && window.__VC_CONFIG.login.page) || '/login');
  /** Where to send a signed-out user (also used by app.js and requests.js on HTTP 401). */
  window.__vcLoginUrl = (reason = 'expired') => {
    const next = `${(location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/")}${location.search}`;
    return `${loginPage()}?reason=${encodeURIComponent(reason)}&next=${encodeURIComponent(/^\/(login|admin\/login)/i.test(next) ? '/dashboard' : next)}`;
  };
  async function api(url, opts = {}) {
    const r = await fetch(url, { method: opts.method || 'GET', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'x-api-token': token() }, body: opts.body ? JSON.stringify(opts.body) : undefined });
    const d = (r.headers.get('content-type') || '').includes('json') ? await r.json() : null;
    if (!r.ok) throw Object.assign(new Error((d && d.error) || `${r.status} ${r.statusText}`), { status: r.status });
    return d;
  }
  const fmt = (s) => { if (!s) return '-'; const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString(); };
  const toast = (m) => { const t = document.getElementById('toast'); if (!t) return; const d = document.createElement('div'); d.textContent = m; t.appendChild(d); setTimeout(() => d.remove(), 6000); };

  // ---------------------------------------------------------------- role + feature access
  function apply(me) {
    root.dataset.role = me && me.role === 'admin' ? 'admin' : 'user';
    root.dataset.auth = 'local';
    const off = me && me.role !== 'admin' && me.features ? Object.keys(me.features).filter((k) => me.features[k] === false) : [];
    root.dataset.off = off.join(' ');
    sideRole(me);
  }
  function sideRole(me) {
    const box = document.getElementById('side-role');
    if (!box) return;
    if (me && me.user) {
      const admin = me.role === 'admin';
      box.innerHTML = `<div class="sr-line"><span class="sr-dot${admin ? ' sr-admin' : ''}" aria-hidden="true"></span><span>${admin ? 'Administrator' : esc(me.role)}</span></div>`
        + `<div class="sr-name" title="${esc(me.user)}">${esc(me.name || me.user)}</div>${me.name && me.name !== me.user ? `<div class="sr-name sr-id">${esc(me.user)}</div>` : ''}`
        + '<button type="button" class="sr-btn" data-adm-logout>Sign out</button>';
    } else {
      box.innerHTML = `<div class="sr-line"><span class="sr-dot" aria-hidden="true"></span><span>Not signed in</span></div><a class="sr-btn" href="${esc(window.__vcLoginUrl('signin'))}">Sign in</a>`;
    }
  }
  async function logout() {
      try { await api('/api/auth/logout', { method: 'POST' }); } catch { /* signed out anyway */ }
      location.href = `${loginPage()}?reason=signedout`;
  }
  document.addEventListener('click', (ev) => { if (ev.target.closest && ev.target.closest('[data-adm-logout]')) { ev.preventDefault(); logout(); } });
  window.__vcMe = api('/api/me').then((me) => { apply(me); return me; }, () => { const me = { role: 'user', features: null }; apply(me); return me; });
  const start = () => window.__vcMe.then(sideRole);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();

  // ---------------------------------------------------------------- /admin page (called by app.js's router)
  const $ = (s, r = document) => r.querySelector(s);
  function title(t, crumb, actions = '') {
    $('#title').textContent = t; $('#crumb').textContent = crumb; $('#top-actions').innerHTML = actions;
    document.title = `${t} | VAPT Console`;
  }
  const card = (h, body, extra = '', attrs = '') => `<section class="card"${attrs}>${h ? `<div class="row between"><h2>${esc(h)}</h2><div class="row">${extra}</div></div>` : ''}${body}</section>`;
  async function adminPage() {
    const me = await window.__vcMe;
    const content = $('#content');
    if (!me || me.role !== 'admin') return localLoginPage(content, me);
    title('Administration', 'System', '<button type="button" data-adm-logout>Sign out</button>');
    content.innerHTML = `<div class="adm-hello"><span class="sr-dot sr-admin" aria-hidden="true"></span><span>Signed in as <b>${esc(me.name || me.user)}</b>${me.name && me.name !== me.user ? ` (${esc(me.user)})` : ''} &middot; session ends ${esc(fmt(me.expiresAt))}</span></div>`
      + card('Console health', '<div id="readiness" class="health-grid" aria-live="polite">Checking services…</div><nav class="admin-links"><a href="/feeds">Manage feeds</a><a href="#v54-audit">Security audit</a><a href="#adm-users">Accounts</a><a href="#adm-act">Activity</a></nav>')
      + '<div id="audit-slot"></div>'
      + card('Software bill of materials', '<p id="sbom-summary" aria-live="polite">Checking inventory…</p><p class="small muted">Import a CycloneDX 1.x or SPDX 2.x JSON inventory. Limit 2 MB and 5,000 components. Importing does not run a vulnerability scan.</p><form id="sbom-form" class="row wrap"><input name="inventory" aria-label="SBOM JSON" type="file" accept=".json" required><button type="submit">Import inventory</button><a href="/api/admin/sbom" download="inventory.json">Download inventory</a></form>')
      + card('Local accounts', '<div id="adm-users"><p class="muted">Loading…</p></div>')
      + '<section class="card"><details><summary>Feature permissions for non-administrators</summary><div id="adm-feat"></div></details></section>'
      + card('Recent administrator and sign-in activity', '<div id="adm-act"><p class="muted">Loading&hellip;</p></div>');
    const inventory = $('#sbom-summary');
    const showInventory = data => {
      inventory.textContent = data.digest ?
        [data.format, data.count+' components',data.missingVersions+' missing versions',data.duplicates+' duplicates',data.skipped+' skipped',fmt(data.importedAt)].join(' · ') :
        'No inventory imported.';
    };
    api('/api/admin/sbom').then(showInventory).catch(()=>{inventory.textContent='Inventory unavailable';});
    $('#sbom-form').addEventListener('submit',async ev=>{
      ev.preventDefault();
      const file=ev.target.elements.inventory.files[0];
      if (!file || file.size>2000000) return toast('Choose a JSON file up to 2 MB.');
      try {
        const data=JSON.parse(await file.text());
        if (!confirm('Replace the current SBOM inventory?')) return;
        showInventory(await api('/api/admin/sbom',{method:'POST',body:data}));
        ev.target.reset();
      } catch(e) { toast(e.message); }
    });
    const panel = document.getElementById('readiness');
    try {
      const info = await api('/api/admin/readiness');
      const rows = [
        ['Record storage', info.storage === 'mssql' ? 'SQL Server' : 'SQLite', 'ready'],
        ['Vulnerability feeds', info.feed, info.feed.startsWith('Published') ? 'ready' : 'attention'],
        ['Deep scan', info.deepScan, 'optional']
      ];
      panel.innerHTML = rows.map(([label,value,tone]) =>
        '<div class="health-item ' + tone + '"><span>' + label + '</span><strong>' + esc(value) + '</strong></div>').join('');
    } catch { panel.textContent = 'Status unavailable. Check server logs.'; }
    await Promise.all([features(), users(), activity()]);
  }
  function notAdmin(content, me) {
    title('Administration', 'System');
    content.innerHTML = card('', `<div class="empty"><b>Administrator role required.</b><br><span class="small muted">${me && me.user
      ? `You are signed in as ${esc(me.name || me.user)} with the <b>User</b> role. `
      : 'Sign in with your local account first.'}</span></div>${me && me.user ? '' : `<p><a class="btn primary" href="${esc(window.__vcLoginUrl('signin'))}">Sign in</a></p>`}`);
  }
  // ----- local administrator sign-in (VAPT_AUTH_MODE=local only)
  function localLoginPage(content, me) {
    title('Administrator sign-in', 'System');
    const noAdmins = me && me.hasAdmins === false;
    content.innerHTML = `<section class="card adm-login">
      <div class="adm-login-head"><span class="adm-lock" aria-hidden="true"></span><div><h2>Administrator sign-in</h2>
      <p class="small muted">Administrators can delete assets, manage report groups and responsible persons, and switch features on or off for normal users. Normal use of the console needs no sign-in.</p></div></div>
      ${noAdmins ? '<div class="banner warn">No administrator account exists yet. On the server, double-click <b>npm run admin</b> in the console folder to create the first one, then sign in here.</div>' : ''}
      <form id="adm-login" class="adm-login-form" autocomplete="on">
        <label class="f">User name<input name="username" autocomplete="username" required maxlength="64" autofocus></label>
        <label class="f">Password<input name="password" type="password" autocomplete="current-password" required maxlength="200"></label>
        <p id="adm-login-msg" class="adm-msg" role="alert"></p>
        <div class="row"><button type="submit" class="primary" id="adm-login-go">Sign in</button><a class="btn" href="/dashboard">Cancel</a></div>
      </form></section>`;
    const f = $('#adm-login');
    f.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const msg = $('#adm-login-msg'), go = $('#adm-login-go');
      msg.textContent = ''; go.disabled = true; go.textContent = 'Signing in...';
      try {
        await api('/api/admin/login', { method: 'POST', body: { username: f.username.value.trim(), password: f.password.value } });
        const next = new URLSearchParams(location.search).get('next');
        location.href = next && /^\/[A-Za-z0-9/_?=&.-]*$/.test(next) && !next.startsWith('//') ? next : '/admin';
      } catch (e) {
        msg.textContent = e.message; f.password.value = ''; f.password.focus();
        go.disabled = false; go.textContent = 'Sign in';
      }
    });
  }
  // ----- feature access
  async function features() {
    const box = $('#adm-feat');
    let st;
    try { st = await api('/api/admin/features'); } catch (e) { box.innerHTML = `<p class="tag fail">${esc(e.message)}</p>`; return; }
    const initial = new Set(st.disabled);
    box.innerHTML = `<p class="small muted">Everything is on by default. Switch a feature off to hide it from normal users <b>and</b> block it on the server. Administrators always keep every feature. Changes apply when a user opens or refreshes a page.</p>
      <div class="adm-feats">${st.list.map((f) => `<label class="adm-feat">
        <span class="adm-feat-text"><b>${esc(f.label)}</b><span class="small muted">${esc(f.desc)}</span></span>
        <span class="adm-switch"><input type="checkbox" role="switch" data-feat="${esc(f.key)}"${f.enabled ? ' checked' : ''} aria-label="${esc(f.label)} for normal users"><span class="adm-slider" aria-hidden="true"></span></span>
        <span class="adm-state" data-state="${esc(f.key)}">${f.enabled ? 'On' : 'Off'}</span></label>`).join('')}</div>
      <div class="adm-bar"><span class="small muted" id="adm-feat-info">${st.updatedAt ? `Last changed ${esc(fmt(st.updatedAt))}${st.updatedBy ? ` by ${esc(st.updatedBy)}` : ''}` : 'Never changed - all features on'}</span>
        <span class="tt-spacer"></span><button type="button" id="adm-feat-all">Turn all on</button><button type="button" id="adm-feat-undo" disabled>Undo changes</button><button type="button" class="primary" id="adm-feat-save" disabled>Save changes</button></div>`;
    const boxes = () => [...box.querySelectorAll('[data-feat]')];
    const off = () => boxes().filter((c) => !c.checked).map((c) => c.dataset.feat);
    const dirty = () => { const o = new Set(off()); return o.size !== initial.size || [...o].some((k) => !initial.has(k)); };
    const sync = () => {
      for (const c of boxes()) { const s = box.querySelector(`[data-state="${c.dataset.feat}"]`); s.textContent = c.checked ? 'On' : 'Off'; s.classList.toggle('off', !c.checked); c.closest('.adm-feat').classList.toggle('is-off', !c.checked); }
      const d = dirty(); $('#adm-feat-save').disabled = !d; $('#adm-feat-undo').disabled = !d;
      $('#adm-feat-all').disabled = !off().length;
    };
    box.onchange = (ev) => { if (ev.target.matches('[data-feat]')) sync(); };
    $('#adm-feat-all').addEventListener('click', () => { boxes().forEach((c) => { c.checked = true; }); sync(); });
    $('#adm-feat-undo').addEventListener('click', () => { boxes().forEach((c) => { c.checked = !initial.has(c.dataset.feat); }); sync(); });
    $('#adm-feat-save').addEventListener('click', async (ev) => {
      const b = ev.currentTarget; const list = off();
      if (list.length && !confirm(`Turn off ${list.length} feature(s) for normal users?\n\n${st.list.filter((f) => list.includes(f.key)).map((f) => `- ${f.label}`).join('\n')}`)) return;
      b.disabled = true; b.textContent = 'Saving...';
      try { await api('/api/admin/features', { method: 'PUT', body: { disabled: list } }); toast('Feature access saved'); await features(); }
      catch (e) { toast(e.message); b.disabled = false; b.textContent = 'Save changes'; }
    });
    sync();
  }
  // ----- local administrators (VAPT_AUTH_MODE=local)
  async function users() {
    const box = $('#adm-users');
    let list;
    try { list = await api('/api/admin/users'); } catch (e) { box.innerHTML = `<p class="tag fail">${esc(e.message)}</p>`; return; }
    const me = await window.__vcMe;
    box.innerHTML = `<div class="tbl" data-no-enhance><table><thead><tr><th>User</th><th>Access</th><th>Created</th><th>Last sign-in</th><th></th></tr></thead><tbody>
      ${list.map((u) => `<tr><td><b>${esc(u.user)}</b>${me && u.user.toLowerCase() === String(me.user).toLowerCase() ? ' <span class="tag info">you</span>' : ''}</td><td>${esc(u.role)}${u.mfa ? ' · MFA' : ''}</td><td class="small">${esc(fmt(u.createdAt))}</td><td class="small">${esc(fmt(u.lastLoginAt))}</td>
        <td class="nowrap"><button type="button" data-pw="${esc(u.user)}">Password</button> <button type="button" class="danger" data-del="${esc(u.user)}"${u.role === 'admin' && list.filter(x=>x.role==='admin').length <= 1 ? ' disabled title="The last administrator cannot be removed"' : ''}>Remove</button></td></tr>`).join('')}
      </tbody></table></div>
      <form id="adm-add" class="adm-form"><h3>Add account</h3><label class="f">Role<select name="accessRole"><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="auditor">Auditor</option><option value="admin">Administrator</option></select></label>
        <label class="f">User name<input name="username" required maxlength="64" pattern="[A-Za-z0-9._@\\-]{3,64}" title="3-64 letters, digits or . _ @ -" autocomplete="off"></label>
        <label class="f">Password<input name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password"></label>
        <label class="f">Repeat password<input name="password2" type="password" required minlength="10" maxlength="200" autocomplete="new-password"></label>
        <div class="adm-form-actions"><span class="small muted">At least 10 characters, letters and digits.</span><button type="submit" class="primary">Add account</button></div>
      </form>
      <form id="adm-pw" class="adm-form" hidden><h3>New password for <span id="adm-pw-user"></span></h3>
        <label class="f">New password<input name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password"></label>
        <label class="f">Repeat password<input name="password2" type="password" required minlength="10" maxlength="200" autocomplete="new-password"></label>
        <div class="adm-form-actions"><span class="small muted">The user is signed out everywhere after the change.</span><button type="button" id="adm-pw-cancel">Cancel</button><button type="submit" class="primary">Change password</button></div>
      </form>`;
    const add = $('#adm-add'), pw = $('#adm-pw');
    add.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (add.password.value !== add.password2.value) { toast('The passwords do not match'); add.password2.focus(); return; }
      try { const r = await api('/api/admin/users', { method: 'POST', body: { username: add.username.value.trim(), password: add.password.value, role: add.accessRole.value } }); toast(`Account ${r.user} added`); await users(); await activity(); }
      catch (e) { toast(e.message); }
    });
    pw.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (pw.password.value !== pw.password2.value) { toast('The passwords do not match'); pw.password2.focus(); return; }
      const u = pw.dataset.user;
      try {
        await api('/api/admin/users/password', { method: 'POST', body: { username: u, password: pw.password.value } });
        toast(`Password changed for ${u}`);
        if (me && u.toLowerCase() === String(me.user).toLowerCase()) { location.href = '/admin'; return; }
        await users(); await activity();
      } catch (e) { toast(e.message); }
    });
    $('#adm-pw-cancel').addEventListener('click', () => { pw.hidden = true; pw.reset(); });
    box.onclick = async (ev) => {
      const b = ev.target.closest('button'); if (!b) return;
      if (b.dataset.pw) { pw.hidden = false; pw.dataset.user = b.dataset.pw; $('#adm-pw-user').textContent = b.dataset.pw; pw.reset(); pw.password.focus(); pw.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
      else if (b.dataset.del) {
        const u = b.dataset.del;
        const self = me && u.toLowerCase() === String(me.user).toLowerCase();
        if (!confirm(`Remove the administrator "${u}"?${self ? '\n\nThis is your own account - you will be signed out.' : ''}`)) return;
        try { await api('/api/admin/users/delete', { method: 'POST', body: { username: u } }); toast(`Administrator ${u} removed`); if (self) { location.href = '/admin'; return; } await users(); await activity(); }
        catch (e) { toast(e.message); }
      }
    };
  }
  // ----- activity
  const ACTION = { 'admin.login': 'Signed in', 'admin.logout': 'Signed out', 'auth.login': 'Signed in', 'auth.logout': 'Signed out', 'auth.failed': 'Sign-in failed', 'auth.denied': 'Sign-in refused (no access)',
    'admin.features': 'Feature access changed', 'admin.user.add': 'Administrator added', 'admin.user.remove': 'Administrator removed', 'admin.user.password': 'Password changed',
    'asset.delete': 'Asset deleted', 'report-group.save': 'Group saved', 'report-group.delete': 'Group deleted / reset', 'report-group.assign': 'Assets moved to a group', 'asset.owner.assign': 'Responsible person set', 'asset.owner.clear': 'Responsible person cleared', 'asset.owner.rename': 'Responsible person renamed' };
  async function activity() {
    const box = $('#adm-act');
    try {
      const rows = await api('/api/admin/activity');
      box.innerHTML = `<div class="tbl"><table><thead><tr><th>Time</th><th>Action</th><th>Detail</th></tr></thead><tbody>${rows.length
        ? rows.map((r) => `<tr><td class="nowrap">${esc(fmt(r.ts))}</td><td>${esc(ACTION[r.action] || r.action)}</td><td class="small">${esc(r.detail)}</td></tr>`).join('')
        : '<tr><td colspan="3" class="empty">No administrator activity yet.</td></tr>'}</tbody></table></div>`;
    } catch (e) { box.innerHTML = `<p class="tag fail">${esc(e.message)}</p>`; }
  }
  window.__vcAdminPage = () => adminPage().catch((e) => { $('#content').innerHTML = card('', `<div class="empty">Could not load this page: ${esc(e.message)}</div>`); });
})();
