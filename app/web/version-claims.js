/* VC VAPT update 42 - version claims (VC_VC_V42).
   1. Finding pop-up (Findings page, asset Overview list): "Report a version problem" - the user says the version is not
      present on the server, or the server already runs the current version, writes an explanation and sends it for
      approval. Earlier claims for the finding and the administrator's decision are listed in the pop-up.
   2. Admin page: "Version claims" card - Pending / Approved / Rejected / All. Approve saves the finding's review
      (normally "False positive", the user's explanation goes into the review note); Reject needs a reason.
   3. Side menu (administrators): "Approvals" with the number of pending claims.
   Needs app.js to call window.__vcOnFinding(f) from its finding pop-up (Install-Update42.ps1 adds that).
   No inline styles or scripts (page CSP). */
(() => {
  'use strict'; /* VC_VC_EXPORT */
  if (window.__vcVc) return;
  window.__vcVc = true;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  async function api(url, opts = {}) {
    const r = await fetch(url, { method: opts.method || 'GET', credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'x-api-token': token() }, body: opts.body ? JSON.stringify(opts.body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(j.error || (r.status === 404 ? 'Version claims are not switched on in the scanner backend yet' : `HTTP ${r.status}`)), { status: r.status });
    return j;
  }
  const fmt = (s) => { if (!s) return '-'; const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString(); };
  const toast = (m) => { const t = document.getElementById('toast'); if (!t) return; const d = document.createElement('div'); d.textContent = m; t.appendChild(d); setTimeout(() => d.remove(), 6000); };
  const getMe = async () => { try { return await window.__vcMe; } catch { return null; } };
  const KIND = { 'not-present': 'Version not present', 'already-current': 'Already on the current version' };
  // VC_V53_CLAIMS: waiting for further update, more information needed, deactivated after a version change
  const STATUS = { pending: ['Waiting for approval', 'warn'], approved: ['Approved', 'ok'], rejected: ['Rejected', 'fail'], waiting: ['Waiting for further update', 'info'], moreinfo: ['More information needed', 'warn'], deactivated: ['Approved - deactivated', 'fail'] };
  const OPEN = ['pending', 'waiting', 'moreinfo'];
  const shown = (c) => (c.status === 'approved' && c.isActive === false ? 'deactivated' : c.status);
  const statusTag = (s) => { const [l, c] = STATUS[s] || [s, '']; return `<span class="tag ${c}">${esc(l)}</span>`; };
  const decisionText = (c) => {
    const who = `by <b>${esc(c.decidedBy || '-')}</b> on ${esc(fmt(c.decidedAt))}${c.decisionNote ? ` - ${esc(c.decisionNote)}` : ''}`;
    if (c.status === 'approved') return `Approved ${who}${c.isActive === false ? `<br><b>Deactivated</b> ${esc(fmt(c.deactivatedAt))}: ${esc(c.deactivatedReason || '')}${c.detectedVersion ? ` (scan found <span class="mono">${esc(c.detectedVersion)}</span>)` : ''}` : ''}`;
    if (c.status === 'rejected') return `Rejected ${who}`;
    if (c.status === 'waiting') return `Waiting for further update - ${who}${c.expectedVersion ? `<br>Expected version: <span class="mono">${esc(c.expectedVersion)}</span>` : ''}${c.nextReviewAt ? ` &middot; next review ${esc(c.nextReviewAt)}` : ''}${c.vendorReference ? `<br>Vendor reference: ${esc(c.vendorReference)}` : ''}`;
    if (c.status === 'moreinfo') return `The administrator needs more information - ${who}`;
    return '';
  };
  const NAME_KEY = 'vc-vc-name';
  const remembered = () => { try { return localStorage.getItem(NAME_KEY) || ''; } catch { return ''; } };

  // ================================================================ 1. finding pop-up
  const claimItem = (c) => `<li class="vc-item vc-${esc(c.status)}">
      <div class="vc-item-head">${statusTag(shown(c))}<b>${esc(KIND[c.kind] || c.kind)}</b>${c.actualVersion ? `<span class="small muted">installed: <span class="mono">${esc(c.actualVersion)}</span></span>` : ''}<span class="vc-sp"></span><span class="small muted">${esc(c.name)} &middot; ${esc(fmt(c.createdAt))}</span></div>
      <p class="vc-comment">${esc(c.comment)}</p>
      ${c.status !== 'pending' && decisionText(c) ? `<p class="small muted vc-decision">${decisionText(c)}</p>` : ''}
      ${c.status === 'moreinfo' ? `<form class="vc-reply" data-vc-reply="${esc(c.id)}" novalidate><label class="f">Information for the administrator<textarea name="comment" rows="2" maxlength="1000" placeholder="Answer the administrator's question"></textarea></label><div class="vc-actions"><button type="submit" class="primary">Send information</button></div></form>` : ''}</li>`;

  function boxHtml(f) {
    return `<div class="vc-head"><h3>Version check</h3><span class="small muted">Is this finding wrong for this server? Tell the administrator.</span><span class="vc-sp"></span>
        <button type="button" class="vc-open" data-vc-open hidden>Report a version problem</button></div>
      <div class="vc-list"><p class="small muted">Loading&hellip;</p></div>
      <form class="vc-form" hidden novalidate>
        <fieldset class="vc-kinds"><legend>What is wrong with this finding?</legend>
          <label class="vc-kind"><input type="radio" name="kind" value="not-present"><span class="vc-kind-text"><b>Version not present</b><span class="small muted">${esc(f.component || 'This component')} <span class="mono">${esc(f.installedVersion || '')}</span> is not installed on this server.</span></span></label>
          <label class="vc-kind"><input type="radio" name="kind" value="already-current"><span class="vc-kind-text"><b>Already on the current version</b><span class="small muted">The server already runs a current / fixed version${f.fixedVersion ? ` (fixed in <span class="mono">${esc(f.fixedVersion)}</span>)` : ''}.</span></span></label>
        </fieldset>
        <div class="vc-grid2">
          <label class="f vc-actual" hidden>Version actually installed<input name="actualVersion" maxlength="120" autocomplete="off" placeholder="e.g. 10.0.20348.2849"></label>
          <label class="f">Your name<input name="reporter" maxlength="80" autocomplete="name" placeholder="Name and department"></label>
        </div>
        <label class="f">Explanation for the administrator<textarea name="comment" rows="3" maxlength="2000" placeholder="How did you check? e.g. Programs and Features, 'winver', the vendor's console, removed on 28 Nov ..."></textarea></label>
        <p class="vc-msg" role="alert"></p>
        <div class="vc-actions"><button type="button" data-vc-cancel>Cancel</button><button type="submit" class="primary">Send for approval</button></div>
      </form>`;
  }

  async function bindBox(box, f) {
    const list = box.querySelector('.vc-list'), form = box.querySelector('form'), open = box.querySelector('[data-vc-open]'), msg = box.querySelector('.vc-msg');
    const el = (n) => form.elements.namedItem(n);
    const me = await getMe();
    el('reporter').value = remembered() || (me && me.role === 'admin' ? me.user : '');
    const refresh = async () => {
      try {
        const q = new URLSearchParams({ assetId: f.assetId, cve: f.cve || '', component: f.component || '' });
        const r = await api(`/api/version-claims?${q}`);
        const items = r.items || [];
        list.innerHTML = items.length ? `<ul class="vc-items">${items.map(claimItem).join('')}</ul>` : '<p class="small muted">No version claim has been sent for this finding.</p>';
        const pending = items.some((c) => OPEN.includes(c.status));
        open.hidden = pending || !form.hidden;
        if (pending) form.hidden = true;
      } catch (e) {
        list.innerHTML = `<p class="small muted">${esc(e.message)}</p>`;
        open.hidden = e.status === 404 || !form.hidden;
      }
    };
    open.addEventListener('click', () => { form.hidden = false; open.hidden = true; form.querySelector('input[name=kind]').focus(); });
    form.querySelector('[data-vc-cancel]').addEventListener('click', () => { form.hidden = true; open.hidden = false; msg.textContent = ''; });
    form.addEventListener('change', () => {
      const k = form.querySelector('input[name=kind]:checked')?.value;
      box.querySelector('.vc-actual').hidden = k !== 'already-current';
    });
    list.addEventListener('submit', async (ev) => { // VC_V53_CLAIMS: answer "more information needed"
      const rf = ev.target.closest('form[data-vc-reply]');
      if (!rf) return;
      ev.preventDefault();
      const text1 = rf.elements.namedItem('comment').value.trim();
      const name = el('reporter').value.trim() || remembered();
      if (text1.length < 5) { toast('Write the information the administrator asked for'); return; }
      if (name.length < 2) { toast('Enter your name in the claim form first'); form.hidden = false; el('reporter').focus(); return; }
      const btn = rf.querySelector('button[type=submit]'); btn.disabled = true;
      try { await api('/api/version-claims/reply', { method: 'POST', body: { id: rf.dataset.vcReply, comment: text1, name } }); toast('Sent to the administrator'); await refresh(); }
      catch (e) { toast(e.message); btn.disabled = false; }
    });
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      msg.textContent = '';
      const kind = form.querySelector('input[name=kind]:checked')?.value;
      const comment = el('comment').value.trim(), name = el('reporter').value.trim(), actual = el('actualVersion').value.trim();
      if (!kind) { msg.textContent = 'Choose what is wrong with this finding.'; return; }
      if (kind === 'already-current' && !actual) { msg.textContent = 'Enter the version that is actually installed.'; el('actualVersion').focus(); return; }
      if (name.length < 2) { msg.textContent = 'Enter your name.'; el('reporter').focus(); return; }
      if (comment.length < 10) { msg.textContent = 'Explain how you checked (at least 10 characters).'; el('comment').focus(); return; }
      const btn = form.querySelector('button[type=submit]');
      btn.disabled = true; btn.textContent = 'Sending...';
      try {
        await api('/api/version-claims', { method: 'POST', body: {
          kind, comment, name, actualVersion: kind === 'already-current' ? actual : '',
          assetId: f.assetId, assetName: f.assetName || (document.getElementById('title')?.textContent || ''),
          cve: f.cve, component: f.component, installedVersion: f.installedVersion || '', fixedVersion: f.fixedVersion || '',
        } });
        try { localStorage.setItem(NAME_KEY, name); } catch { /* ignore */ }
        form.reset(); el('reporter').value = name; form.hidden = true;
        box.querySelector('.vc-actual').hidden = true;
        toast('Sent to the administrator for approval');
        await refresh();
      } catch (e) { msg.textContent = e.message; }
      finally { btn.disabled = false; btn.textContent = 'Send for approval'; }
    });
    await refresh();
  }

  window.__vcOnFinding = (f) => {
    const body = document.getElementById('dlg-body');
    if (!body || !f || !f.assetId) return;
    body.querySelector('#vc-box')?.remove();
    const box = document.createElement('section');
    box.id = 'vc-box';
    box.className = 'vc-box';
    box.innerHTML = boxHtml(f);
    const reviews = body.querySelector('#rv')?.closest('[data-feature]');
    if (reviews) reviews.before(box); else body.appendChild(box);
    bindBox(box, f).catch(() => {});
  };

  // ================================================================ 2. Admin page card
  let claims = [], filter = 'pending', reviewStates = null, page = 1, search = '';
  const FILTERS = { pending: 'Pending', waiting: 'Waiting for update', moreinfo: 'More info', active: 'Approved (active)', deactivated: 'Deactivated', rejected: 'Rejected', all: 'All' };
  const matchFilter = (c) => filter === 'all' || (filter === 'active' ? c.status === 'approved' && c.isActive !== false : filter === 'deactivated' ? shown(c) === 'deactivated' : c.status === filter);
  const matchSearch = (c) => !search || [c.assetName, c.assetId, c.cve, c.component, c.name, c.installedVersion, c.actualVersion, c.decidedBy].join(' ').toLowerCase().includes(search);
  const card = () => document.getElementById('vc-card');

  const adminRow = (c) => `<tr>
      <td class="nowrap small">${esc(fmt(c.createdAt))}</td>
      <td><a href="/assets/${esc(c.assetId)}">${esc(c.assetName || c.assetId)}</a></td>
      <td><span class="mono">${esc(c.cve)}</span><div class="small muted">${esc(c.component)} <span class="mono">${esc(c.installedVersion)}</span>${c.fixedVersion ? ` &rarr; <span class="mono">${esc(c.fixedVersion)}</span>` : ''}</div></td>
      <td>${esc(KIND[c.kind] || c.kind)}${c.actualVersion ? `<div class="small muted">installed: <span class="mono">${esc(c.actualVersion)}</span></div>` : ''}</td>
      <td><p class="vc-comment vc-cell">${esc(c.comment)}</p></td>
      <td>${esc(c.name)}${c.ip ? `<div class="small muted">${esc(c.ip)}</div>` : ''}</td>
      <td>${statusTag(shown(c))}${c.status !== 'pending' ? `<div class="small muted">${decisionText(c)}${c.reviewStatus ? `<br>review: ${esc(c.reviewStatus)}` : ''}</div>` : ''}</td>
      <td class="vc-acts">${OPEN.includes(c.status) ? `<button type="button" class="primary" data-vc-do="approved" data-id="${esc(c.id)}">Approve</button><button type="button" data-vc-do="waiting" data-id="${esc(c.id)}">Waiting for update</button><button type="button" data-vc-do="moreinfo" data-id="${esc(c.id)}">Ask for info</button><button type="button" class="danger" data-vc-do="rejected" data-id="${esc(c.id)}">Reject</button>`
        : c.status === 'approved' ? (c.isActive === false ? `<button type="button" data-vc-on="1" data-id="${esc(c.id)}">Reactivate</button>` : `<button type="button" class="danger" data-vc-on="0" data-id="${esc(c.id)}">Deactivate</button>`) : ''}
        <button type="button" class="link" data-vc-hist="${esc(c.id)}">History</button></td></tr>`;

    const PAGE_SIZE = 20; // VC_VC_EXPORT: rows per page in the Version claims card
    function renderAdmin() {
      const sec = card();
      if (!sec) return;
      const pn = claims.filter((c) => c.status === 'pending').length;
      sec.querySelector('[data-vc-pn]').textContent = String(pn);
      sec.querySelectorAll('[data-vc-filter]').forEach((b) => { const on = b.dataset.vcFilter === filter; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
      const rows = claims.filter((c) => matchFilter(c) && matchSearch(c));
      sec.querySelectorAll('[data-vc-n]').forEach((x) => { const k = x.dataset.vcN; const keep = filter; filter = k; x.textContent = String(claims.filter(matchFilter).length); filter = keep; });
      const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
      if (page > pages) page = pages;
      if (page < 1) page = 1;
      const from = (page - 1) * PAGE_SIZE;
      const view = rows.slice(from, from + PAGE_SIZE);
      const pager = `<div class="row between vc-pager"><span class="small muted">Showing ${from + 1}-${from + view.length} of ${rows.length}</span><div class="row"><button type="button" class="ag-ghost" data-vc-prev${page <= 1 ? ' disabled' : ''}>Previous</button><span class="small">&nbsp;Page ${page} of ${pages}&nbsp;</span><button type="button" class="ag-ghost" data-vc-next${page >= pages ? ' disabled' : ''}>Next</button></div></div>`;
      sec.querySelector('.vc-admin-body').innerHTML = rows.length
        ? `<div data-tt-id="vc-claims-${filter}"><div class="tbl"><table><thead><tr><th>Sent</th><th>Asset</th><th>Finding</th><th>Claim</th><th>Explanation</th><th>Sent by</th><th>Status</th><th></th></tr></thead><tbody>${view.map(adminRow).join('')}</tbody></table></div></div>${pager}`
        : `<div class="empty">${search ? 'No claims match the search.' : filter === 'pending' ? 'Nothing is waiting for approval.' : 'No claims here.'}</div>`;
      updateBadge(pn);
    }
    
  async function loadAdmin() {
    const sec = card();
    if (!sec) return;
    try { const r = await api('/api/admin/version-claims'); claims = r.items || []; renderAdmin(); storageNote(r.storageText); }
    catch (e) { sec.querySelector('.vc-admin-body').innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; }
  }

  const DLG = { approved: ['Approve', 'primary', 'Note (optional)'], rejected: ['Reject', 'danger', 'Reason for rejecting (shown to the user)'],
    waiting: ['Waiting for further update', 'primary', 'What is the server waiting for? (shown to the user)'], moreinfo: ['Ask for more information', 'primary', 'What information is needed? (shown to the user)'] };
  async function decide(c, decision) {
    const approve = decision === 'approved';
    const [dTitle, dCls, dNote] = DLG[decision];
    if (approve && !reviewStates) { try { const s = await api('/api/review-states'); reviewStates = Array.isArray(s) ? s : s.states || []; } catch { reviewStates = []; } }
    const states = approve ? reviewStates : [];
    const def = states.find((s) => /false positive/i.test(s)) || states.find((s) => !/^open$/i.test(s)) || '';
    document.getElementById('vc-dlg')?.remove();
    document.body.insertAdjacentHTML('beforeend', `<dialog id="vc-dlg" class="vc-dlg" aria-labelledby="vc-dlg-t"><form id="vc-dlg-f" novalidate>
      <h3 id="vc-dlg-t">${esc(dTitle)} - version claim</h3>
      <dl class="kv vc-sum"><dt>Asset</dt><dd>${esc(c.assetName || c.assetId)}</dd>
        <dt>Finding</dt><dd><span class="mono">${esc(c.cve)}</span> - ${esc(c.component)} <span class="mono">${esc(c.installedVersion)}</span></dd>
        <dt>Claim</dt><dd><b>${esc(KIND[c.kind] || c.kind)}</b>${c.actualVersion ? ` (installed: <span class="mono">${esc(c.actualVersion)}</span>)` : ''}</dd>
        <dt>Explanation</dt><dd class="vc-comment">${esc(c.comment)}</dd><dt>Sent by</dt><dd>${esc(c.name)} &middot; ${esc(fmt(c.createdAt))}</dd></dl>
      ${approve ? (states.length
        ? `<label class="f row vc-chk"><input type="checkbox" name="setReview" checked> Update the finding's review</label>
           <label class="f">Review status<select name="reviewState">${states.map((s) => `<option${s === def ? ' selected' : ''}>${esc(s)}</option>`).join('')}</select></label>`
        : '<p class="small muted">Review states could not be loaded - only the claim is approved; set the review on the finding yourself.</p>') : ''}
      ${decision === 'waiting' ? `<div class="vc-grid2"><label class="f">Expected version (optional)<input name="expectedVersion" maxlength="120" autocomplete="off"></label><label class="f">Next review (optional)<input type="date" name="nextReviewAt"></label></div>
        <label class="f">Vendor reference / advisory link (optional)<input name="vendorReference" maxlength="400" autocomplete="off"></label>
        <p class="small muted">The finding stays <b>open</b> while the claim waits. Decide again when the update is available.</p>` : ''}
      ${approve ? '<p class="small muted">The claim is recorded for the version the scanner found. If a later scan of this server finds a different version, the claim is deactivated automatically and the group is e-mailed.</p>' : ''}
      <label class="f">${esc(dNote)}<textarea name="note" rows="3" maxlength="1000"></textarea></label>
      <p class="vc-msg" role="alert"></p>
      <div class="vc-dlg-actions"><button type="button" data-vc-x>Cancel</button><button type="submit" class="${dCls}">${esc(dTitle)}</button></div>
    </form></dialog>`);
    const dlg = document.getElementById('vc-dlg'), f = document.getElementById('vc-dlg-f');
    const el = (n) => f.elements.namedItem(n);
    dlg.querySelector('[data-vc-x]').addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => dlg.remove());
    f.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const msg = f.querySelector('.vc-msg'), btn = f.querySelector('button[type=submit]');
      const note = el('note').value.trim();
      if (!approve && note.length < 3) { msg.textContent = 'Write a short note for the user.'; el('note').focus(); return; }
      btn.disabled = true; msg.textContent = '';
      try {
        let reviewSaved = false, reviewStatus = '';
        if (approve && el('setReview') && el('setReview').checked && el('reviewState')) {
          const me = await getMe();
          reviewStatus = el('reviewState').value;
          const rn = `[Version claim approved] ${KIND[c.kind] || c.kind}${c.actualVersion ? ` - installed: ${c.actualVersion}` : ''}. ${c.comment} (reported by ${c.name}; approved by ${(me && me.user) || 'administrator'}${note ? `: ${note}` : ''})`.slice(0, 2000);
          await api('/api/reviews', { method: 'POST', body: { assetId: c.assetId, cve: c.cve, component: c.component, status: reviewStatus, note: rn } });
          reviewSaved = true;
        }
        const extra = decision === 'waiting' ? { expectedVersion: el('expectedVersion').value.trim(), nextReviewAt: el('nextReviewAt').value, vendorReference: el('vendorReference').value.trim() } : {};
        await api('/api/admin/version-claims/decide', { method: 'POST', body: { id: c.id, decision, note, reviewSaved, reviewStatus, ...extra } });
        dlg.close();
        toast(approve ? `Approved${reviewSaved ? ` - finding marked "${reviewStatus}"` : ''}` : decision === 'rejected' ? 'Claim rejected' : decision === 'waiting' ? 'Marked as waiting for further update' : 'Asked the user for more information');
        await loadAdmin();
      } catch (e) { msg.textContent = e.message; btn.disabled = false; }
    });
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    el('note').focus();
  }

    async function downloadClaims(btn) { // VC_VC_EXPORT: one .xlsx, three sheets (Approved / Rejected / Pending)
      const label = btn.textContent;
      btn.disabled = true; btn.textContent = 'Preparing...';
      try {
        const r = await fetch('/api/admin/version-claims/export', { credentials: 'same-origin', headers: { 'x-api-token': token() } });
        if (!r.ok) { const j = await r.json().catch(() => ({})); throw new Error(j.error || `HTTP ${r.status}`); }
        const blob = await r.blob();
        const m = /filename="?([^";]+)"?/.exec(r.headers.get('Content-Disposition') || '');
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = m ? m[1] : 'vapt-version-claims.xlsx';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
        toast('Excel downloaded');
      } catch (e) { toast('Download failed: ' + e.message); }
      finally { btn.disabled = false; btn.textContent = label; }
    }
    function onAdminClick(ev) {
      const b = ev.target.closest('button');
      if (!b) return;
      if (b.dataset.vcFilter) { filter = b.dataset.vcFilter; page = 1; renderAdmin(); }
      else if (b.hasAttribute('data-vc-prev')) { page -= 1; renderAdmin(); }
      else if (b.hasAttribute('data-vc-next')) { page += 1; renderAdmin(); }
      else if (b.hasAttribute('data-vc-download')) downloadClaims(b);
      else if (b.hasAttribute('data-vc-refresh')) loadAdmin();
      else if (b.dataset.vcDo) { const c = claims.find((x) => x.id === b.dataset.id); if (c) decide(c, b.dataset.vcDo); }
      else if (b.dataset.vcOn !== undefined) { const c = claims.find((x) => x.id === b.dataset.id); if (c) toggleActive(c, b.dataset.vcOn === '1'); }
      else if (b.dataset.vcHist) { const c = claims.find((x) => x.id === b.dataset.vcHist); if (c) claimHistory(c); }
    }
    // VC_V53_CLAIMS: deactivate / reactivate an approved claim
    function toggleActive(c, on) {
      document.getElementById('vc-dlg')?.remove();
      document.body.insertAdjacentHTML('beforeend', `<dialog id="vc-dlg" class="vc-dlg"><form id="vc-dlg-f" novalidate>
        <h3>${on ? 'Reactivate' : 'Deactivate'} version claim</h3>
        <dl class="kv vc-sum"><dt>Asset</dt><dd>${esc(c.assetName || c.assetId)}</dd><dt>Finding</dt><dd><span class="mono">${esc(c.cve)}</span> - ${esc(c.component)} <span class="mono">${esc(c.installedVersion)}</span></dd>
          ${c.deactivatedReason ? `<dt>Deactivated</dt><dd>${esc(c.deactivatedReason)}</dd>` : ''}</dl>
        <p class="small muted">${on ? 'The claim hides this CVE again from the next scan on.' : 'The claim stops hiding this CVE from the next scan on. Its history is kept.'}</p>
        <label class="f">${on ? 'Note (optional)' : 'Reason'}<textarea name="note" rows="3" maxlength="400"></textarea></label>
        <p class="vc-msg" role="alert"></p>
        <div class="vc-dlg-actions"><button type="button" data-vc-x>Cancel</button><button type="submit" class="${on ? 'primary' : 'danger'}">${on ? 'Reactivate' : 'Deactivate'}</button></div></form></dialog>`);
      const dlg = document.getElementById('vc-dlg'), f = document.getElementById('vc-dlg-f');
      dlg.querySelector('[data-vc-x]').addEventListener('click', () => dlg.close());
      dlg.addEventListener('close', () => dlg.remove());
      f.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const note = f.elements.namedItem('note').value.trim(), msg = f.querySelector('.vc-msg');
        if (!on && note.length < 3) { msg.textContent = 'Give a reason.'; return; }
        try { await api('/api/admin/version-claims/active', { method: 'POST', body: { id: c.id, active: on, note } }); dlg.close(); toast(on ? 'Claim reactivated' : 'Claim deactivated'); await loadAdmin(); }
        catch (e) { msg.textContent = e.message; }
      });
      if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    }
    const EV = { approved: 'Approved', rejected: 'Rejected', waiting: 'Waiting for further update', moreinfo: 'More information requested', note: 'Information added by the user',
      deactivated_manual: 'Deactivated by an administrator', deactivated_version_change: 'Deactivated - version changed on the server', reactivated: 'Reactivated' };
    async function claimHistory(c) {
      let items = [];
      try { items = (await api(`/api/admin/version-claims/events?id=${encodeURIComponent(c.id)}`)).items || []; } catch (e) { toast(e.message); return; }
      document.getElementById('vc-dlg')?.remove();
      document.body.insertAdjacentHTML('beforeend', `<dialog id="vc-dlg" class="vc-dlg"><div><h3>History - ${esc(c.cve)} on ${esc(c.assetName || c.assetId)}</h3>
        <p class="small muted">Sent ${esc(fmt(c.createdAt))} by ${esc(c.name)}.</p>
        ${items.length ? `<ul class="vc-items">${items.map((x) => `<li class="vc-item"><div class="vc-item-head"><b>${esc(EV[x.type] || x.type)}</b><span class="vc-sp"></span><span class="small muted">${esc(x.actor || '')} &middot; ${esc(fmt(x.at))}</span></div>
          ${x.oldVersion || x.newVersion ? `<p class="small">Version: <span class="mono">${esc(x.oldVersion || '-')}</span> &rarr; <span class="mono">${esc(x.newVersion || '-')}</span></p>` : ''}${x.note ? `<p class="vc-comment">${esc(x.note)}</p>` : ''}</li>`).join('')}</ul>` : '<p class="muted">No history recorded yet (history starts with update 53).</p>'}
        <div class="vc-dlg-actions"><button type="button" data-vc-x>Close</button></div></div></dialog>`);
      const dlg = document.getElementById('vc-dlg');
      dlg.querySelector('[data-vc-x]').addEventListener('click', () => dlg.close());
      dlg.addEventListener('close', () => dlg.remove());
      if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    }
    
  async function adminCard() {
    if (((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/') !== '/admin') return;
    const me = await getMe();
    if (!me || me.role !== 'admin') return;
    const mount = () => {
      const feat = document.getElementById('adm-feat');
      if (!feat || card()) return;
      const sec = document.createElement('section');
      sec.className = 'card vc-card';
      sec.id = 'vc-card';
      sec.innerHTML = `<div class="row between"><h2>Vulnerability approvals</h2><div class="row vc-tools">
          <div class="ag-seg vc-seg" role="group" aria-label="Show">${Object.entries(FILTERS).map(([k, l]) => `<button type="button" data-vc-filter="${k}">${l}${k === 'pending' ? ' <b class="ag-count" data-vc-pn>0</b>' : ` <b class="ag-count" data-vc-n="${k}">0</b>`}</button>`).join('')}</div>
          <input type="search" class="vc-search" placeholder="Search asset, CVE, component, person" aria-label="Search claims" maxlength="80">
          <button type="button" class="ag-ghost" data-vc-download title="Download all claims as Excel (Approved, Rejected, Pending sheets)">Download Excel</button> <button type="button" class="ag-ghost" data-vc-refresh>Refresh</button></div></div>
        <p class="small muted">Users report findings whose version is not on the server, or where the server already runs the current version. <b>Approve</b> marks the finding with the review status you choose (normally False positive) and keeps the user's explanation in the review note. <b>Waiting for update</b> keeps the finding open until the vendor update is available. <b>Ask for info</b> sends the claim back to the user. <b>Reject</b> keeps the finding open and shows your reason to the user. An approved claim is <b>deactivated automatically</b> when a later scan of that server finds a different version; the server group is e-mailed.</p>
        <div class="vc-admin-body"><p class="muted">Loading&hellip;</p></div>`;
      (feat.closest('section.card') || feat).after(sec);
      sec.addEventListener('click', onAdminClick);
      sec.querySelector('.vc-search').addEventListener('input', (ev) => { search = ev.target.value.trim().toLowerCase(); page = 1; renderAdmin(); });
      loadAdmin();
      if (location.hash === '#vc-card') setTimeout(() => sec.scrollIntoView({ behavior: 'smooth', block: 'start' }), 300);
    };
    mount();
    const c = document.getElementById('content');
    if (c) new MutationObserver(mount).observe(c, { childList: true, subtree: true });
    window.addEventListener('hashchange', () => { if (location.hash === '#vc-card') card()?.scrollIntoView({ behavior: 'smooth', block: 'start' }); });
  }

  // ================================================================ 3. pending count on the "Admin" menu item (VC_VC_V43)
  // There is no separate "Approvals" tab: claims are approved in the "Version claims" card on the Admin page.
  function updateBadge(n) {
    const b = document.querySelector('.side nav a[data-nav="admin"] .vc-badge');
    if (!b) return;
    b.textContent = String(n);
    b.hidden = !n;
  }
  function storageNote(text) {
    const sec = card();
    if (!sec || !text) return;
    let p = sec.querySelector('.vc-store');
    if (!p) { p = document.createElement('p'); p.className = 'small muted vc-store'; sec.querySelector('.vc-admin-body').before(p); }
    p.textContent = 'Stored in: ' + text;
  }
  async function navBadge() {
    const me = await getMe();
    if (!me || me.role !== 'admin') return;
    const nav = document.querySelector('.side nav');
    const adminLink = nav && nav.querySelector('a[data-nav="admin"]');
    if (!adminLink) return;
    nav.querySelectorAll('a[data-nav="approvals"]').forEach((x) => x.remove());
    if (!adminLink.querySelector('.vc-badge')) adminLink.insertAdjacentHTML('beforeend', ' <span class="vc-badge" hidden>0</span>');
    try { const r = await api('/api/version-claims/count'); updateBadge(Number(r.pending) || 0); } catch { /* count not available */ }
  }

  const start = () => { navBadge(); adminCard(); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
