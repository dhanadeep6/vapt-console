/* VC VAPT - report groups, responsible persons and bulk actions in the console.
   VC_GROUP_UI_V21 VC_ASSET_OWNERS_V23 VC_RESPONSIBLE_V24 VC_GROUP_EDIT_V25 VC_GROUP_POPUP_V28 VC_ASSET_SELECT_V29
   Responsible person of an asset = assigned person if set, otherwise the group's responsible person.
   V29 (Assets list):
   - the selection is kept in memory for this browser tab, so ticks stay when you search, filter, sort or change page
   - "Selected servers" panel: every ticked asset with its group, remove one with x, or Clear
   - Group filter and an "All assets / Selected only" switch above the list
   - header checkbox ticks / unticks the rows on the current page; "Select all N matching" ticks every matching row
   - in the groups table, the asset count opens the list filtered to that group */
(() => {
  'use strict';
  if (window.__vcGroupUi) return;
  window.__vcGroupUi = true;
  const parts = (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '').split('/').filter(Boolean);
  const page = parts[0] || 'dashboard';
  if (!['assets', 'dashboard', 'findings', 'scans', 'remediation'].includes(page)) return;
  const listPage = page === 'assets' && !parts[1];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const token = () => sessionStorage.getItem('vc-token') || '';
  async function api(url, opts = {}) {
    const r = await fetch(url, { method: opts.method || 'GET', headers: { 'Content-Type': 'application/json', 'x-api-token': token() }, body: opts.body ? JSON.stringify(opts.body) : undefined });
    const d = (r.headers.get('content-type') || '').includes('json') ? await r.json() : null;
    if (!r.ok) throw new Error((d && d.error) || `${r.status} ${r.statusText}`);
    return d;
  }
  const post = (url, body) => api(url, { method: 'POST', body });
  const toast = (m) => { const t = document.getElementById('toast'); if (!t) return alert(m); const d = document.createElement('div'); d.textContent = m; t.appendChild(d); setTimeout(() => d.remove(), 6000); };
  const reload = (m) => { if (m) toast(m); setTimeout(() => location.reload(), 450); };
  let data = null;
  let me = null; const isAdmin = () => !!(me && me.role === 'admin'); // VC_ADMIN_V30
  const who = (g) => g.responsible || g.person || g.owner || '';
  const chip = (g) => `<span class="grp-chip" title="Report group${g.moved ? ' (moved here in the console)' : g.by ? ` (matched by ${esc(g.by)})` : ''}${who(g) ? ` - responsible: ${esc(who(g))}${g.person ? ' (assigned to this asset)' : ' (group)'}` : ''}">${esc(g.label)}${who(g) ? `<b>${esc(who(g))}</b>` : ''}</span>`;
  const groupOptions = (sel, auto) => `${auto ? `<option value="">${esc(auto)}</option>` : ''}${data.groups.map((g) => `<option value="${esc(g.key)}"${g.key === sel ? ' selected' : ''}>${esc(g.label)}${g.owner ? ` - ${esc(g.owner)}` : ''}</option>`).join('')}`;
  const peopleList = (id) => `<datalist id="${id}">${(data.people || []).map((p) => `<option value="${esc(p.name)}">`).join('')}${[...new Set(data.groups.map((g) => g.owner).filter(Boolean))].map((n) => `<option value="${esc(n)}">`).join('')}</datalist>`;
  const fillMail = (nameInput, mailInput) => nameInput.addEventListener('change', () => { const p = (data.people || []).find((x) => x.name.toLowerCase() === nameInput.value.trim().toLowerCase()); if (p && !mailInput.value) mailInput.value = p.email; });

  // ---------- persistent selection + view (VC_ASSET_SELECT_V29) ----------
  const SEL_KEY = 'vc-asset-sel', VIEW_KEY = 'vc-asset-view';
  const readJson = (k, d) => { try { const v = JSON.parse(sessionStorage.getItem(k) || 'null'); return v ?? d; } catch { return d; } };
  const writeJson = (k, v) => { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch { /* ignore */ } };
  const sel = new Set((readJson(SEL_KEY, []) || []).filter((x) => typeof x === 'string'));
  const view = Object.assign({ group: '', only: false }, readJson(VIEW_KEY, {}));
  { const g = new URLSearchParams(location.search).get('group'); if (g !== null) { view.group = g; view.only = false; } }
  const saveSel = () => writeJson(SEL_KEY, [...sel]);
  const saveView = () => writeJson(VIEW_KEY, view);
  const boxes = () => [...document.querySelectorAll('#content input.sel')];
  const listTable = () => document.querySelector('#content input.sel')?.closest('table') || null;
  const rowMap = () => new Map(boxes().map((c) => [c.value, c.closest('tr')]));
  const selIds = () => [...sel];
  const nameOf = (id) => data?.assets?.[id]?.name || document.querySelector(`#content td a[href="/assets/${CSS.escape(id)}"]`)?.textContent || id;
  const groupOf = (id) => data?.assets?.[id] || null;
  const shownRows = () => boxes().filter((c) => !c.closest('tr').hidden);
  /** Ticks every checkbox that is in the selection, including rows hidden by search / filters / paging. */
  function syncBoxes() { for (const c of boxes()) c.checked = sel.has(c.value); }
  /** Clears the selection after a successful bulk action, then reloads. */
  function finish(msg) { sel.clear(); saveSel(); view.only = false; saveView(); reload(msg); }

  /** Applies the Group filter and the "Selected only" view to the list (through table-tools when present). */
  function applyView() {
    const t = listTable();
    if (!t) return;
    if (view.only && !sel.size) view.only = false;
    if (view.group && data && !data.groups.some((g) => g.key === view.group)) view.group = '';
    saveView();
    const active = !!(view.group || view.only);
    const pred = active ? (tr) => {
      const c = tr.querySelector('input.sel');
      if (!c) return true;
      if (view.group && groupOf(c.value)?.key !== view.group) return false;
      if (view.only && !sel.has(c.value)) return false;
      return true;
    } : null;
    if (t._tt && typeof t._tt.setExtra === 'function') { t._agExtra = true; t._tt.setExtra(pred); } // fires tt:applied -> syncBoxes + refresh
    else { for (const c of boxes()) { const tr = c.closest('tr'); tr.hidden = !!pred && !pred(tr); } syncBoxes(); refresh(); }
  }

  /** Updates counters, buttons, the header checkbox and the Selected servers panel. */
  function refresh() {
    const n = sel.size;
    const text = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = v; };
    text('own-count', `${n} selected`);
    text('ag-seln', String(n));
    const cg = document.getElementById('cg-open'); if (cg) cg.disabled = !n;
    document.querySelectorAll('#ag-tools [data-view]').forEach((b) => {
      const on = (b.dataset.view === 'sel') === !!view.only;
      b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on));
    });
    const onlyBtn = document.querySelector('#ag-tools [data-view="sel"]'); if (onlyBtn) onlyBtn.disabled = !n && !view.only;
    const gs = document.getElementById('ag-group'); if (gs) { gs.value = view.group; gs.classList.toggle('on', !!view.group); }
    const all = document.getElementById('ag-all');
    if (all) {
      const vis = shownRows(); const k = vis.filter((c) => sel.has(c.value)).length;
      all.disabled = !vis.length; all.checked = !!vis.length && k === vis.length; all.indeterminate = k > 0 && k < vis.length;
    }
    const t = listTable();
    const matching = t?._tt?.matchedRows ? t._tt.matchedRows() : shownRows().map((c) => c.closest('tr'));
    const notSel = matching.filter((tr) => { const c = tr.querySelector('input.sel'); return c && !sel.has(c.value); }).length;
    const sm = document.getElementById('ag-selmatch');
    if (sm) { sm.textContent = `Select all ${matching.length} matching`; sm.disabled = !notSel; sm.title = notSel ? `Tick every asset that matches the current search and filters (${notSel} not ticked yet), on all pages` : 'All matching assets are already selected'; }
    panel();
  }

  function panel() {
    const box = document.getElementById('ag-selected');
    if (!box) return;
    const ids = selIds();
    box.hidden = !ids.length;
    if (!ids.length) { box.innerHTML = ''; return; }
    const rows = rowMap();
    const outOfView = ids.filter((id) => !rows.get(id) || rows.get(id).hidden).length;
    const sorted = ids.slice().sort((a, b) => String(groupOf(a)?.label || '').localeCompare(String(groupOf(b)?.label || '')) || nameOf(a).localeCompare(nameOf(b), undefined, { numeric: true }));
    box.innerHTML = `<div class="ag-sel-head"><span class="ag-sel-title">Selected servers</span><span class="ag-badge">${ids.length}</span>`
      + `${outOfView ? `<span class="ag-note" title="Hidden by the search, filters or page - they stay selected">${outOfView} not in the current view</span>` : ''}`
      + '<span class="ag-spacer"></span><button type="button" class="ag-ghost" data-ag-clear>Clear selection</button></div>'
      + `<ul class="ag-picks">${sorted.map((id) => {
        const g = groupOf(id); const tr = rows.get(id);
        return `<li class="ag-pick${!tr || tr.hidden ? ' off' : ''}"><a href="/assets/${esc(id)}">${esc(nameOf(id))}</a>${g ? `<span class="ag-pick-grp">${esc(g.label)}</span>` : ''}<button type="button" class="ag-x" data-unsel="${esc(id)}" aria-label="Remove ${esc(nameOf(id))} from the selection" title="Remove from selection">&times;</button></li>`;
      }).join('')}</ul>`;
  }

  function decorate() {
    if (!data) return;
    for (const a of document.querySelectorAll('#content td a[href^="/assets/"]:not([data-grp])')) {
      a.dataset.grp = '1';
      if (a.closest('#own-card, #grp-card, #ag-tools')) continue;
      const id = (a.getAttribute('href').match(/^\/assets\/([A-Za-z0-9_-]+)(?:$|\?)/) || [])[1];
      const g = id && data.assets[id];
      if (g) a.insertAdjacentHTML('afterend', `<div class="grp-line">${chip(g)}</div>`);
    }
    if (page === 'assets' && parts[1] && !document.getElementById('grp-head')) assetHeader();
    if (listPage && !document.getElementById('grp-card')) assetsCards(); // VC_ADMIN_V30
    if (listPage && document.getElementById('grp-card') && !document.getElementById('ag-tools')) setupList();
  }

  // ---------- asset page ----------
  function assetHeader() {
    const id = parts[1]; const g = data.assets[id]; const t = document.getElementById('title');
    if (!g || !t) return;
    if (!isAdmin()) { // VC_ADMIN_V30: normal users see the group and responsible person; changing them is admin-only
      t.insertAdjacentHTML('afterend', `<div id="grp-head" class="grp-head">Report group ${chip(g)}<span class="grp-sep"></span>Responsible ${who(g) ? `<span class="resp-chip">${esc(who(g))}</span>` : '<span class="grp-none">nobody</span>'} <span class="small muted">(changed by an administrator)</span></div>`);
      return;
    }
    t.insertAdjacentHTML('afterend', `<div id="grp-head" class="grp-head">
      <label class="grp-inline">Report group <select id="grp-move" aria-label="Report group">${groupOptions(g.moved ? g.key : '', `Automatic (by name / tag) - now: ${g.moved ? '' : g.label}`)}</select></label>
      <span class="grp-sep"></span>Responsible ${who(g) ? `<span class="resp-chip">${esc(who(g))}</span> <span class="small muted">${g.person ? 'assigned to this asset' : 'group responsible'}</span>` : '<span class="grp-none">nobody</span>'}
      <button type="button" class="own-edit" id="own-edit">${g.person ? 'Change' : 'Set a different person'}</button>
      <form id="own-form" class="own-form" hidden>
        <input name="name" list="own-people" required maxlength="80" placeholder="Person name" value="${esc(g.person)}" aria-label="Person name">
        <input name="email" type="email" maxlength="254" placeholder="E-mail (optional)" value="${esc(g.personEmail)}" aria-label="E-mail">
        <button type="submit" class="primary">Save</button>${g.person ? '<button type="button" id="own-clear" class="danger">Use the group responsible</button>' : ''}
        <button type="button" id="own-cancel">Cancel</button>${peopleList('own-people')}
      </form></div>`);
    document.getElementById('grp-move').addEventListener('change', async (ev) => {
      const key = ev.target.value; const label = ev.target.selectedOptions[0].textContent;
      if (!confirm(key ? `Move this asset to "${label}"? Its report e-mail goes to that group from now on.` : 'Put this asset back in its automatic group (by name / tag)?')) { ev.target.value = g.moved ? g.key : ''; return; }
      try { await post('/api/report-groups/assign', { assetIds: [id], key }); reload('Group changed'); } catch (e) { toast(e.message); }
    });
    const f = document.getElementById('own-form');
    fillMail(f.name, f.email);
    document.getElementById('own-edit').addEventListener('click', () => { f.hidden = false; f.name.focus(); });
    document.getElementById('own-cancel').addEventListener('click', () => { f.hidden = true; });
    f.addEventListener('submit', async (ev) => { ev.preventDefault(); try { await post('/api/asset-owners', { assetIds: [id], name: f.name.value, email: f.email.value }); reload('Saved'); } catch (e) { toast(e.message); } });
    document.getElementById('own-clear')?.addEventListener('click', async () => { try { await post('/api/asset-owners/clear', { assetIds: [id] }); reload(); } catch (e) { toast(e.message); } });
  }

  // ---------- Assets list: tools bar, selected panel, header checkbox (V29, replaces the V28 cg-bar) ----------
  function setupList() {
    const card = [...document.querySelectorAll('#content section.card')].find((c) => c.querySelector('input.sel'));
    if (!card || card.querySelector('#ag-tools')) return;
    const tbl = card.querySelector('table'); if (!tbl) return;
    card.dataset.keepChecks = '1';
    const anchor = tbl.closest('.tbl') || tbl;
    const before = anchor.previousElementSibling?.classList.contains('tt-toolbar') ? anchor.previousElementSibling : anchor;
    const total = boxes().length;
    before.insertAdjacentHTML('beforebegin', `<div id="ag-tools" class="ag-tools">
      <div class="ag-row">
        <label class="ag-field"><span>Group</span><select id="ag-group" aria-label="Show the assets of one group">
          <option value="">All groups (${total})</option>${data.groups.map((g) => `<option value="${esc(g.key)}">${esc(g.label)} (${g.assets})${g.owner ? ` - ${esc(g.owner)}` : ''}</option>`).join('')}</select></label>
        <div class="ag-seg" role="group" aria-label="Which assets to show">
          <button type="button" data-view="all">All assets</button>
          <button type="button" data-view="sel">Selected only <b id="ag-seln" class="ag-count">0</b></button>
        </div>
        <span class="ag-spacer"></span>
        <button type="button" class="ag-ghost" id="ag-selmatch">Select all matching</button>
        ${isAdmin() ? '<button type="button" class="primary" id="cg-open" disabled>Change group</button>' : ''}
      </div>
      <div id="ag-selected" class="ag-selected" aria-live="polite" hidden></div>
    </div>`);
    // header checkbox: ticks / unticks the rows on the current page
    const th = tbl.tHead?.rows[0]?.cells[0];
    if (th && !th.querySelector('#ag-all')) { th.classList.add('ag-th-check'); th.innerHTML = '<input type="checkbox" id="ag-all" aria-label="Select all assets on this page" title="Select all assets on this page">'; }
    // forget assets that no longer exist
    const exist = new Set(boxes().map((c) => c.value));
    for (const id of [...sel]) if (!exist.has(id)) sel.delete(id);
    saveSel();
    syncBoxes();
    applyView();
  }

  function openPopup() {
    const ids = selIds(); if (!ids.length) return;
    document.getElementById('cg-dlg')?.remove();
    const names = ids.map(nameOf);
    const current = [...new Set(ids.map((id) => groupOf(id)?.key))];
    document.body.insertAdjacentHTML('beforeend', `<dialog id="cg-dlg" class="cg-dlg" aria-labelledby="cg-title">
      <form method="dialog" id="cg-form">
        <h3 id="cg-title">Change group of ${ids.length} asset(s)</h3>
        <p class="small muted cg-names">${esc(names.slice(0, 8).join(', '))}${names.length > 8 ? ` +${names.length - 8} more` : ''}</p>
        <fieldset class="cg-list"><legend class="small muted">Choose a group</legend>
          ${data.groups.map((g) => `<label class="cg-opt"><input type="radio" name="grp" value="${esc(g.key)}"${current.length === 1 && current[0] === g.key ? ' checked' : ''}>
            <span><b>${esc(g.label)}</b>${g.owner ? ` <span class="cg-owner">${esc(g.owner)}</span>` : ''}<span class="small muted"> - ${g.assets} asset(s)${current.includes(g.key) ? ' - current' : ''}</span></span></label>`).join('')}
          <label class="cg-opt"><input type="radio" name="grp" value="__auto"><span><b>Automatic</b><span class="small muted"> - by name / host / tag</span></span></label>
        </fieldset>
        <p id="cg-msg" class="cg-msg" role="alert"></p>
        <div class="cg-actions"><button type="button" id="cg-cancel">Cancel</button><button type="submit" class="primary" id="cg-ok">Change group</button></div>
      </form></dialog>`);
    const dlg = document.getElementById('cg-dlg');
    dlg.querySelector('#cg-cancel').addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => dlg.remove());
    dlg.querySelector('#cg-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const v = dlg.querySelector('input[name=grp]:checked')?.value;
      const msg = dlg.querySelector('#cg-msg');
      if (!v) { msg.textContent = 'Choose a group'; return; }
      const ok = dlg.querySelector('#cg-ok'); ok.disabled = true; ok.textContent = 'Saving...';
      try { const r = await post('/api/report-groups/assign', { assetIds: ids, key: v === '__auto' ? '' : v }); dlg.close(); finish(`${r.count} asset(s) moved`); }
      catch (e) { msg.textContent = e.message; ok.disabled = false; ok.textContent = 'Change group'; }
    });
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    (dlg.querySelector('input[name=grp]:checked') || dlg.querySelector('input[name=grp]')).focus();
  }

  // ---------- Assets page cards ----------
  function assetsCards() { assetsCardsAll(); if (!isAdmin()) readOnlyCards(); } // VC_ADMIN_V30
  /** VC_ADMIN_V30: normal users keep the groups table (view only), the group filter and the selection tools. */
  function readOnlyCards() {
    document.getElementById('own-card')?.remove();
    const gc = document.getElementById('grp-card');
    if (!gc) return;
    gc.querySelectorAll('[data-grp-edit]').forEach((b) => b.remove());
    document.getElementById('grp-new')?.closest('.row')?.remove();
    document.getElementById('grp-form')?.remove();
    gc.querySelector('summary')?.insertAdjacentHTML('beforeend', ' <span class="tag">view only - an administrator manages groups</span>');
  }
  function assetsCardsAll() {
    const content = document.getElementById('content');
    const first = content && content.querySelector('section.card');
    if (!first) return;
    const ppl = data.people || [];
    first.insertAdjacentHTML('beforebegin', `<section class="card" id="own-card"><div class="row between"><h2>Bulk actions for selected assets</h2><span id="own-count" class="tag info" aria-live="polite">0 selected</span></div>
      <p class="small muted">Tick assets in the list below (ticks stay while you search or change page), or pick a group in "Select by group". Then move them to a report group, or set a responsible person for them (instead of the group's person).</p>
      <div class="own-bulk">
        <label>Select by group<select id="b-pick"><option value="">-</option>${data.groups.map((g) => `<option value="${esc(g.key)}">${esc(g.label)} (${g.assets})</option>`).join('')}</select></label>
        <label>Move to group<select id="b-group">${groupOptions('', 'Automatic (by name / tag)')}</select></label>
        <div class="own-actions"><button type="button" class="primary" id="b-move">Move selected to group</button></div>
      </div>
      <form id="own-bulk" class="own-bulk">
        <label>Responsible person<input name="name" list="own-people2" required maxlength="80" placeholder="Person's name"></label>
        <label>E-mail (optional)<input name="email" type="email" maxlength="254" placeholder="E-mail address"></label>
        <div class="own-actions"><button type="submit" class="primary">Set person on selected</button><button type="button" id="own-unassign">Use group responsible on selected</button></div>
        ${peopleList('own-people2')}
      </form>
      ${ppl.length ? `<div class="tbl ag-mt"><table><thead><tr><th>Person</th><th>E-mail</th><th>Assets</th><th></th></tr></thead><tbody>
        ${ppl.map((p, i) => `<tr><td><b>${esc(p.name)}</b></td><td class="small">${esc(p.email) || '<span class="muted">-</span>'}</td>
          <td><b>${p.assets.length}</b> <span class="small muted">${p.assets.slice(0, 8).map((a) => `<a href="/assets/${esc(a.id)}">${esc(a.name)}</a>`).join(', ')}${p.assets.length > 8 ? ` +${p.assets.length - 8} more` : ''}</span></td>
          <td class="nowrap"><button type="button" data-own-rename="${i}">Rename</button> <button type="button" class="danger" data-own-clear="${i}">Remove all</button></td></tr>`).join('')}</tbody></table></div>` : ''}
    </section>`);
    first.insertAdjacentHTML('beforebegin', `<details class="card" id="grp-card" open><summary><b>Report groups and responsible persons</b> <span class="small muted">(${data.groups.length} groups)</span></summary>
      <p class="small muted ag-mt-s">An asset goes to the group it was moved to here; otherwise to the first group whose pattern matches its name, host or a tag; otherwise to the general group. Changes made here are saved in data\\report-groups.json and override .env (Reset returns to .env). Click an asset count to see that group's assets in the list.</p>
      <div class="tbl"><table><thead><tr><th>Group</th><th>Responsible</th><th>Members</th><th>Assets</th><th>To / Cc</th><th></th></tr></thead><tbody>
      ${data.groups.map((g, i) => `<tr><td><b>${esc(g.label)}</b> <span class="small muted mono">${esc(g.key)}</span>${g.custom ? ' <span class="tag">new</span>' : g.edited ? ' <span class="tag">edited</span>' : ''}</td>
        <td>${g.owner ? `<b>${esc(g.owner)}</b>` : '<span class="grp-none">not set</span>'}${(g.assigned || []).length ? `<div class="small muted">also: ${g.assigned.map((x) => `${esc(x.name)} (${x.assets})`).join(', ')}</div>` : ''}</td>
        <td class="small">${g.isDefault ? 'everything else' : `<span class="mono">${esc(g.patterns.join(', ')) || '-'}</span>`}${g.moved ? `<div>${g.moved} moved here</div>` : ''}</td>
        <td><button type="button" class="ag-count-btn" data-grp-view="${esc(g.key)}" title="Show the assets of ${esc(g.label)} in the list">${g.assets}</button></td><td class="small">${g.to.length ? `${g.to.length} / ${g.cc.length}` : '<span class="grp-none">no recipients</span>'}</td>
        <td><button type="button" data-grp-edit="${i}">Edit</button></td></tr>`).join('')}</tbody></table></div>
      <div class="row ag-mt-s"><button type="button" class="primary" id="grp-new">New group</button></div>
      <form id="grp-form" class="grp-form" hidden><h3 id="grp-form-title">New group</h3>
        <label>Group name<input name="label" required maxlength="60"></label>
        <label>Responsible person<input name="owner" maxlength="80" list="own-people3"></label>
        <label class="wide">To (e-mail addresses, comma-separated)<input name="to" maxlength="2000"></label>
        <label class="wide">Cc<input name="cc" maxlength="2000"></label>
        <div class="own-actions wide"><button type="submit" class="primary">Save group</button><button type="button" class="danger" id="grp-del" hidden>Reset</button><button type="button" id="grp-cancel">Cancel</button></div>
        ${peopleList('own-people3')}
      </form></details>`);
    const need = () => { const ids = selIds(); if (!ids.length) toast('Tick at least one asset in the list below (or use Select by group)'); return ids; };
    document.getElementById('b-pick').addEventListener('change', (ev) => {
      const k = ev.target.value; if (!k) return;
      sel.clear();
      for (const c of boxes()) if (groupOf(c.value)?.key === k) sel.add(c.value);
      saveSel(); syncBoxes();
      if (view.only) applyView(); else refresh();
      toast(`${sel.size} asset(s) of ${ev.target.selectedOptions[0].textContent.replace(/\s*\(\d+\)$/, '')} selected`);
    });
    document.getElementById('b-move').addEventListener('click', async () => {
      const ids = need(); if (!ids.length) return;
      const s = document.getElementById('b-group'); const label = s.selectedOptions[0].textContent;
      if (!confirm(`${s.value ? `Move ${ids.length} asset(s) to "${label}"` : `Put ${ids.length} asset(s) back in their automatic group`}?`)) return;
      try { const r = await post('/api/report-groups/assign', { assetIds: ids, key: s.value }); finish(`${r.count} asset(s) moved`); } catch (e) { toast(e.message); }
    });
    const f = document.getElementById('own-bulk');
    fillMail(f.name, f.email);
    f.addEventListener('submit', async (ev) => {
      ev.preventDefault(); const ids = need(); if (!ids.length) return;
      if (!confirm(`Set ${f.name.value.trim()} as responsible for ${ids.length} asset(s)?`)) return;
      try { const r = await post('/api/asset-owners', { assetIds: ids, name: f.name.value, email: f.email.value }); finish(`${r.assigned} asset(s): responsible ${r.name}`); } catch (e) { toast(e.message); }
    });
    document.getElementById('own-unassign').addEventListener('click', async () => {
      const ids = need(); if (!ids.length) return;
      if (!confirm(`Use the group responsible person again for ${ids.length} asset(s)?`)) return;
      try { const r = await post('/api/asset-owners/clear', { assetIds: ids }); finish(`${r.removed} asset(s) changed`); } catch (e) { toast(e.message); }
    });
    document.getElementById('own-card').addEventListener('click', async (ev) => {
      const ri = ev.target.dataset?.ownRename; const ci = ev.target.dataset?.ownClear;
      if (ri !== undefined) {
        const p = ppl[Number(ri)]; const n = prompt(`New name for ${p.name} (on all ${p.assets.length} asset(s)):`, p.name);
        if (n === null || !n.trim() || n.trim() === p.name) return;
        const m = prompt('E-mail (leave as is or change):', p.email || ''); if (m === null) return;
        try { const r = await post('/api/asset-owners/rename', { from: p.name, to: n, email: m }); reload(`Renamed on ${r.changed} asset(s)`); } catch (e) { toast(e.message); }
      } else if (ci !== undefined) {
        const p = ppl[Number(ci)]; if (!confirm(`Use the group responsible person again on all ${p.assets.length} asset(s) of ${p.name}?`)) return;
        try { await post('/api/asset-owners/clear', { assetIds: p.assets.map((a) => a.id) }); reload(); } catch (e) { toast(e.message); }
      }
    });
    // group editor
    const gf = document.getElementById('grp-form'); let editing = null;
    const openForm = (g) => {
      editing = g; gf.hidden = false;
      document.getElementById('grp-form-title').textContent = g ? `Edit group: ${g.label}` : 'New group';
      gf.label.value = g ? g.label : ''; gf.owner.value = g ? g.owner : ''; gf.to.value = g ? g.to.join(', ') : ''; gf.cc.value = g ? g.cc.join(', ') : '';
      const del = document.getElementById('grp-del');
      del.hidden = !(g && (g.custom || g.edited)); del.textContent = g && g.custom ? 'Delete group' : 'Reset to .env';
      gf.label.focus();
    };
    document.getElementById('grp-new').addEventListener('click', () => openForm(null));
    document.getElementById('grp-cancel').addEventListener('click', () => { gf.hidden = true; });
    document.getElementById('grp-card').addEventListener('click', (ev) => { const i = ev.target.dataset?.grpEdit; if (i !== undefined) openForm(data.groups[Number(i)]); });
    gf.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!gf.to.value.trim() && !confirm('No To recipients: this group\'s report e-mail will not be sent. Save anyway?')) return;
      try { const r = await post('/api/report-groups', { key: editing ? editing.key : '', label: gf.label.value, owner: gf.owner.value, to: gf.to.value, cc: gf.cc.value }); reload(`Group "${r.label}" saved`); } catch (e) { toast(e.message); }
    });
    document.getElementById('grp-del').addEventListener('click', async () => {
      if (!editing) return;
      if (!confirm(editing.custom ? `Delete the group "${editing.label}"? Its assets go back to their automatic group.` : `Undo the console changes to "${editing.label}" and use the .env settings again?`)) return;
      try { await post('/api/report-groups/delete', { key: editing.key }); reload(editing.custom ? 'Group deleted' : 'Group reset to .env'); } catch (e) { toast(e.message); }
    });
  }

  // ---------- one set of delegated listeners for the Assets list ----------
  function listen() {
    const content = document.getElementById('content');
    if (!content || !listPage || content._agListen) return;
    content._agListen = true;
    content.addEventListener('change', (ev) => {
      const t = ev.target;
      if (t.matches('input.sel')) {
        if (t._ttClearing) return;
        if (t.checked) sel.add(t.value); else sel.delete(t.value);
        saveSel();
        if (view.only && !t.checked) applyView(); else refresh();
      } else if (t.id === 'ag-all') {
        for (const c of shownRows()) { if (t.checked) sel.add(c.value); else sel.delete(c.value); }
        saveSel(); syncBoxes();
        if (view.only && !t.checked) applyView(); else refresh();
      } else if (t.id === 'ag-group') {
        view.group = t.value; applyView();
      }
    });
    content.addEventListener('click', (ev) => {
      const b = ev.target.closest('button');
      if (!b) return;
      if (b.dataset.view) { view.only = b.dataset.view === 'sel'; applyView(); }
      else if (b.id === 'ag-selmatch') {
        const t = listTable();
        const rows = t?._tt?.matchedRows ? t._tt.matchedRows() : shownRows().map((c) => c.closest('tr'));
        let added = 0;
        for (const tr of rows) { const c = tr.querySelector('input.sel'); if (c && !sel.has(c.value)) { sel.add(c.value); added++; } }
        saveSel(); syncBoxes(); refresh();
        if (added) toast(`${added} asset(s) added to the selection`);
      } else if (b.dataset.unsel !== undefined) {
        sel.delete(b.dataset.unsel); saveSel(); syncBoxes();
        if (view.only) applyView(); else refresh();
      } else if (b.dataset.agClear !== undefined) {
        sel.clear(); saveSel(); syncBoxes();
        if (view.only) { view.only = false; applyView(); } else refresh();
      } else if (b.id === 'cg-open') openPopup();
      else if (b.dataset.grpView !== undefined) {
        view.group = b.dataset.grpView; view.only = false; applyView();
        document.getElementById('ag-tools')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
    // table-tools re-applied search / filters / sort / page: keep every tick and refresh the panel
    content.addEventListener('tt:applied', (ev) => {
      const t = listTable();
      if (!t || ev.target !== t) return;
      // the list tools were attached after our filter was set: hand the filter to them once
      if (!t._agExtra && t._tt && document.getElementById('ag-tools') && (view.group || view.only)) { applyView(); return; }
      syncBoxes(); refresh();
    });
  }

  Promise.all([api('/api/asset-groups'), Promise.resolve(window.__vcMe).catch(() => null)]).then(([d, m]) => { me = m || null; // VC_ADMIN_V30
    data = d; listen(); decorate();
    const c = document.getElementById('content'); if (c) new MutationObserver(() => decorate()).observe(c, { childList: true, subtree: true });
  }).catch(() => {});
})();
