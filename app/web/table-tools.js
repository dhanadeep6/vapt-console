/*
 * VC table tools v9 - search, column filters, sorting, pagination, rows-per-page and CSV export for every list
 * table, and a line filter for every log box. Generic: knows nothing about the data.
 *
 * v8 fixes:
 *  - each table has its own state and its own rows-per-page (two tables with the same columns no longer share it)
 *  - pages that refresh themselves (dashboard, running jobs) keep the page, sort, filters, rows-per-page AND the
 *    cursor in the search box across refreshes
 *  - tables that the app already pages on the server (a .pager next to them) are not paged twice
 *  - pagination + rows-per-page appear for every table with more than 10 rows; search/filters from 6 rows
 *  - checkboxes in rows hidden by search/filter are cleared, so "select all" never acts on hidden rows
 * v9 (VC_TABLE_TOOLS_V9, VAPT Update 29):
 *  - selection checkboxes are KEPT when a row is hidden by search, filters or paging if the table is inside
 *    [data-keep-checks] or the checkbox is a selection box (input.sel / [data-keep-check]). The Assets list uses
 *    this so ticks survive searching.
 *  - table._tt.setExtra(fn): an extra row filter from other scripts (fn(tr) -> true to show). Used by the Assets
 *    page for the Group filter and the "Selected only" view. Counts, pages and CSV export respect it.
 *  - table._tt.matchedRows(): the rows that match the current search, filters and extra filter (all pages).
 * Opt out: put a table inside an element with data-no-enhance. Mark server-paged tables with data-server-paged.
 */
(function (global) {
  'use strict';
  const MIN_ROWS_TOOLBAR = 6;
  const MIN_ROWS_PAGER = 11;
  const PAGE_SIZES = [10, 25, 50, 100, 0]; // 0 = all
  const DEFAULT_SIZE = 25;

  // ---------------- pure helpers ----------------
  const norm = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();
  function parseNum(s) { const t = norm(s).replace(/,/g, ''); if (!/^[-+]?\d+(\.\d+)?%?$/.test(t)) return null; return parseFloat(t); }
  function filterRows(rows, query, filters) {
    const terms = norm(query).toLowerCase().split(' ').filter(Boolean);
    const active = Object.entries(filters || {}).filter(([, v]) => v !== '' && v != null);
    const out = [];
    rows.forEach((r, i) => {
      for (const [c, v] of active) if (norm(r.cells[c]) !== v) return;
      if (terms.length) { const hay = r.hay || (r.hay = r.cells.map(norm).join(' \u0001 ').toLowerCase()); for (const t of terms) if (!hay.includes(t)) return; }
      out.push(i);
    });
    return out;
  }
  function sortIndices(indices, rows, col, dir) {
    if (col == null || col < 0) return indices.slice();
    const vals = indices.map((i) => norm(rows[i].cells[col]));
    const numeric = vals.filter(Boolean).length > 0 && vals.every((v) => !v || parseNum(v) !== null);
    const coll = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
    const sign = dir === 'desc' ? -1 : 1;
    return indices.map((i, k) => [i, vals[k], k]).sort((a, b) => {
      const d = numeric ? (a[1] ? parseNum(a[1]) : -Infinity) - (b[1] ? parseNum(b[1]) : -Infinity) : coll.compare(a[1], b[1]);
      return d ? d * sign : a[2] - b[2];
    }).map((x) => x[0]);
  }
  function pageWindow(total, page, size) {
    const pages = size > 0 ? Math.max(1, Math.ceil(total / size)) : 1;
    const p = Math.min(Math.max(1, page || 1), pages);
    const start = size > 0 ? (p - 1) * size : 0;
    return { page: p, pages, start, end: size > 0 ? Math.min(total, start + size) : total };
  }
  function pageButtons(page, pages) {
    if (pages <= 7) return Array.from({ length: pages }, (_, i) => i + 1);
    const set = new Set([1, 2, pages - 1, pages, page - 1, page, page + 1].filter((p) => p >= 1 && p <= pages));
    const list = [...set].sort((a, b) => a - b), out = [];
    list.forEach((p, i) => { if (i && p - list[i - 1] > 1) out.push('...'); out.push(p); });
    return out;
  }
  function filterColumns(headers, rows) {
    if (rows.length < MIN_ROWS_TOOLBAR) return [];
    const out = [];
    headers.forEach((h, c) => {
      if (!norm(h)) return;
      const counts = new Map(); let long = false;
      for (const r of rows) { const v = norm(r.cells[c]); if (v.length > 60) { long = true; break; } counts.set(v, (counts.get(v) || 0) + 1); if (counts.size > 15) break; }
      if (long || counts.size < 2 || counts.size > 15 || counts.size === rows.length) return;
      if ([...counts.keys()].every((v) => !v || parseNum(v) !== null)) return;
      out.push({ col: c, label: norm(h), values: [...counts].sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true })) });
    });
    return out;
  }
  function toCsv(headers, rows) {
    const cell = (v) => { let s = norm(v); if (/^[=+\-@]/.test(s)) s = `'${s}`; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    return [headers, ...rows].map((r) => r.map(cell).join(',')).join('\r\n');
  }
  const core = { norm, parseNum, filterRows, sortIndices, pageWindow, pageButtons, filterColumns, toCsv };
  if (typeof module !== 'undefined' && module.exports) { module.exports = core; return; }

  // ---------------- DOM glue ----------------
  const doc = global.document;
  const store = (() => { try { return global.sessionStorage; } catch { return null; } })();
  const prefs = (() => { try { return global.localStorage; } catch { return null; } })();
  const el = (tag, cls, text) => { const e = doc.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const cellText = (td) => { if (!td) return ''; const c = td.cloneNode(true); c.querySelectorAll('details > :not(summary), script, style, select, button').forEach((x) => x.remove()); return c.textContent; };
  const loadJson = (s, k) => { try { return JSON.parse(s?.getItem(k) || 'null'); } catch { return null; } };
  const saveJson = (s, k, v) => { try { s?.setItem(k, JSON.stringify(v)); } catch { /* ignore */ } };
  function getSize(key) {
    const own = loadJson(prefs, `tt.size:${key}`);
    if (PAGE_SIZES.includes(own)) return own;
    const raw = prefs?.getItem('tt.pageSize');
    const g = raw == null || raw === '' ? NaN : Number(raw);
    return PAGE_SIZES.includes(g) ? g : DEFAULT_SIZE;
  }
  // last search-box interaction, to restore the cursor after the app re-renders the table
  let lastFocus = null;
  function tableKey(table, headers) {
    const owner = table.closest('[data-tt-id]');
    const base = `${(location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/")}|${owner ? owner.dataset.ttId : headers.join('|')}`;
    // occurrence index among tables with the same base on this page
    const same = [...doc.querySelectorAll('table')].filter((t) => t._ttBase === base);
    table._ttBase = base;
    return same.includes(table) ? `${base}#${same.indexOf(table)}` : `${base}#${same.length}`;
  }
  /** The app already pages this list itself (its own Previous/Next pager in the same card). */
  function appPagerFor(table) {
    if (table.closest('[data-server-paged]')) return true;
    const box = table.closest('.card, section, [data-tt-id]') || table.parentElement;
    if (!box) return false;
    for (const x of box.querySelectorAll('.pager, [data-pager]')) if (!x.closest('.tt-footer')) return true;
    return false;
  }
  const isServerPaged = (table) => appPagerFor(table);
  /** v9: selection boxes that must survive search / filters / paging. */
  const keepsCheck = (table, cb) => !!(table.closest('[data-keep-checks]') || cb.matches('input.sel, [data-keep-check]'));

  function enhanceTable(table) {
    if (table.dataset.tt || table.closest('[data-no-enhance]')) return;
    const thead = table.tHead, tbody = table.tBodies[0];
    if (!thead || !tbody || !thead.rows.length) return;
    table.dataset.tt = '1';
    const ths = [...thead.rows[0].cells];
    const headers = ths.map((th) => norm(th.textContent));
    const dataRows = [...tbody.rows].filter((tr) => !(tr.cells.length === 1 && tr.cells[0].colSpan > 1));
    if (!dataRows.length) return;
    const rows = dataRows.map((tr) => ({ tr, cells: [...tr.cells].map(cellText) }));
    const key = tableKey(table, headers);
    const st = Object.assign({ q: '', f: {}, page: 1, col: null, dir: 'asc' }, loadJson(store, `tt:${key}`) || {});
    let size = getSize(key);
    let extra = null;      // v9: extra row filter set by other scripts
    let lastOrder = [];    // v9: indices of the rows matching everything, in display order
    const anchor = table.parentElement && table.parentElement.classList.contains('tbl') ? table.parentElement : table;
    const serverPaged = isServerPaged(table);
    const withToolbar = rows.length >= MIN_ROWS_TOOLBAR;
    const withPager = !serverPaged && rows.length >= MIN_ROWS_PAGER;
    const matchAll = () => {
      let m = filterRows(rows, st.q, st.f);
      if (extra) m = m.filter((i) => { try { return extra(rows[i].tr) !== false; } catch { return true; } });
      return m;
    };

    ths.forEach((th, c) => {
      if (!headers[c] || rows.length < 2 || th.querySelector('input,select,button')) return;
      th.classList.add('tt-sortable'); th.tabIndex = 0; th.title = 'Sort';
      const go = () => { if (st.col === c) st.dir = st.dir === 'asc' ? 'desc' : 'asc'; else { st.col = c; st.dir = 'asc'; } apply(); };
      th.addEventListener('click', go);
      th.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    });

    const noRes = el('tr', 'tt-noresults');
    const noResTd = el('td', null, 'No rows match the current search or filters.');
    noResTd.colSpan = headers.length; noRes.appendChild(noResTd); noRes.hidden = true; tbody.appendChild(noRes);

    let countEl = null, pagesEl = null, searchInput = null, resetBtn = null; const selects = [];
    if (withToolbar) {
      const bar = el('div', 'tt-toolbar');
      const sw = el('label', 'tt-search');
      searchInput = el('input');
      searchInput.type = 'search';
      searchInput.placeholder = serverPaged ? 'Search this page...' : `Search ${rows.length} rows...`;
      searchInput.setAttribute('aria-label', 'Search this table');
      searchInput.value = st.q || '';
      sw.appendChild(searchInput); bar.appendChild(sw);
      for (const fc of filterColumns(headers, rows)) {
        const lab = el('label', 'tt-filter'); lab.dataset.col = String(fc.col);
        lab.appendChild(el('span', null, fc.label));
        const sel = el('select'); sel.setAttribute('aria-label', `Filter by ${fc.label}`);
        sel.appendChild(new Option('All', ''));
        for (const [v, n] of fc.values) sel.appendChild(new Option(`${v || '(empty)'} (${n})`, v));
        sel.value = st.f[fc.col] ?? '';
        if (sel.value !== (st.f[fc.col] ?? '')) delete st.f[fc.col];
        sel.addEventListener('change', () => { if (sel.value === '') delete st.f[fc.col]; else st.f[fc.col] = sel.value; st.page = 1; apply(); });
        selects.push({ sel, col: fc.col }); lab.appendChild(sel); bar.appendChild(lab);
      }
      for (const c of Object.keys(st.f)) if (!selects.some((s) => String(s.col) === c)) delete st.f[c];
      resetBtn = el('button', 'tt-btn', 'Clear'); resetBtn.type = 'button';
      resetBtn.addEventListener('click', () => { st.q = ''; st.f = {}; st.page = 1; searchInput.value = ''; selects.forEach((s) => (s.sel.value = '')); apply(); searchInput.focus(); });
      bar.appendChild(resetBtn);
      bar.appendChild(el('span', 'tt-spacer'));
      countEl = el('span', 'tt-count'); countEl.setAttribute('aria-live', 'polite'); bar.appendChild(countEl);
      const csv = el('button', 'tt-btn', 'Export CSV'); csv.type = 'button';
      csv.title = 'Download the rows that match the current search and filters';
      csv.addEventListener('click', () => {
        const idx = sortIndices(matchAll(), rows, st.col, st.dir);
        const blob = new Blob(['\ufeff' + toCsv(headers, idx.map((i) => rows[i].cells))], { type: 'text/csv' });
        const a = el('a'); a.href = URL.createObjectURL(blob);
        a.download = `${(doc.title.split('|')[0] || 'table').trim().replace(/[^\w-]+/g, '-').toLowerCase()}.csv`;
        doc.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      });
      bar.appendChild(csv);
      anchor.parentNode.insertBefore(bar, anchor);
      let t = null;
      const remember = () => { lastFocus = { key, caret: searchInput.selectionStart, at: Date.now() }; };
      searchInput.addEventListener('input', () => { remember(); clearTimeout(t); t = setTimeout(() => { st.q = searchInput.value; st.page = 1; apply(); }, 150); });
      searchInput.addEventListener('keyup', remember);
      searchInput.addEventListener('focus', remember);
      searchInput.addEventListener('blur', () => { if (lastFocus && lastFocus.key === key) setTimeout(() => { if (doc.activeElement !== searchInput && searchInput.isConnected) lastFocus = null; }, 0); });
    }

    if (withPager) {
      const foot = el('div', 'tt-footer');
      const sizeLab = el('label', 'tt-size');
      sizeLab.appendChild(doc.createTextNode('Rows per page '));
      const sizeSel = el('select'); sizeSel.setAttribute('aria-label', 'Rows per page');
      for (const s of PAGE_SIZES) sizeSel.appendChild(new Option(s ? String(s) : 'All', String(s)));
      sizeSel.value = String(size);
      sizeSel.addEventListener('change', () => { size = Number(sizeSel.value); saveJson(prefs, `tt.size:${key}`, size); st.page = 1; apply(); });
      sizeLab.appendChild(sizeSel);
      pagesEl = el('div', 'tt-pages'); pagesEl.setAttribute('role', 'navigation'); pagesEl.setAttribute('aria-label', 'Pages');
      foot.append(sizeLab, pagesEl);
      anchor.parentNode.insertBefore(foot, anchor.nextSibling);
    } else if (serverPaged && withToolbar) {
      const n = el('div', 'tt-note', 'Search, filters and sorting apply to this page. Use the page buttons below for more rows.');
      anchor.parentNode.insertBefore(n, anchor.nextSibling);
    }

    // never let a hidden row stay selected (except selection boxes - v9)
    table.addEventListener('change', (e) => {
      if (e.target.type !== 'checkbox' || e.target._ttClearing) return;
      setTimeout(clearHiddenChecks, 0);
    });
    function clearHiddenChecks() {
      for (const r of rows) {
        if (!r.tr.hidden) continue;
        for (const cb of r.tr.querySelectorAll('input[type=checkbox]:checked')) {
          if (keepsCheck(table, cb)) continue;
          cb.checked = false; cb._ttClearing = true; cb.dispatchEvent(new Event('change', { bubbles: true })); cb._ttClearing = false;
        }
      }
    }

    function apply() {
      const matched = matchAll();
      const order = sortIndices(matched, rows, st.col, st.dir);
      lastOrder = order;
      const w = pageWindow(order.length, st.page, withPager ? size : 0);
      st.page = w.page;
      const visible = new Set(order.slice(w.start, w.end));
      const inOrder = new Set(order);
      for (const i of order) tbody.appendChild(rows[i].tr);
      rows.forEach((r, i) => { if (!inOrder.has(i)) tbody.appendChild(r.tr); r.tr.hidden = !visible.has(i); });
      tbody.appendChild(noRes);
      noRes.hidden = order.length > 0;
      ths.forEach((th, c) => {
        th.classList.toggle('tt-asc', st.col === c && st.dir === 'asc'); th.classList.toggle('tt-desc', st.col === c && st.dir === 'desc');
        if (th.classList.contains('tt-sortable')) th.setAttribute('aria-sort', st.col === c ? (st.dir === 'asc' ? 'ascending' : 'descending') : 'none');
      });
      if (countEl) {
        const filtered = order.length !== rows.length;
        countEl.textContent = order.length ? `${w.start + 1}\u2013${w.end} of ${order.length}${filtered ? ` (filtered from ${rows.length})` : ''}` : `0 of ${rows.length}`;
        resetBtn.hidden = !st.q && !Object.keys(st.f).length;
        selects.forEach((s) => s.sel.classList.toggle('tt-on', s.sel.value !== ''));
      }
      if (pagesEl) {
        pagesEl.textContent = '';
        const btn = (label, page, disabled, cls, aria) => {
          const b = el('button', cls || '', label); b.type = 'button'; b.disabled = !!disabled;
          if (aria) b.setAttribute('aria-label', aria);
          if (cls === 'tt-current') b.setAttribute('aria-current', 'page');
          b.addEventListener('click', () => { st.page = page; apply(); anchor.scrollIntoView({ block: 'nearest' }); });
          pagesEl.appendChild(b);
        };
        if (!countEl) pagesEl.appendChild(el('span', 'tt-count', order.length ? `${w.start + 1}\u2013${w.end} of ${order.length}` : '0'));
        btn('\u2039 Prev', w.page - 1, w.page === 1, '', 'Previous page');
        for (const p of pageButtons(w.page, w.pages)) { if (p === '...') pagesEl.appendChild(el('span', 'tt-gap', '\u2026')); else btn(String(p), p, false, p === w.page ? 'tt-current' : '', `Page ${p}`); }
        btn('Next \u203a', w.page + 1, w.page === w.pages, '', 'Next page');
      }
      saveJson(store, `tt:${key}`, st);
      clearHiddenChecks();
      table.dispatchEvent(new CustomEvent('tt:applied', { bubbles: true, detail: { total: rows.length, matched: order.length } }));
    }

    table._tt = {
      st, apply, headers, key,
      setExtra(fn) { extra = typeof fn === 'function' ? fn : null; st.page = 1; apply(); },
      matchedRows() { return lastOrder.map((i) => rows[i].tr); },
      demote() {
        if (!pagesEl) return;
        const foot = pagesEl.closest('.tt-footer');
        if (foot) foot.remove();
        pagesEl = null; size = 0; st.page = 1; apply();
        if (withToolbar) searchInput.placeholder = 'Search this page...';
      },
    };
    apply();

    // the app re-rendered while the user was typing: put the cursor back
    if (searchInput && lastFocus && lastFocus.key === key && Date.now() - lastFocus.at < 5000 && (!doc.activeElement || doc.activeElement === doc.body)) {
      searchInput.focus();
      const p = Math.min(lastFocus.caret ?? searchInput.value.length, searchInput.value.length);
      try { searchInput.setSelectionRange(p, p); } catch { /* ignore */ }
    }
  }

  function onQuickFilter(e) {
    const b = e.target.closest('[data-tt-filter]');
    if (!b) return;
    const [id, header, value] = b.dataset.ttFilter.split('|');
    const owner = doc.querySelector(`[data-tt-id="${CSS.escape(id)}"]`);
    const table = owner && owner.querySelector('table');
    if (!table || !table._tt) return;
    const col = table._tt.headers.indexOf(header);
    if (col < 0) return;
    if (table._tt.st.f[col] === value) delete table._tt.st.f[col]; else table._tt.st.f[col] = value;
    table._tt.st.page = 1;
    const bar = (table.parentElement.classList.contains('tbl') ? table.parentElement : table).previousElementSibling;
    if (bar && bar.classList.contains('tt-toolbar')) {
      const lab = bar.querySelector(`.tt-filter[data-col="${col}"] select`);
      if (lab) lab.value = table._tt.st.f[col] ?? '';
    }
    table._tt.apply();
    doc.querySelectorAll(`[data-tt-filter^="${CSS.escape(id)}|"]`).forEach((x) => x.classList.toggle('tt-on', x.dataset.ttFilter.split('|')[2] === table._tt.st.f[col]));
    owner.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }

  function enhanceLog(box) {
    if (box.dataset.tt || box.closest('[data-no-enhance]') || box.classList.contains('tt-logview')) return;
    box.dataset.tt = '1';
    const key = `log:${(location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/")}`;
    const bar = el('div', 'tt-toolbar');
    const sw = el('label', 'tt-search');
    const input = el('input'); input.type = 'search'; input.placeholder = 'Filter log lines...'; input.setAttribute('aria-label', 'Filter log lines');
    input.value = loadJson(store, `tt:${key}`)?.q || '';
    sw.appendChild(input); bar.appendChild(sw);
    const hits = el('span', 'tt-loghits'); bar.appendChild(hits);
    box.parentNode.insertBefore(bar, box);
    const view = el('div', 'log tt-logview'); view.hidden = true;
    box.parentNode.insertBefore(view, box.nextSibling);
    const render = () => {
      const q = norm(input.value).toLowerCase();
      saveJson(store, `tt:${key}`, { q: input.value });
      const lines = box.textContent.split('\n').filter((l) => l.trim());
      if (!q) { view.hidden = true; box.hidden = false; hits.textContent = `${lines.length} lines`; return; }
      const terms = q.split(' ');
      const m = lines.filter((l) => { const s = l.toLowerCase(); return terms.every((t) => s.includes(t)); });
      view.textContent = m.length ? m.join('\n') : 'No matching lines.';
      view.hidden = false; box.hidden = true; hits.textContent = `${m.length} of ${lines.length} lines`;
      view.scrollTop = view.scrollHeight;
    };
    let t = null;
    input.addEventListener('input', () => { clearTimeout(t); t = setTimeout(render, 120); });
    new MutationObserver(render).observe(box, { childList: true, characterData: true, subtree: true });
    render();
  }

  function scan(root) {
    if (!root || !root.querySelectorAll || !root.isConnected) return;
    if (root.matches && root.matches('table')) enhanceTable(root);
    root.querySelectorAll('table').forEach(enhanceTable);
    if (root.matches && root.matches('.log')) enhanceLog(root);
    root.querySelectorAll('.log').forEach(enhanceLog);
  }
  let pending = false;
  const queue = new Set();
  function schedule(node) {
    queue.add(node);
    if (pending) return;
    pending = true;
    // enhance in the same frame the app rendered in, so lists never flash unpaged
    queueMicrotask(() => { pending = false; const nodes = [...queue]; queue.clear(); nodes.forEach(scan); });
  }
  const OWN = ['tt-toolbar', 'tt-footer', 'tt-logview', 'tt-noresults', 'tt-note'];
  function start() {
    scan(doc.body);
    new MutationObserver((muts) => {
      for (const m of muts) for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.classList && OWN.some((c) => n.classList.contains(c))) continue;
        if (n.matches('tr') && n.closest('table')?.dataset.tt) continue;
        if ((n.matches('.pager, [data-pager]') || n.querySelector('.pager, [data-pager]')) && !n.closest('.tt-footer')) {
          const box = n.closest('.card, section, [data-tt-id]') || n.parentElement;
          box?.querySelectorAll('table').forEach((t) => t._tt?.demote());
        }
        schedule(n);
      }
    }).observe(doc.body, { childList: true, subtree: true });
    doc.addEventListener('click', onQuickFilter);
  }
  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', start); else start();
  global.VCTableTools = core;
})(typeof window !== 'undefined' ? window : globalThis);
