/*
 * VC asset findings (v9): on an asset's Overview tab, the "Top findings" card is replaced by ALL findings of that
 * asset, loaded from the existing findings API. The list tools (table-tools.js) then add search, filters, sorting,
 * rows per page (10/25/50/100/All) and pages. If the findings cannot be loaded, the original top-10 card stays.
 *
 * v13 fix: clicking a CVE opens the same finding pop-up as before (it used to open the advisory URL once the full
 * list had loaded). Ctrl/Shift/middle-click still opens the advisory in a new tab.
 */
(function () {
  'use strict';
  const MAX_ROWS = 20000, CACHE_MS = 60000; // VC_FINDING_TYPES_V1
function vcFindingCategory(f) {
 const s=String(f.component||'').toLowerCase();
 if(s.includes('(nuget')||s.includes('.net')||s.includes('asp.net')||s.includes('dotnet')||s.includes('microsoft.net'))return 'dotnet';
 if(s.includes('(pypi')||s.includes('python')||s.includes('pip '))return 'python';
 if(s.includes('(npm')||s.includes('node.js')||s.includes('nodejs')||s.includes('pnpm'))return 'node';
 if(/embedded in .*\.exe|\.exe|\.dll|\.ocx|native library|go standard library/.test(s))return 'exe';
 return 'other';
}

  const cache = new Map();
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const assetId = () => ((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").match(/^\/assets\/([A-Za-z0-9_-]+)\/?$/) || [])[1];
  const onOverview = () => { const t = new URLSearchParams(location.search).get('tab'); return !t || t === 'overview'; };

  function authHeaders() {
    const h = { Accept: 'application/json' };
    for (const st of [sessionStorage, localStorage]) {
      try {
        for (let i = 0; i < st.length; i++) {
          const k = st.key(i);
          if (/token/i.test(k) && st.getItem(k) && st.getItem(k).length < 300) { h['x-api-token'] = st.getItem(k).replace(/^"|"$/g, ''); return h; }
        }
      } catch { /* ignore */ }
    }
    return h;
  }
  const listOf = (j) => (Array.isArray(j) ? j : Array.isArray(j?.items) ? j.items : Array.isArray(j?.findings) ? j.findings : Array.isArray(j?.rows) ? j.rows : null);
  const totalOf = (j) => [j?.total, j?.count, j?.totalCount].find((x) => Number.isFinite(Number(x)) && x !== null && x !== '');
  const keyOf = (f) => `${f.id ?? ''}|${f.cve}|${f.component}|${f.installedVersion ?? ''}`;

  /** Loads every page. Sends page, offset and limit so it works whichever the server uses; stops when nothing new arrives. */
  async function loadAll(id) {
    const c = cache.get(id);
    if (c && Date.now() - c.at < CACHE_MS) return c.items;
    const seen = new Map();
    let total = null;
    for (let page = 1; page <= 1000 && seen.size < MAX_ROWS; page++) {
      const q = new URLSearchParams({ asset: id, page: String(page), offset: String(seen.size), limit: '500', pageSize: '500' });
      const r = await fetch(`/api/findings?${q}`, { headers: authHeaders(), credentials: 'same-origin' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      const list = listOf(j);
      if (!list) throw new Error('unexpected response');
      if (total === null && totalOf(j) !== undefined) total = Number(totalOf(j));
      let added = 0;
      for (const f of list) { const k = keyOf(f); if (!seen.has(k)) { seen.set(k, f); added++; } }
      if (!list.length || !added || (total !== null && seen.size >= total)) break;
    }
    const items = [...seen.values()];
    cache.set(id, { at: Date.now(), items, total });
    return items;
  }

  const PRI = (p) => { const m = String(p || '').match(/^P(\d)/); return m ? Number(m[1]) : 9; };
  const SEV = { Critical: 0, High: 1, Medium: 2, Low: 3, None: 4, Unknown: 5 };
  const lists = new Map(); // box id -> sorted findings (the row's data-af-i indexes into it)
  function row(f, i) {
    const sev = esc(f.severity || 'Unknown');
    const score = f.cvss ?? f.score;
    const kev = f.exploited || f.kev ? ' <span class="tag kev">KEV</span>' : '';
    const refs = f.references || []; // v13.5: link the CVE to its advisory page, not a download page
    const ref = refs.find((u) => /^https:\/\/(msrc\.microsoft\.com\/update-guide\/vulnerability\/|nvd\.nist\.gov\/vuln\/detail\/|www\.cve\.org\/CVERecord|osv\.dev\/vulnerability\/|github\.com\/advisories\/)/.test(u)) || refs.find((u) => /^https:\/\//.test(u)) || `https://www.cve.org/CVERecord?id=${encodeURIComponent(f.cve)}`;
    const conf = f.confidence || '';
    const confCls = conf === 'High' ? 'ok' : conf === 'Medium' ? 'info' : 'warn';
    const review = f.review?.status || f.reviewStatus || f.reviewState || f.state || 'Open';
    return `<tr><td>${esc(f.priority || '')}</td><td><span class="sev ${sev}">${sev}</span>${score != null && score !== '' ? `<div class="small muted">${esc(score)}</div>` : ''}</td>`
      + `<td><a href="${esc(ref)}" target="_blank" rel="noopener noreferrer" data-af-i="${i}" title="Open details (Ctrl+click: open advisory)">${esc(f.cve)}</a>${kev}</td><td>${esc(f.component)}</td>`
      + `<td><span class="mono">${esc(f.installedVersion ?? '')}</span></td><td><span class="mono">${esc(f.fixedVersion ?? '')}</span></td>`
      + `<td>${conf ? `<span class="tag ${confCls}">${esc(conf)} conf.</span>` : ''}</td><td>${esc(review)}</td></tr>`;
  }
  function render(card, items, id) {
    const selected = card.dataset.vcFindingType || '';
 const subset = selected ? items.filter(f=>vcFindingCategory(f)===selected) : items;
 const sorted = [...subset].sort((a, b) => PRI(a.priority) - PRI(b.priority) || (SEV[a.severity] ?? 5) - (SEV[b.severity] ?? 5) || (Number(b.cvss) || 0) - (Number(a.cvss) || 0));
    const h2 = card.querySelector('h2');
    if (h2) h2.textContent = `All findings for this asset (${subset.length}${selected ? ' filtered' : ''})`;
 let picker=card.querySelector('[data-vc-type-filter]');
 if(!picker){picker=document.createElement('label');picker.className='f';picker.dataset.vcTypeFilter='1';picker.textContent='Vulnerability type ';const select=document.createElement('select');select.innerHTML='<option value="">All</option><option value="exe">EXE / DLL / OCX</option><option value="python">Python</option><option value="node">Node.js</option><option value="dotnet">.NET</option><option value="other">Other</option>';select.addEventListener('change',()=>{card.dataset.vcFindingType=select.value;render(card,items,id)});picker.appendChild(select);card.appendChild(picker)}
 picker.querySelector('select').value=selected;
    const box = document.createElement('div');
    box.dataset.ttId = `asset-findings-${id}`;
    box.dataset.afBox = id;
    lists.set(id, sorted);
    box.innerHTML = subset.length
      ? `<div class="tbl"><table><thead><tr><th>Priority</th><th>Severity</th><th>CVE / advisory</th><th>Component</th><th>Installed</th><th>Fix</th><th>Confidence</th><th>Review</th></tr></thead><tbody>${sorted.map((f, i) => row(f, i)).join('')}</tbody></table></div>`
      : '<p class="muted">No findings for this asset.</p>';
    for (const ch of [...card.children]) if (!ch.querySelector('h2') && !ch.matches('h2') && !ch.matches('[data-vc-type-filter]')) ch.remove();
    card.appendChild(box);
  }
  function findCard() {
    for (const h of document.querySelectorAll('#content h2')) if (/^\s*Top findings\s*$/i.test(h.textContent)) return h.closest('.card, section');
    return null;
  }
  let busy = false;
  async function upgrade() {
    const id = assetId();
    if (!id || !onOverview() || busy) return;
    const card = findCard();
    if (!card || card.dataset.allFindings) return;
    card.dataset.allFindings = 'loading'; { const h = card.querySelector('h2'); if (h) h.textContent = 'Top findings (loading all findings...)'; } /* VC_V14 */
    busy = true;
    try {
      const items = await loadAll(id);
      if (card.isConnected) { card.dataset.allFindings = 'done'; render(card, items, id); }
    } catch (e) {
      card.dataset.allFindings = 'failed'; { const h = card.querySelector('h2'); if (h) h.textContent = 'Top findings'; }
      const n = document.createElement('p');
      n.className = 'small muted';
      n.textContent = `Showing the top findings only (could not load all: ${e.message}). Use "All findings" for the full list.`;
      card.appendChild(n);
    } finally { busy = false; }
  }
  // Finding pop-up: uses app.js's own dialog (window.__vcFindingDetail + review states), like the original top-10 list.
  let states = null;
  async function openDetail(f) {
    if (!states) {
      const r = await fetch('/api/review-states', { headers: authHeaders(), credentials: 'same-origin' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      states = await r.json();
    }
    window.__vcFindingDetail(f, states, () => { cache.clear(); location.reload(); });
  }
  document.addEventListener('click', (ev) => {
    const a = ev.target.closest && ev.target.closest('a[data-af-i]');
    if (!a) return;
    const box = a.closest('[data-af-box]');
    const f = box && (lists.get(box.dataset.afBox) || [])[Number(a.dataset.afI)];
    if (!f || typeof window.__vcFindingDetail !== 'function') return; // fall back to the link
    if (ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return; // new tab / window: keep the link
    ev.preventDefault();
    openDetail(f).catch(() => window.open(a.href, '_blank', 'noopener,noreferrer'));
  });

  const start = () => {
    upgrade();
    new MutationObserver(() => { if (findCard() && !findCard().dataset.allFindings) upgrade(); }).observe(document.getElementById('content') || document.body, { childList: true, subtree: true });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
