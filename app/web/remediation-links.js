/*
 * VC v10.2: advisory links on remediation views.
 *  - Every CVE / GHSA id shown in a list on any page becomes a link (NVD for CVEs, GitHub for GHSA).
 *  - On the Remediation page and an asset's Remediation tab, each fix action gets "Show N advisories":
 *    the advisories that fix resolves, each linked (same links as the asset Overview list), with severity and KEV.
 * Data comes from the scanner's own /api/findings. If it cannot be loaded, the page stays as it is.
 */
(function () {
  'use strict';
  const MAX = 20000, CACHE_MS = 60000;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const norm = (s) => String(s ?? '').replace(/\s+/g, ' ').trim().toLowerCase();
  const ID_RE = /\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b/gi;
  const ID_TEST = new RegExp(ID_RE.source, 'i');
  const linkFor = (id) => (/^CVE-/i.test(id) ? `https://nvd.nist.gov/vuln/detail/${id.toUpperCase()}` : `https://github.com/advisories/${id}`);

  // ---------- 1. linkify ids in list cells ----------
  function linkify(root) {
    for (const td of root.querySelectorAll('td')) {
      if (td.dataset.rlLinked) continue;
      td.dataset.rlLinked = '1';
      const walker = document.createTreeWalker(td, NodeFilter.SHOW_TEXT, { acceptNode: (n) => (n.parentElement.closest('a, button, select, option, input, textarea, summary') ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT) });
      const nodes = [];
      while (walker.nextNode()) if (ID_TEST.test(walker.currentNode.nodeValue)) nodes.push(walker.currentNode);
      for (const t of nodes) {
        const frag = document.createDocumentFragment();
        let last = 0;
        const v = t.nodeValue;
        v.replace(ID_RE, (m, id, off) => {
          frag.appendChild(document.createTextNode(v.slice(last, off)));
          const a = document.createElement('a');
          a.href = linkFor(id); a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = m;
          frag.appendChild(a);
          last = off + m.length;
          return m;
        });
        frag.appendChild(document.createTextNode(v.slice(last)));
        t.replaceWith(frag);
      }
    }
  }

  // ---------- 2. advisories per fix action ----------
  const assetId = () => ((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").match(/^\/assets\/([A-Za-z0-9_-]+)\/?$/) || [])[1];
  const onRemediation = () => /^\/remediation\/?$/.test((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/")) || (assetId() && new URLSearchParams(location.search).get('tab') === 'remediation');
  function headers() {
    const h = { Accept: 'application/json' };
    for (const st of [sessionStorage, localStorage]) {
      try { for (let i = 0; i < st.length; i++) { const k = st.key(i), v = st.getItem(k); if (/token/i.test(k) && v && v.length < 300) { h['x-api-token'] = v.replace(/^"|"$/g, ''); return h; } } } catch { /* ignore */ }
    }
    return h;
  }
  const listOf = (j) => (Array.isArray(j) ? j : Array.isArray(j?.items) ? j.items : Array.isArray(j?.findings) ? j.findings : Array.isArray(j?.rows) ? j.rows : null);
  const cache = new Map();
  async function loadFindings(asset) {
    const k = asset || '*', c = cache.get(k);
    if (c && Date.now() - c.at < CACHE_MS) return c.items;
    const seen = new Map();
    let total = null;
    for (let page = 1; page <= 1000 && seen.size < MAX; page++) {
      const q = new URLSearchParams({ page: String(page), offset: String(seen.size), limit: '500', pageSize: '500' });
      if (asset) q.set('asset', asset);
      const r = await fetch(`/api/findings?${q}`, { headers: headers(), credentials: 'same-origin' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      const list = listOf(j);
      if (!list) throw new Error('unexpected response');
      if (total === null && Number.isFinite(Number(j?.total))) total = Number(j.total);
      let added = 0;
      for (const f of list) { const key = `${f.id ?? ''}|${f.assetId ?? f.asset ?? ''}|${f.cve}|${f.component}|${f.installedVersion ?? ''}`; if (!seen.has(key)) { seen.set(key, f); added++; } }
      if (!list.length || !added || (total !== null && seen.size >= total)) break;
    }
    const items = [...seen.values()];
    cache.set(k, { at: Date.now(), items });
    return items;
  }
  const SEV = { Critical: 0, High: 1, Medium: 2, Low: 3 };
  function advisoryList(list) {
    const byCve = new Map();
    for (const f of list) {
      const id = String(f.cve || '');
      if (!id) continue;
      const o = byCve.get(id) || { id, sev: f.severity || 'Unknown', kev: false, comps: new Set(), ref: null };
      if ((SEV[f.severity] ?? 9) < (SEV[o.sev] ?? 9)) o.sev = f.severity;
      o.kev = o.kev || !!(f.exploited || f.kev);
      if (f.component) o.comps.add(f.component);
      o.ref = o.ref || (f.references || []).find((u) => /^https:\/\/(msrc\.microsoft\.com\/update-guide\/vulnerability\/|nvd\.nist\.gov\/vuln\/detail\/|www\.cve\.org\/CVERecord|osv\.dev\/vulnerability\/|github\.com\/advisories\/)/.test(u)) || (f.references || []).find((u) => /^https:\/\//.test(u)) || null; // v13.5: advisory page first
      byCve.set(id, o);
    }
    const rows = [...byCve.values()].sort((a, b) => Number(b.kev) - Number(a.kev) || (SEV[a.sev] ?? 9) - (SEV[b.sev] ?? 9) || a.id.localeCompare(b.id));
    return rows;
  }
  function details(rows) {
    const d = document.createElement('details');
    d.className = 'rl-adv small';
    d.dataset.rl = '1';
    const shown = rows.slice(0, 300);
    d.innerHTML = `<summary>Show ${rows.length} ${rows.length === 1 ? 'advisory' : 'advisories'}</summary><ul class="rl-list">${shown.map((r) =>
      `<li><a href="${esc(r.ref || linkFor(r.id))}" target="_blank" rel="noopener noreferrer">${esc(r.id)}</a> <span class="sev ${esc(r.sev)}">${esc(r.sev)}</span>${r.kev ? ' <span class="tag kev">KEV</span>' : ''} <span class="muted">${esc([...r.comps].slice(0, 3).join(', '))}${r.comps.size > 3 ? ` +${r.comps.size - 3}` : ''}</span></li>`).join('')}</ul>`
      + (rows.length > shown.length ? `<p class="muted">+${rows.length - shown.length} more - open Findings and search for this action.</p>` : '');
    return d;
  }
  let busy = false;
  async function enhanceRemediation() {
    if (!onRemediation() || busy) return;
    const content = document.getElementById('content');
    if (!content) return;
    const cells = [...content.querySelectorAll('td')].filter((td) => !td.dataset.rlDone && !td.closest('.rl-adv'));
    if (!cells.length) return;
    busy = true;
    try {
      const items = await loadFindings(assetId());
      const byAction = new Map();
      for (const f of items) {
        const a = norm(f.fixAction);
        if (!a) continue;
        if (!byAction.has(a)) byAction.set(a, []);
        byAction.get(a).push(f);
      }
      const actions = [...byAction.keys()];
      for (const td of cells) {
        td.dataset.rlDone = '1';
        const t = norm(td.textContent);
        if (t.length < 15) continue;
        const a = byAction.has(t) ? t : actions.find((x) => x.startsWith(t.replace(/(\.\.\.|\u2026)$/, '').trim()) || t.startsWith(x));
        if (!a) continue;
        td.appendChild(details(advisoryList(byAction.get(a))));
      }
    } catch { /* keep the page as it is */ } finally { busy = false; }
  }

  function run() {
    const c = document.getElementById('content') || document.body;
    linkify(c);
    enhanceRemediation();
  }
  let pending = false;
  const schedule = () => { if (pending) return; pending = true; setTimeout(() => { pending = false; run(); }, 50); };
  const start = () => {
    run();
    new MutationObserver((m) => { if (m.some((x) => [...x.addedNodes].some((n) => n.nodeType === 1 && !n.closest?.('.rl-adv') && !(n.tagName === 'A' && n.parentElement?.closest('td')?.dataset.rlLinked)))) schedule(); })
      .observe(document.getElementById('content') || document.body, { childList: true, subtree: true });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
