/* VC naming helpers (v7): "Use this name" buttons and the Name Finder on the Coverage tab. */
(function () {
  'use strict';
  async function call(url, body) {
    if (typeof window.__vcApi === 'function') return body === undefined ? window.__vcApi(url) : window.__vcApi(url, { method: 'POST', body });
    const r = await fetch(url, body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }
  function note(msg) {
    const box = document.getElementById('toast');
    if (!box) { alert(msg); return; }
    const d = document.createElement('div'); d.textContent = msg; box.appendChild(d); setTimeout(() => d.remove(), 7000);
  }
  const assetId = () => ((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").match(/^\/assets\/([A-Za-z0-9]+)/) || [])[1];
  async function accept(program, vendor, product, btn) {
    if (!confirm(`Use the CVE List name "${vendor} / ${product}" for "${program}"?\n\nOnly do this if it is the same product. The scanner will then compare its version with those records.`)) return;
    if (btn) btn.disabled = true;
    try {
      await call('/api/naming/accept', { program, vendor, product });
      if (btn) btn.textContent = 'Added';
      const a = assetId();
      if (a && confirm('Name added. Re-verify this asset now (offline, uses the saved inventory)?')) {
        const r = await call('/api/reverify', { assetIds: [a] });
        location.href = `/scans/${r.jobId}`;
      } else note('Name added. Click "Re-verify (offline)" to apply it.');
    } catch (err) { if (btn) btn.disabled = false; note(`Not added: ${err.message}`); }
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-accept-name]');
    if (b) { accept(b.dataset.program, b.dataset.vendor, b.dataset.product, b); return; }
    const a = e.target.closest('[data-nf-assign]');
    if (a) {
      const sel = a.parentElement.querySelector('select');
      if (!sel || !sel.value) { note('Choose the installed program first.'); return; }
      accept(sel.value, a.dataset.vendor, a.dataset.product, a);
    }
  });
  document.addEventListener('submit', async (e) => {
    const f = e.target.closest('[data-name-finder]');
    if (!f) return;
    e.preventDefault();
    const q = f.querySelector('input').value.trim();
    const out = f.parentElement.querySelector('.nf-results');
    if (q.length < 2) { out.textContent = 'Type at least 2 characters.'; return; }
    out.textContent = 'Searching...';
    let programs = [];
    try { programs = JSON.parse(f.dataset.programs || '[]'); } catch { programs = []; }
    try {
      const r = await call(`/api/naming/search?q=${encodeURIComponent(q)}`);
      const items = r.items || [];
      out.textContent = '';
      if (!items.length) { out.textContent = r.note || 'No names in the downloaded CVE List contain all of these words.'; return; }
      const tbl = document.createElement('table');
      tbl.innerHTML = '<thead><tr><th>Vendor</th><th>Product</th><th>Records</th><th>Assign to installed program</th></tr></thead><tbody></tbody>';
      const tb = tbl.querySelector('tbody');
      for (const it of items) {
        const tr = document.createElement('tr');
        for (const v of [it.vendor, it.product, String(it.records)]) { const td = document.createElement('td'); td.textContent = v; tr.appendChild(td); }
        const td = document.createElement('td');
        const sel = document.createElement('select');
        sel.appendChild(new Option('Choose program...', ''));
        for (const p of programs) sel.appendChild(new Option(p, p));
        const btn = document.createElement('button');
        btn.type = 'button'; btn.className = 'tt-btn'; btn.textContent = 'Assign';
        btn.dataset.nfAssign = '1'; btn.dataset.vendor = it.vendor; btn.dataset.product = it.product;
        td.append(sel, ' ', btn);
        tr.appendChild(td);
        tb.appendChild(tr);
      }
      const wrap = document.createElement('div'); wrap.className = 'tbl'; wrap.appendChild(tbl);
      out.appendChild(wrap);
    } catch (err) { out.textContent = `Search failed: ${err.message}`; }
  });
})();
