'use strict';
/*
 * VC v13.1 - PDF writer for reports (no npm dependencies). Streams to a file page by page (low memory).
 *  - Standard PDF fonts Helvetica / Helvetica-Bold (WinAnsi), text wrapped with the real font metrics
 *  - tables that repeat their header on every page and split very tall rows instead of cutting text
 *  - clickable web links and internal links, bookmarks (outline), "Page X of Y" footers
 *  - content streams are Flate-compressed
 * Characters outside Windows-1252 are written as "?" (the standard fonts cannot show them).
 */
const zlib = require('node:zlib');
const fs = require('node:fs');

const HELV = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584,761,556,556,222,556,333,1000,556,556,333,1000,667,333,1000,556,611,556,556,222,222,333,333,350,556,1000,333,1000,500,333,944,556,500,667,278,333,556,556,556,556,260,556,333,737,370,556,584,333,737,333,400,584,333,333,333,556,537,278,333,333,365,556,834,834,834,611,667,667,667,667,667,667,1000,722,667,667,667,667,278,278,278,278,722,722,778,778,778,778,778,584,778,722,722,722,722,667,667,611,556,556,556,556,556,556,889,500,556,556,556,556,278,278,278,278,556,556,556,556,556,556,556,584,611,556,556,556,556,500,556,500];
const HELV_B = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584,761,556,611,278,556,500,1000,556,556,333,1000,667,333,1000,611,611,611,611,278,278,500,500,350,556,1000,333,1000,556,333,944,611,500,667,278,333,556,556,556,556,280,556,333,737,370,556,584,333,737,333,400,584,333,333,333,611,556,278,333,333,365,556,834,834,834,611,722,722,722,722,722,722,1000,722,667,667,667,667,278,278,278,278,722,722,778,778,778,778,778,584,778,722,722,722,722,667,667,611,556,556,556,556,556,556,889,556,556,556,556,556,278,278,278,278,611,611,611,611,611,611,611,584,611,611,611,611,611,556,611,556];

const CP1252 = { 0x20AC: 0x80, 0x201A: 0x82, 0x0192: 0x83, 0x201E: 0x84, 0x2026: 0x85, 0x2020: 0x86, 0x2021: 0x87, 0x02C6: 0x88, 0x2030: 0x89, 0x0160: 0x8A,
  0x2039: 0x8B, 0x0152: 0x8C, 0x017D: 0x8E, 0x2018: 0x91, 0x2019: 0x92, 0x201C: 0x93, 0x201D: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97, 0x02DC: 0x98,
  0x2122: 0x99, 0x0161: 0x9A, 0x203A: 0x9B, 0x0153: 0x9C, 0x017E: 0x9E, 0x0178: 0x9F };
const SUBST = { 0x2192: '->', 0x2190: '<-', 0x2264: '<=', 0x2265: '>=', 0x2260: '!=', 0x2248: '~', 0x2212: '-', 0x2010: '-', 0x2011: '-', 0x2012: '-',
  0x2032: "'", 0x2033: '"', 0x200B: '', 0xFEFF: '', 0x2713: '*', 0x2715: 'x' };

/** Text -> one byte per character (Windows-1252), newlines removed. */
function enc(s) {
  let out = '';
  for (const ch of String(s ?? '')) {
    const c = ch.codePointAt(0);
    if (c === 9) { out += ' '; continue; }
    if (c < 32) continue;
    if (c === 0xA0) { out += ' '; continue; }
    if (c < 127 || (c > 0xA0 && c <= 0xFF)) { out += String.fromCharCode(c); continue; }
    if (CP1252[c]) { out += String.fromCharCode(CP1252[c]); continue; }
    if (SUBST[c] !== undefined) { out += SUBST[c]; continue; }
    out += '?';
  }
  return out;
}
const lit = (s) => `(${s.replace(/[\\()]/g, '\\$&').replace(/[\x80-\xff]/g, (c) => `\\${c.charCodeAt(0).toString(8).padStart(3, '0')}`)})`;
const n2 = (n) => (Math.round(n * 100) / 100).toString();
function rgb(hex) {
  const h = String(hex || '#000000').replace('#', '');
  return [0, 2, 4].map((i) => n2(parseInt(h.slice(i, i + 2), 16) / 255)).join(' ');
}

const C = {
  ink: '#1B2A3D', muted: '#5F6F84', faint: '#8A98AB', line: '#D5DCE6', grid: '#E3E8EF', zebra: '#F6F8FB',
  navy: '#0E1B31', pri: '#2457C5', priSoft: '#EAF0FC', white: '#FFFFFF',
  crit: '#B4183A', critSoft: '#FDECEF', high: '#C4520F', highSoft: '#FDF0E7', med: '#9A7300', medSoft: '#FDF6DC',
  low: '#23764A', lowSoft: '#E7F5ED', info: '#2A5FB0', infoSoft: '#E9F1FC', warn: '#9A6200', warnSoft: '#FDF3E1',
};

class Pdf {
  /**
   * Streams the PDF to `file` while it is built: each finished page is compressed and written immediately,
   * so memory stays small however long the report is. Call finish() at the end.
   */
  constructor(meta = {}, file) {
    if (!file) throw new Error('Pdf: output file required');
    this.W = 595.28; this.H = 841.89; this.M = 40;
    this.top = 62; this.bottom = this.H - 50;
    this.pages = []; this.marks = []; this.meta = meta;
    this.page = null; this.y = 0; this.header = { left: '', right: '' };
    this.file = file;
    this.fd = fs.openSync(file, 'w');
    this.off = 0; this.offsets = []; this.next = 1;
    this.ids = { catalog: this.id(), pages: this.id(), f1: this.id(), f2: this.id(), info: this.id() };
    this.raw(Buffer.from('%PDF-1.7\n%\xE2\xE3\xCF\xD3\n', 'latin1'));
  }
  id() { return this.next++; }
  raw(buf) { fs.writeSync(this.fd, buf); this.off += buf.length; }
  obj(id, body) {
    this.offsets[id] = this.off;
    this.raw(Buffer.concat([Buffer.from(`${id} 0 obj\n`, 'latin1'), Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1'), Buffer.from('\nendobj\n', 'latin1')]));
  }
  stream(id, text) {
    const z = zlib.deflateSync(Buffer.from(text, 'latin1'));
    this.obj(id, Buffer.concat([Buffer.from(`<< /Length ${z.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'), z, Buffer.from('\nendstream', 'latin1')]));
  }
  flush(p) {
    if (!p || p.done || p.reserved) return;
    this.stream(p.contentId, p.ops.join('\n'));
    p.ops = null; p.done = true;
  }

  get cw() { return this.W - 2 * this.M; }

  // ---------- low level (x from left, y from top) ----------
  /** reserved: page is kept in memory until finish() (e.g. a contents page filled at the end). Returns the page. */
  addPage({ cover = false, reserved = false } = {}) {
    if (this.page && !this.page.reserved) this.flush(this.page);
    this.page = { ops: [], links: [], header: { ...this.header }, cover, reserved, pageId: this.id(), contentId: this.id(), done: false };
    this.pages.push(this.page);
    this.y = cover ? 0 : this.top;
    return this.page;
  }
  setHeader(left, right) {
    this.header = { left: left || '', right: right || '' }; // applies to pages added from now on
  }
  /** Runs fn with a reserved page as the current page. */
  onPage(pg, fn) {
    const keep = [this.page, this.y];
    this.page = pg; this.y = this.top;
    try { fn(); } finally { [this.page, this.y] = keep; }
  }
  /** Moves pages [from, to) (creation indexes) so they start at index `at`. */
  movePages(from, to, at) {
    const part = this.pages.splice(from, to - from);
    this.pages.splice(at, 0, ...part);
  }
  op(s) { this.page.ops.push(s); }
  rect(x, y, w, h, fill, stroke, lw = 0.5) {
    if (!fill && !stroke) return;
    let s = '';
    if (fill) s += `${rgb(fill)} rg `;
    if (stroke) s += `${rgb(stroke)} RG ${n2(lw)} w `;
    s += `${n2(x)} ${n2(this.H - y - h)} ${n2(w)} ${n2(h)} re ${fill && stroke ? 'B' : fill ? 'f' : 'S'}`;
    this.op(s);
  }
  line(x1, y1, x2, y2, color = C.line, lw = 0.5) {
    this.op(`${rgb(color)} RG ${n2(lw)} w ${n2(x1)} ${n2(this.H - y1)} m ${n2(x2)} ${n2(this.H - y2)} l S`);
  }
  /** s must already be encoded (enc). y = baseline from the top. */
  textRaw(x, y, s, size = 9, bold = false, color = C.ink) {
    if (!s) return;
    this.op(`BT /F${bold ? 2 : 1} ${n2(size)} Tf ${rgb(color)} rg 1 0 0 1 ${n2(x)} ${n2(this.H - y)} Tm ${lit(s)} Tj ET`);
  }
  text(x, y, s, size, bold, color) { this.textRaw(x, y, enc(s), size, bold, color); }
  /** target: "https://..." or { page, y } for an internal jump. */
  link(x, y, w, h, target) {
    if (!target) return;
    if (typeof target === 'string' && !/^https?:\/\/[^\s]+$/i.test(target)) return;
    this.page.links.push({ x, y, w, h, target });
  }
  widthRaw(s, size, bold) {
    const t = bold ? HELV_B : HELV;
    let w = 0;
    for (let i = 0; i < s.length; i++) w += t[s.charCodeAt(i)] || 556;
    return (w * size) / 1000;
  }
  width(s, size, bold) { return this.widthRaw(enc(s), size, bold); }
  /** Wraps text to lines (encoded). Keeps explicit line breaks; breaks over-long words. Linear time. */
  wrap(text, maxW, size, bold) {
    const t = bold ? HELV_B : HELV;
    const k = size / 1000;
    const space = t[32] * k;
    const wOf = (w) => { let n = 0; for (let i = 0; i < w.length; i++) n += t[w.charCodeAt(i)] || 556; return n * k; };
    const out = [];
    for (const para of String(text ?? '').split(/\r?\n/)) {
      let cur = '', curW = 0;
      for (let w of enc(para).split(' ')) {
        if (w === '' && cur === '') continue;
        let ww = wOf(w);
        if (cur && curW + space + ww <= maxW) { cur += ` ${w}`; curW += space + ww; continue; }
        if (!cur && ww <= maxW) { cur = w; curW = ww; continue; }
        if (cur) { out.push(cur); cur = ''; curW = 0; }
        if (ww > maxW) { // break the long word by characters
          let piece = '', pw = 0;
          for (let i = 0; i < w.length; i++) {
            const cw = (t[w.charCodeAt(i)] || 556) * k;
            if (piece && pw + cw > maxW) { out.push(piece); piece = ''; pw = 0; }
            piece += w[i]; pw += cw;
          }
          w = piece; ww = pw;
        }
        cur = w; curW = ww;
      }
      out.push(cur);
    }
    while (out.length > 1 && out[out.length - 1] === '') out.pop();
    return out.length ? out : [''];
  }

  // ---------- layout ----------
  ensure(h) { if (this.y + h > this.bottom) { this.addPage(); return true; } return false; }
  space(h) { this.y += h; }
  newSection() { if (this.y > this.top + 1) this.addPage(); }
  bookmark(title, level = 0) { const m = { title, level, page: this.page, y: this.y }; this.marks.push(m); return m; }
  here() { return { page: this.page, y: this.y }; }

  h1(text, { mark = true, level = 1 } = {}) {
    this.ensure(70);
    if (mark) this.bookmark(text, level);
    this.y += 4;
    this.rect(this.M, this.y, 4, 18, C.pri);
    this.text(this.M + 11, this.y + 14, text, 14.5, true, C.navy);
    this.y += 24;
    this.line(this.M, this.y, this.M + this.cw, this.y, C.line, 0.8);
    this.y += 10;
  }
  h2(text) {
    this.ensure(52);
    this.y += 4;
    this.text(this.M, this.y + 11, text, 11, true, C.pri);
    this.y += 17;
  }
  para(text, { size = 8.8, color = C.ink, bold = false, indent = 0, after = 5 } = {}) {
    const lh = size * 1.38;
    for (const ln of this.wrap(text, this.cw - indent, size, bold)) {
      this.ensure(lh);
      this.textRaw(this.M + indent, this.y + size, ln, size, bold, color);
      this.y += lh;
    }
    this.y += after;
  }
  bullets(list, { size = 8.6, color = C.ink } = {}) {
    const lh = size * 1.38;
    for (const item of list) {
      const lines = this.wrap(item, this.cw - 14, size, false);
      lines.forEach((ln, i) => {
        this.ensure(lh);
        if (!i) this.rect(this.M + 3, this.y + size * 0.45, 3, 3, C.pri);
        this.textRaw(this.M + 14, this.y + size, ln, size, false, color);
        this.y += lh;
      });
      this.y += 1.5;
    }
    this.y += 4;
  }
  /** Highlighted note box; kind: info | warn | crit | ok */
  callout(text, kind = 'info', title = '') {
    const map = { info: [C.info, C.infoSoft], warn: [C.warn, C.warnSoft], crit: [C.crit, C.critSoft], ok: [C.low, C.lowSoft] };
    const [fg, bg] = map[kind] || map.info;
    const size = 8.5, lh = size * 1.38, pad = 7;
    const lines = this.wrap(text, this.cw - 2 * pad - 6, size, false);
    const th = title ? lh + 1 : 0;
    const h = lines.length * lh + 2 * pad + th;
    if (h > this.bottom - this.top - 20) { if (title) this.para(title, { bold: true, color: fg }); this.para(text); return; }
    this.ensure(h + 4);
    this.rect(this.M, this.y, this.cw, h, bg);
    this.rect(this.M, this.y, 3, h, fg);
    let y = this.y + pad;
    if (title) { this.text(this.M + pad + 4, y + size, title, size, true, fg); y += th; }
    for (const ln of lines) { this.textRaw(this.M + pad + 4, y + size, ln, size, false, C.ink); y += lh; }
    this.y += h + 8;
  }
  /** KPI tiles: [{ label, value, color }] */
  kpis(items, { perRow = 5 } = {}) {
    const gap = 8, h = 48;
    const w = (this.cw - gap * (perRow - 1)) / perRow;
    for (let i = 0; i < items.length; i += perRow) {
      this.ensure(h + gap);
      items.slice(i, i + perRow).forEach((k, j) => {
        const x = this.M + j * (w + gap);
        this.rect(x, this.y, w, h, '#FAFBFD', C.line, 0.6);
        this.rect(x, this.y, w, 2.5, k.color || C.pri);
        this.text(x + 9, this.y + 25, String(k.value ?? '-'), 17, true, k.color || C.navy);
        const lab = this.wrap(k.label, w - 16, 7.4, false);
        lab.slice(0, 2).forEach((ln, li) => this.textRaw(x + 9, this.y + 36 + li * 8.5, ln, 7.4, false, C.muted));
      });
      this.y += h + gap;
    }
    this.y += 4;
  }
  /**
   * cols: [{ title, w, align }]; rows: arrays of cells. A cell is text or
   * { text, bold, color, fill, link }. Options: size, header (false = key/value style), zebra, after.
   */
  table(cols, rows, o = {}) {
    const size = o.size || 7.6, pad = 3.2, lh = size * 1.3, cw = this.cw;
    const tot = cols.reduce((n, c) => n + (c.w || 1), 0);
    const widths = cols.map((c) => ((c.w || 1) / tot) * cw);
    const xs = []; { let x = this.M; for (const w of widths) { xs.push(x); x += w; } }
    const headerOn = o.header !== false;
    const hdr = headerOn ? cols.map((c, i) => this.wrap(c.title, widths[i] - 2 * pad, size, true)) : null;
    const hdrH = headerOn ? Math.max(...hdr.map((l) => l.length)) * lh + 2 * pad : 0;
    const drawHeader = () => {
      if (!headerOn) return;
      this.rect(this.M, this.y, cw, hdrH, C.navy);
      hdr.forEach((lines, i) => lines.forEach((ln, j) => {
        const tx = cols[i].align === 'right' ? xs[i] + widths[i] - pad - this.widthRaw(ln, size, true) : xs[i] + pad;
        this.textRaw(tx, this.y + pad + j * lh + size * 0.95, ln, size, true, C.white);
      }));
      this.y += hdrH;
    };
    const norm = (c) => (c !== null && typeof c === 'object' && !Array.isArray(c) ? c : { text: c === null || c === undefined || c === '' ? '' : String(c) });
    if (this.y + hdrH + lh * 2 + 2 * pad > this.bottom) this.addPage();
    drawHeader();
    if (!rows.length) {
      const h = lh + 2 * pad;
      this.rect(this.M, this.y, cw, h, '#FAFBFD', C.line, 0.5);
      this.text(this.M + pad, this.y + pad + size * 0.95, o.empty || 'No records.', size, false, C.muted);
      this.y += h + (o.after ?? 10);
      return;
    }
    rows.forEach((row, ri) => {
      const cells = cols.map((_, i) => norm(row[i]));
      const lines = cells.map((c, i) => this.wrap(c.text, widths[i] - 2 * pad, size, !!(c.bold || (cols[i].bold))));
      const total = Math.max(1, ...lines.map((l) => l.length));
      let start = 0, guard = 0;
      while (start < total && guard++ < 10000) {
        const fresh = this.y <= this.top + hdrH + 0.5;
        const k = Math.floor((this.bottom - this.y - 2 * pad) / lh);
        const remaining = total - start;
        if (!fresh && k < Math.min(remaining, 3)) { this.addPage(); drawHeader(); continue; }
        const take = Math.max(1, Math.min(k, remaining));
        const h = take * lh + 2 * pad;
        const zebra = o.zebra !== false && ri % 2 === 1;
        if (zebra) this.rect(this.M, this.y, cw, h, C.zebra);
        cells.forEach((c, i) => { if (c.fill) this.rect(xs[i], this.y, widths[i], h, c.fill); });
        cells.forEach((c, i) => {
          const bold = !!(c.bold || cols[i].bold);
          lines[i].slice(start, start + take).forEach((ln, j) => {
            if (!ln) return;
            const lw = this.widthRaw(ln, size, bold);
            const tx = cols[i].align === 'right' ? xs[i] + widths[i] - pad - lw : xs[i] + pad;
            const by = this.y + pad + j * lh + size * 0.95;
            this.textRaw(tx, by, ln, size, bold, c.color || cols[i].color || C.ink);
            if (c.link) {
              this.line(tx, by + 1, tx + lw, by + 1, c.color || C.pri, 0.3);
              this.link(tx, by - size, lw, size * 1.3, c.link);
            }
          });
        });
        for (const xx of xs.slice(1)) this.line(xx, this.y, xx, this.y + h, C.grid, 0.3);
        this.line(this.M, this.y, this.M, this.y + h, C.line, 0.5);
        this.line(this.M + cw, this.y, this.M + cw, this.y + h, C.line, 0.5);
        this.line(this.M, this.y + h, this.M + cw, this.y + h, C.line, 0.4);
        this.y += h; start += take;
      }
    });
    this.y += o.after ?? 10;
  }
  /** Key/value table: pairs [[label, value]] where value may be a cell object. */
  kv(pairs, { labelW = 0.27, size = 7.9, after } = {}) {
    const rows = pairs.filter((p) => p).map(([k, v]) => [{ text: k, bold: true, color: C.muted, fill: '#F3F6FA' }, v]);
    this.table([{ title: '', w: labelW }, { title: '', w: 1 - labelW }], rows, { header: false, zebra: false, size, after });
  }

  // ---------- output ----------
  /** Writes the remaining objects (headers/footers, page tree, links, bookmarks, xref) and closes the file. */
  finish() {
    if (!this.pages.length) this.addPage();
    const N = this.pages.length;
    const index = new Map(this.pages.map((p, i) => [p, i]));
    for (const p of this.pages) if (p.reserved) { p.reserved = false; this.flush(p); }
    this.flush(this.page);
    // header + footer of every non-cover page: a second small content stream
    this.pages.forEach((p, i) => {
      p.decoId = null;
      if (p.cover) return;
      this.page = { ops: [] };
      const y0 = 30;
      this.text(this.M, y0 + 8, p.header.left, 7.4, true, C.navy);
      if (p.header.right) { const r = enc(p.header.right); this.textRaw(this.W - this.M - this.widthRaw(r, 7.4, false), y0 + 8, r, 7.4, false, C.muted); }
      this.line(this.M, y0 + 14, this.W - this.M, y0 + 14, C.pri, 0.8);
      const fy = this.H - 30;
      this.line(this.M, fy - 10, this.W - this.M, fy - 10, C.line, 0.5);
      this.text(this.M, fy, this.meta.footer || 'Confidential - internal use only', 7, false, C.faint);
      const pg = enc(`Page ${i + 1} of ${N}`);
      this.textRaw(this.W - this.M - this.widthRaw(pg, 7, false), fy, pg, 7, false, C.faint);
      p.decoId = this.id();
      this.stream(p.decoId, this.page.ops.join('\n'));
    });
    this.page = null;
    const str = (s) => lit(enc(s));
    const dest = (pg, y) => `[${(pg && index.has(pg) ? pg : this.pages[0]).pageId} 0 R /XYZ 0 ${n2(Math.min(this.H, this.H - (y || 0) + 14))} 0]`;
    // links
    for (const p of this.pages) {
      p.annots = p.links.map((l) => {
        const id = this.id();
        const r = `[${n2(l.x)} ${n2(this.H - l.y - l.h)} ${n2(l.x + l.w)} ${n2(this.H - l.y)}]`;
        const act = typeof l.target === 'string' ? `/A << /S /URI /URI ${lit(enc(l.target))} >>` : `/Dest ${dest(l.target.page, l.target.y)}`;
        this.obj(id, `<< /Type /Annot /Subtype /Link /Rect ${r} /Border [0 0 0] ${act} >>`);
        return id;
      });
      p.links = null;
    }
    for (const p of this.pages) {
      this.obj(p.pageId, `<< /Type /Page /Parent ${this.ids.pages} 0 R /MediaBox [0 0 ${n2(this.W)} ${n2(this.H)}] /Resources << /Font << /F1 ${this.ids.f1} 0 R /F2 ${this.ids.f2} 0 R >> >> /Contents ${p.decoId ? `[${p.contentId} 0 R ${p.decoId} 0 R]` : `${p.contentId} 0 R`}${p.annots.length ? ` /Annots [${p.annots.map((a) => `${a} 0 R`).join(' ')}]` : ''} >>`);
    }
    // bookmarks in page order: level-0 items with level-1 children
    const marks = this.marks.filter((m) => index.has(m.page)).sort((a, b) => index.get(a.page) - index.get(b.page) || a.y - b.y);
    const tops = [];
    for (const m of marks) {
      if (m.level <= 0 || !tops.length) tops.push({ ...m, kids: [] });
      else tops[tops.length - 1].kids.push({ ...m, kids: [] });
    }
    let outlinesId = null;
    if (tops.length) {
      outlinesId = this.id();
      const assign = (list) => list.forEach((x) => { x.id = this.id(); assign(x.kids); });
      assign(tops);
      const count = (list) => list.reduce((n, x) => n + 1 + count(x.kids), 0);
      const write = (list, parent) => list.forEach((x, i) => {
        const parts = [`/Title ${str(x.title)}`, `/Parent ${parent} 0 R`, `/Dest ${dest(x.page, x.y)}`];
        if (i > 0) parts.push(`/Prev ${list[i - 1].id} 0 R`);
        if (i < list.length - 1) parts.push(`/Next ${list[i + 1].id} 0 R`);
        if (x.kids.length) parts.push(`/First ${x.kids[0].id} 0 R /Last ${x.kids[x.kids.length - 1].id} 0 R /Count -${x.kids.length}`);
        this.obj(x.id, `<< ${parts.join(' ')} >>`);
        write(x.kids, x.id);
      });
      write(tops, outlinesId);
      this.obj(outlinesId, `<< /Type /Outlines /First ${tops[0].id} 0 R /Last ${tops[tops.length - 1].id} 0 R /Count ${count(tops)} >>`);
    }
    const d = new Date();
    const pd = `D:${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')}${String(d.getUTCHours()).padStart(2, '0')}${String(d.getUTCMinutes()).padStart(2, '0')}${String(d.getUTCSeconds()).padStart(2, '0')}Z`;
    this.obj(this.ids.f1, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
    this.obj(this.ids.f2, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
    this.obj(this.ids.info, `<< /Title ${str(this.meta.title || 'Report')} /Subject ${str(this.meta.subject || '')} /Author ${str(this.meta.author || '')} /Creator ${str('VAPT Console')} /Producer ${str('VC report writer')} /CreationDate ${lit(pd)} >>`);
    this.obj(this.ids.pages, `<< /Type /Pages /Kids [${this.pages.map((p) => `${p.pageId} 0 R`).join(' ')}] /Count ${N} >>`);
    this.obj(this.ids.catalog, `<< /Type /Catalog /Pages ${this.ids.pages} 0 R${outlinesId ? ` /Outlines ${outlinesId} 0 R /PageMode /UseOutlines` : ''} >>`);
    const xrefAt = this.off;
    const lines = [`xref\n0 ${this.next}\n0000000000 65535 f \n`];
    for (let i = 1; i < this.next; i++) {
      if (this.offsets[i] === undefined) throw new Error(`PDF object ${i} was not written`);
      lines.push(`${String(this.offsets[i]).padStart(10, '0')} 00000 n \n`);
    }
    lines.push(`trailer\n<< /Size ${this.next} /Root ${this.ids.catalog} 0 R /Info ${this.ids.info} 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`);
    this.raw(Buffer.from(lines.join(''), 'latin1'));
    fs.closeSync(this.fd); this.fd = null;
    return { file: this.file, pages: N };
  }
  /** Closes the file without finishing (on errors). */
  abort() { if (this.fd !== null) { try { fs.closeSync(this.fd); } catch { /* ignore */ } this.fd = null; } }
}

module.exports = { Pdf, C, enc };
