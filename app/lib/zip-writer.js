'use strict';
/*
 * VC v13.1 - ZIP writer for report downloads (no npm dependencies). Writes straight to a file:
 *  - addBuffer(name, buf)            small entries (deflated, sizes known)
 *  - addFile(name, path, {store})    large entries copied from a file in chunks - never fully in memory.
 *                                    store = true for already-compressed data (PDF); otherwise deflated as a
 *                                    stream with a data descriptor.
 * UTF-8 names, CRC-32 per entry. Limits: 65535 entries / 4 GB (no ZIP64) - far above report sizes.
 */
const fs = require('node:fs');
const zlib = require('node:zlib');

const CHUNK = 1 << 20;

function dosTime(d) {
  return {
    time: ((d.getHours() & 31) << 11) | ((d.getMinutes() & 63) << 5) | (Math.floor(d.getSeconds() / 2) & 31),
    date: (((d.getFullYear() - 1980) & 127) << 9) | (((d.getMonth() + 1) & 15) << 5) | (d.getDate() & 31),
  };
}

/** Safe file/folder name for Windows: no reserved characters, no trailing dot/space, max 80 characters. */
function safeName(s, fallback = 'file') {
  let n = String(s ?? '').replace(/[<>:"/\\|?*\x00-\x1f]+/g, '_').replace(/\s+/g, ' ').trim().replace(/[. ]+$/, '');
  if (/^(con|prn|aux|nul|com\d|lpt\d)$/i.test(n)) n = `_${n}`;
  return (n || fallback).slice(0, 80);
}

class ZipWriter {
  constructor(file) {
    if (!file) throw new Error('ZipWriter: output file required');
    this.file = file;
    this.fd = fs.openSync(file, 'w');
    this.off = 0; this.central = []; this.names = new Set();
    this.dt = dosTime(new Date());
  }
  write(buf) { fs.writeSync(this.fd, buf); this.off += buf.length; if (this.off > 0xffffffff) throw new Error('ZIP larger than 4 GB'); }
  checkName(name) {
    const n = String(name).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!n || n.split('/').some((p) => p === '..')) throw new Error(`Invalid ZIP entry name: ${name}`);
    if (this.names.has(n.toLowerCase())) throw new Error(`Duplicate ZIP entry: ${n}`);
    if (this.names.size >= 65535) throw new Error('Too many files for one ZIP');
    this.names.add(n.toLowerCase());
    return Buffer.from(n, 'utf8');
  }
  local(name, flags, method, crc, csize, usize) {
    const h = Buffer.alloc(30);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(flags, 6); h.writeUInt16LE(method, 8);
    h.writeUInt16LE(this.dt.time, 10); h.writeUInt16LE(this.dt.date, 12); h.writeUInt32LE(crc >>> 0, 14);
    h.writeUInt32LE(csize, 18); h.writeUInt32LE(usize, 22); h.writeUInt16LE(name.length, 26); h.writeUInt16LE(0, 28);
    return h;
  }
  record(name, flags, method, crc, csize, usize, at) {
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(flags, 8); c.writeUInt16LE(method, 10);
    c.writeUInt16LE(this.dt.time, 12); c.writeUInt16LE(this.dt.date, 14); c.writeUInt32LE(crc >>> 0, 16); c.writeUInt32LE(csize, 20); c.writeUInt32LE(usize, 24);
    c.writeUInt16LE(name.length, 28); c.writeUInt32LE(at, 42);
    this.central.push(c, name);
  }
  addBuffer(nameStr, data) {
    const name = this.checkName(nameStr);
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    const crc = zlib.crc32(buf) >>> 0;
    let body = zlib.deflateRawSync(buf, { level: 6 }), method = 8;
    if (body.length >= buf.length) { body = buf; method = 0; }
    const at = this.off;
    this.write(this.local(name, 0x0800, method, crc, body.length, buf.length)); this.write(name); this.write(body);
    this.record(name, 0x0800, method, crc, body.length, buf.length, at);
  }
  /** Copies a file into the ZIP in 1 MB chunks. */
  async addFile(nameStr, src, { store = false } = {}) {
    const name = this.checkName(nameStr);
    const size = fs.statSync(src).size;
    const at = this.off;
    const fd = fs.openSync(src, 'r');
    const chunk = Buffer.allocUnsafe(CHUNK);
    try {
      if (store) {
        let crc = 0;
        for (let pos = 0; pos < size;) { const n = fs.readSync(fd, chunk, 0, CHUNK, pos); if (!n) break; crc = zlib.crc32(chunk.subarray(0, n), crc); pos += n; }
        this.write(this.local(name, 0x0800, 0, crc, size, size)); this.write(name);
        for (let pos = 0; pos < size;) { const n = fs.readSync(fd, chunk, 0, CHUNK, pos); if (!n) break; this.write(chunk.subarray(0, n)); pos += n; }
        this.record(name, 0x0800, 0, crc, size, size, at);
        return;
      }
      const flags = 0x0808; // UTF-8 name + sizes/CRC in a data descriptor after the data
      this.write(this.local(name, flags, 8, 0, 0, 0)); this.write(name);
      const start = this.off;
      let crc = 0;
      await new Promise((resolve, reject) => {
        const z = zlib.createDeflateRaw({ level: 6 });
        z.on('data', (b) => { try { this.write(b); } catch (e) { z.destroy(e); } });
        z.on('end', resolve);
        z.on('error', reject);
        let pos = 0;
        const pump = () => {
          try {
            while (pos < size) {
              const n = fs.readSync(fd, chunk, 0, CHUNK, pos);
              if (!n) break;
              const part = Buffer.from(chunk.subarray(0, n));
              crc = zlib.crc32(part, crc); pos += n;
              if (!z.write(part)) { z.once('drain', pump); return; }
            }
            z.end();
          } catch (e) { z.destroy(e); }
        };
        pump();
      });
      const csize = this.off - start;
      const dd = Buffer.alloc(16);
      dd.writeUInt32LE(0x08074b50, 0); dd.writeUInt32LE(crc >>> 0, 4); dd.writeUInt32LE(csize, 8); dd.writeUInt32LE(size, 12);
      this.write(dd);
      this.record(name, flags, 8, crc, csize, size, at);
    } finally { fs.closeSync(fd); }
  }
  finish() {
    const cd = Buffer.concat(this.central);
    const at = this.off;
    this.write(cd);
    const end = Buffer.alloc(22);
    const n = this.central.length / 2;
    end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(n, 8); end.writeUInt16LE(n, 10);
    end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(at, 16);
    this.write(end);
    fs.closeSync(this.fd); this.fd = null;
    return { file: this.file, entries: n, size: this.off };
  }
  abort() { if (this.fd !== null) { try { fs.closeSync(this.fd); } catch { /* ignore */ } this.fd = null; } }
}

module.exports = { ZipWriter, safeName };
