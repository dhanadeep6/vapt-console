'use strict';
// Minimal read-only ZIP reader (stored + deflate, ZIP64). No dependencies.
// entries(): in-memory reads for small entries. extractEntry(): streams a large entry to disk (CRC + size verified).
const fs = require('node:fs');
const zlib = require('node:zlib');
const { pipeline } = require('node:stream/promises');
const { Transform } = require('node:stream');

const MAX_ENTRY = 64 * 1024 * 1024;

function readAt(fd, pos, len) {
  const b = Buffer.alloc(len);
  let off = 0;
  while (off < len) {
    const n = fs.readSync(fd, b, off, len - off, pos + off);
    if (!n) throw new Error('Unexpected end of ZIP file');
    off += n;
  }
  return b;
}

function readDirectory(fd) {
  const size = fs.fstatSync(fd).size;
  const tailLen = Math.min(size, 65557);
  const tail = readAt(fd, size - tailLen, tailLen);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('Not a ZIP file (no end-of-central-directory record)');
  let count = tail.readUInt16LE(eocd + 10);
  let cdSize = tail.readUInt32LE(eocd + 12);
  let cdOffset = tail.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const loc = eocd - 20;
    if (loc < 0 || tail.readUInt32LE(loc) !== 0x07064b50) throw new Error('ZIP64 locator missing');
    const z = readAt(fd, Number(tail.readBigUInt64LE(loc + 8)), 56);
    if (z.readUInt32LE(0) !== 0x06064b50) throw new Error('ZIP64 end record missing');
    count = Number(z.readBigUInt64LE(32));
    cdSize = Number(z.readBigUInt64LE(40));
    cdOffset = Number(z.readBigUInt64LE(48));
  }
  if (cdOffset + cdSize > size) throw new Error('Corrupt ZIP central directory');
  const cd = readAt(fd, cdOffset, cdSize);
  const list = [];
  let p = 0;
  for (let n = 0; n < count; n++) {
    if (cd.readUInt32LE(p) !== 0x02014b50) throw new Error('Corrupt ZIP central directory entry');
    const flags = cd.readUInt16LE(p + 8), method = cd.readUInt16LE(p + 10), crc = cd.readUInt32LE(p + 16);
    let csize = cd.readUInt32LE(p + 20), usize = cd.readUInt32LE(p + 24);
    const nameLen = cd.readUInt16LE(p + 28), extraLen = cd.readUInt16LE(p + 30), commentLen = cd.readUInt16LE(p + 32);
    let local = cd.readUInt32LE(p + 42);
    const name = cd.toString('utf8', p + 46, p + 46 + nameLen);
    let e = p + 46 + nameLen;
    const eEnd = e + extraLen;
    while (e + 4 <= eEnd) {
      const id = cd.readUInt16LE(e), len = cd.readUInt16LE(e + 2);
      if (id === 0x0001) {
        let q = e + 4;
        if (usize === 0xffffffff) { usize = Number(cd.readBigUInt64LE(q)); q += 8; }
        if (csize === 0xffffffff) { csize = Number(cd.readBigUInt64LE(q)); q += 8; }
        if (local === 0xffffffff) { local = Number(cd.readBigUInt64LE(q)); q += 8; }
      }
      e += 4 + len;
    }
    p += 46 + nameLen + extraLen + commentLen;
    if (!name.endsWith('/')) list.push({ name, flags, method, crc, csize, usize, local });
  }
  return list;
}

function dataPosition(fd, ent) {
  const lh = readAt(fd, ent.local, 30);
  if (lh.readUInt32LE(0) !== 0x04034b50) throw new Error(`Corrupt local header: ${ent.name}`);
  return ent.local + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
}

function* entries(file) {
  const fd = fs.openSync(file, 'r');
  try {
    for (const ent of readDirectory(fd)) {
      yield {
        name: ent.name, size: ent.usize, compressedSize: ent.csize,
        read() {
          if (ent.flags & 1) throw new Error(`Encrypted ZIP entry not supported: ${ent.name}`);
          if (ent.usize > MAX_ENTRY || ent.csize > MAX_ENTRY) throw new Error(`ZIP entry too large: ${ent.name}`);
          const raw = readAt(fd, dataPosition(fd, ent), ent.csize);
          let out;
          if (ent.method === 0) out = raw;
          else if (ent.method === 8) out = zlib.inflateRawSync(raw, { maxOutputLength: MAX_ENTRY });
          else throw new Error(`Unsupported ZIP compression method ${ent.method}: ${ent.name}`);
          if (out.length !== ent.usize) throw new Error(`ZIP size mismatch: ${ent.name}`);
          if (zlib.crc32(out) >>> 0 !== ent.crc >>> 0) throw new Error(`ZIP CRC mismatch: ${ent.name}`);
          return out;
        },
      };
    }
  } finally {
    fs.closeSync(fd);
  }
}

/** Lists entry names and sizes without reading data. */
function list(file) {
  const fd = fs.openSync(file, 'r');
  try { return readDirectory(fd).map((e) => ({ name: e.name, size: e.usize, compressedSize: e.csize })); } finally { fs.closeSync(fd); }
}

/** Streams one (possibly multi-GB) entry to destFile, verifying size and CRC-32. */
async function extractEntry(file, entryName, destFile) {
  const fd = fs.openSync(file, 'r');
  let ent, start;
  try {
    ent = readDirectory(fd).find((e) => e.name === entryName);
    if (!ent) throw new Error(`ZIP entry not found: ${entryName}`);
    if (ent.flags & 1) throw new Error(`Encrypted ZIP entry not supported: ${entryName}`);
    if (ent.method !== 0 && ent.method !== 8) throw new Error(`Unsupported ZIP compression method ${ent.method}`);
    start = dataPosition(fd, ent);
  } finally { fs.closeSync(fd); }
  let crc = 0, bytes = 0;
  const check = new Transform({ transform(chunk, enc, cb) { crc = zlib.crc32(chunk, crc); bytes += chunk.length; cb(null, chunk); } });
  const src = ent.csize ? fs.createReadStream(file, { start, end: start + ent.csize - 1 }) : fs.createReadStream(file, { start, end: start - 1 });
  const stages = [src];
  if (ent.method === 8) stages.push(zlib.createInflateRaw());
  stages.push(check, fs.createWriteStream(destFile));
  await pipeline(...stages);
  if (bytes !== ent.usize) throw new Error(`ZIP size mismatch: ${entryName}`);
  if (crc >>> 0 !== ent.crc >>> 0) throw new Error(`ZIP CRC mismatch: ${entryName}`);
  return { bytes };
}

module.exports = { entries, list, extractEntry };
