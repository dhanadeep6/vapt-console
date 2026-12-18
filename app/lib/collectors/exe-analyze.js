#!/usr/bin/env node
'use strict';
/* VC VAPT - executable (.exe / .dll) analyzer.
 *
 * STATIC analysis only: bytes are read and NEVER executed. No network access.
 * Answers: "what is inside this in-house build, and is any of it known-vulnerable or weakly built?"
 *   1. Embedded components with versions (OpenSSL, zlib, curl, SQLite, Go toolchain + Go modules, Rust crates,
 *      NuGet packages from the .deps.json next to the exe, ...) -> matched against advisories elsewhere
 *   2. Build hardening (ASLR, DEP, CFG), code-signing, packed/obfuscated sections, PDB path leak
 *   3. Hard-coded secrets (values are masked, never stored)
 *   4. Risky imported APIs
 * It cannot find unknown flaws in your own code - that needs source review / SAST / fuzzing.
 *
 * API: analyzeBuffer(buf, { file, size, sidecars:{deps,runtime}, signature:{status,subject} })
 *      analyzeFile(path)   (reads the sidecar .deps.json / .runtimeconfig.json from disk)
 * CLI: node exe-analyze.js <file-or-folder> [--json] [--dll]
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const MAX_READ = 150 * 1024 * 1024; // larger files are analysed on their first 150 MB

const SIGS = [
  { name: 'OpenSSL', cpe: 'openssl:openssl', re: /OpenSSL (\d\.\d+\.\d+[a-z]?)(?![\d.])/g },
  { name: 'zlib', cpe: 'zlib:zlib', re: /(?:deflate|inflate) (1\.\d+\.\d+(?:\.\d+)?) Copyright/g },
  { name: 'libcurl', cpe: 'haxx:curl', re: /libcurl\/(\d+\.\d+\.\d+)/g },
  { name: 'SQLite', cpe: 'sqlite:sqlite', re: /SQLite (?:version )?(3\.\d+\.\d+)/g },
  { name: 'libpng', cpe: 'libpng:libpng', re: /libpng version (1\.\d+\.\d+)/g },
  { name: 'libxml2', cpe: 'xmlsoft:libxml2', re: /libxml2[ -]\(?(2\.\d+\.\d+)/g },
  { name: 'expat', cpe: 'libexpat_project:libexpat', re: /expat_(\d+\.\d+\.\d+)/g },
  { name: 'Electron', cpe: 'electronjs:electron', re: /Electron\/(\d+\.\d+\.\d+)/g },
  { name: 'Chromium', cpe: 'google:chrome', re: /Chrome\/(\d+\.\d+\.\d+\.\d+)/g },
  { name: 'Qt', cpe: 'qt:qt', re: /\bQt (\d\.\d+\.\d+)/g },
  { name: 'Python', cpe: 'python:python', re: /python3(\d{1,2})\.dll/gi, fmt: (m) => '3.' + m[1] + ' (minor only)' },
  { name: 'Rust compiler', cpe: 'rust-lang:rust', re: /rustc[ /](\d+\.\d+\.\d+)/g },
  { name: '.NET runtime', cpe: 'microsoft:.net', re: /\.NETCoreApp,Version=v(\d+\.\d+)/g, fmt: (m) => m[1] },
];
const DANGEROUS = new Set(['strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets', 'lstrcpyA', 'lstrcpyW', 'lstrcatA', 'lstrcatW',
  'wcscpy', 'wcscat', 'swprintf', 'scanf', 'sscanf', 'strncpy', 'StrCpyA', 'StrCpyW', 'StrCatA', 'StrCatW', 'wsprintfA', 'wsprintfW', 'makepath', '_makepath']);
const EXEC_APIS = new Set(['WinExec', 'ShellExecuteA', 'ShellExecuteW', 'ShellExecuteExA', 'ShellExecuteExW', 'CreateProcessA', 'CreateProcessW', 'system', '_wsystem', 'URLDownloadToFileA', 'URLDownloadToFileW']);
const SECRETS = [
  ['Private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g, 'critical'],
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['Password in connection string / config', /\b(?:Password|Pwd)\s*=\s*([^;\s"'<>\0]{3,60})/gi],
  ['API key / token / secret assignment', /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*["']?([A-Za-z0-9_\-/+=]{12,80})/gi],
];

const rd = (b, o, n) => (o >= 0 && o + n <= b.length ? o : -1);
const u16 = (b, o) => (rd(b, o, 2) < 0 ? null : b.readUInt16LE(o));
const u32 = (b, o) => (rd(b, o, 4) < 0 ? null : b.readUInt32LE(o));
const u64 = (b, o) => (rd(b, o, 8) < 0 ? null : Number(b.readBigUInt64LE(o)));
const cstr = (b, o, max = 260) => { if (o < 0 || o >= b.length) return ''; let e = o; while (e < b.length && e - o < max && b[e] !== 0) e++; return b.toString('latin1', o, e); };
const mask = (s) => (s.length <= 4 ? '****' : s.slice(0, 2) + '*'.repeat(Math.min(8, s.length - 2)));

function entropy(buf) {
  if (!buf.length) return 0;
  const c = new Array(256).fill(0);
  for (let i = 0; i < buf.length; i++) c[buf[i]]++;
  let h = 0;
  for (const n of c) if (n) { const p = n / buf.length; h -= p * Math.log2(p); }
  return h;
}

function parsePE(buf) {
  if (buf.length < 0x40 || buf.toString('latin1', 0, 2) !== 'MZ') return null;
  const pe = u32(buf, 0x3c);
  if (pe === null || buf.toString('latin1', pe, pe + 4) !== 'PE\0\0') return null;
  const nSec = u16(buf, pe + 6), optSize = u16(buf, pe + 20), chars = u16(buf, pe + 22);
  const opt = pe + 24, magic = u16(buf, opt);
  if (magic !== 0x10b && magic !== 0x20b) return null;
  const is64 = magic === 0x20b;
  if (u16(buf, opt + 70) === null) return null; // header cut off - do not report guesses
  const info = {
    machine: ({ 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'arm64', 0x1c4: 'arm' })[u16(buf, pe + 4)] || '0x' + (u16(buf, pe + 4) || 0).toString(16),
    bits: is64 ? 64 : 32, isDll: !!(chars & 0x2000), timestamp: u32(buf, pe + 8), dllChars: u16(buf, opt + 70) || 0,
    subsystem: u16(buf, opt + 68), sections: [], dirs: [],
  };
  const ddBase = opt + (is64 ? 112 : 96), nDir = Math.min(u32(buf, opt + (is64 ? 108 : 92)) || 0, 16);
  for (let i = 0; i < nDir; i++) info.dirs.push({ rva: u32(buf, ddBase + i * 8) || 0, size: u32(buf, ddBase + i * 8 + 4) || 0 });
  const secBase = opt + optSize;
  for (let i = 0; i < Math.min(nSec, 96); i++) {
    const o = secBase + i * 40;
    if (rd(buf, o, 40) < 0) break;
    info.sections.push({ name: cstr(buf, o, 8), vsize: u32(buf, o + 8), vaddr: u32(buf, o + 12), rawSize: u32(buf, o + 16), rawPtr: u32(buf, o + 20), flags: u32(buf, o + 36) });
  }
  if (!info.sections.length) return null;
  info.is64 = is64;
  info.rva2off = (rva) => {
    for (const s of info.sections) if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) return s.rawPtr + (rva - s.vaddr);
    return rva < 0x1000 ? rva : -1;
  };
  return info;
}

function parseImports(buf, pe) {
  const out = { dlls: [], funcs: new Set() };
  const dir = pe.dirs[1];
  if (!dir || !dir.rva) return out;
  let off = pe.rva2off(dir.rva);
  const step = pe.is64 ? 8 : 4;
  for (let n = 0; n < 512 && off >= 0 && rd(buf, off, 20) >= 0; n++, off += 20) {
    const oft = u32(buf, off), nameRva = u32(buf, off + 12), ft = u32(buf, off + 16);
    if (!nameRva && !ft) break;
    out.dlls.push(cstr(buf, pe.rva2off(nameRva), 100).toLowerCase());
    let t = pe.rva2off(oft || ft);
    for (let i = 0; i < 4000 && t >= 0 && rd(buf, t, step) >= 0; i++, t += step) {
      const v = pe.is64 ? u64(buf, t) : u32(buf, t);
      if (!v) break;
      if (pe.is64 ? v >= 2 ** 63 : v & 0x80000000) continue;
      const fn = cstr(buf, pe.rva2off(v) + 2, 120);
      if (fn) out.funcs.add(fn);
    }
  }
  return out;
}

function versionInfo(buf, pe) {
  const res = pe.sections.find((s) => s.name === '.rsrc');
  const out = {};
  if (!res || !res.rawPtr) return out;
  const txt = buf.toString('utf16le', res.rawPtr, Math.min(buf.length, res.rawPtr + res.rawSize) - ((res.rawPtr + res.rawSize) % 2));
  for (const k of ['CompanyName', 'FileDescription', 'FileVersion', 'InternalName', 'OriginalFilename', 'ProductName', 'ProductVersion', 'LegalCopyright']) {
    const m = new RegExp(k + '\\u0000+([^\\u0000]{1,200})').exec(txt);
    if (m && !/[\x00-\x1f]/.test(m[1])) out[k] = m[1].trim(); // VC_EXEREFINE_V1: ignore the neighbouring header bytes when a value is empty
  }
  return out;
}

function detectComponents(buf, latin, pe, sidecars) {
  const comps = [];
  const add = (c) => { if (!comps.some((x) => x.name === c.name && x.version === c.version)) comps.push(c); };
  for (const s of SIGS) {
    s.re.lastIndex = 0;
    let m, n = 0;
    while ((m = s.re.exec(latin)) && n++ < 5) add({ name: s.name, version: s.fmt ? s.fmt(m) : m[1], cpe: s.cpe, source: 'strings in binary' });
  }
  const gi = latin.indexOf('\xff Go buildinf:');
  if (gi >= 0) {
    const near = latin.slice(gi + 16, gi + 400);
    const gv = /(?:^|[^\w.])(go1\.\d{1,2}(?:\.\d{1,2})?(?:rc\d|beta\d)?)(?![\w.])/.exec(near);
    if (gv) add({ name: 'Go toolchain', version: gv[1].slice(2), cpe: 'golang:go', source: 'Go build info' });
    const re = /\b(?:dep|=>)\t([^\t\n\0]+)\t(v[^\t\n\0]+)/g;
    let m, n = 0;
    while ((m = re.exec(latin)) && n++ < 500) add({ name: m[1], version: m[2].replace(/^v/, ''), ecosystem: 'go', source: 'Go module list' });
  }
  const cr = /registry[\\/]src[\\/][^\\/\0]+[\\/]([A-Za-z0-9_]+(?:-[A-Za-z_][A-Za-z0-9_]*)*)-(\d+\.\d+\.\d+[^\\/\0]{0,20})[\\/]/g;
  let m, n = 0;
  while ((m = cr.exec(latin)) && n++ < 500) add({ name: m[1], version: m[2], ecosystem: 'rust', source: 'Rust crate path' });
  const sc = sidecars || {};
  if (sc.deps && typeof sc.deps === 'object') {
    for (const k of Object.keys(sc.deps.libraries || {})) {
      const [nm, ver] = k.split('/');
      if (sc.deps.libraries[k].type === 'package') add({ name: nm, version: ver, ecosystem: 'nuget', source: '.deps.json' });
    }
  }
  const ro = sc.runtime && sc.runtime.runtimeOptions;
  const fw = ro && (ro.framework || (ro.frameworks || [])[0]);
  if (fw) add({ name: fw.name, version: fw.version, cpe: 'microsoft:.net', source: '.runtimeconfig.json' });
  return comps;
}

function readSidecars(file) {
  const base = file.replace(/\.(exe|dll)$/i, '');
  const j = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } };
  return { deps: j(base + '.deps.json'), runtime: j(base + '.runtimeconfig.json') };
}

function analyzeFile(file) {
  const st = fs.statSync(file);
  const fd = fs.openSync(file, 'r');
  let buf;
  try { buf = Buffer.alloc(Math.min(st.size, MAX_READ)); fs.readSync(fd, buf, 0, buf.length, 0); } finally { fs.closeSync(fd); }
  return analyzeBuffer(buf, { file, size: st.size, sidecars: readSidecars(file) });
}

/** opts: { file, size, sidecars:{deps,runtime}, signature:{status,subject} (Get-AuthenticodeSignature result) } */
function analyzeBuffer(buf, opts = {}) {
  const file = opts.file || '(buffer)';
  const size = opts.size ?? buf.length;
  const result = {
    file: /^[A-Za-z]:[\\/]|^\\\\/.test(file) ? file : path.resolve(file), size, truncated: size > buf.length,
    sha256: crypto.createHash('sha256').update(buf).digest('hex'), analyzedAt: new Date().toISOString(),
    pe: null, versionInfo: {}, components: [], hardening: null, imports: { dlls: [], dangerous: [], exec: [] }, kind: [], findings: [],
  };
  const find = (id, severity, title, detail) => result.findings.push({ id, severity, title, detail });
  const pe = parsePE(buf);
  if (!pe) { find('EXE-NOT-PE', 'Info', 'Not a Windows PE file', 'The file does not have a valid MZ/PE header, so it was not analysed.'); return result; }

  const latin = buf.toString('latin1');
  result.versionInfo = versionInfo(buf, pe);
  const imp = parseImports(buf, pe);
  result.imports = { dlls: imp.dlls, dangerous: [...imp.funcs].filter((f) => DANGEROUS.has(f)).sort(), exec: [...imp.funcs].filter((f) => EXEC_APIS.has(f)).sort() };
  result.components = detectComponents(buf, latin, pe, opts.sidecars);

  if (pe.dirs[14] && pe.dirs[14].rva) result.kind.push('.NET (managed)');
  if (latin.includes('\xff Go buildinf:')) result.kind.push('Go');
  if (/registry[\\/]src[\\/]/.test(latin) && /rust_panic|rustc/.test(latin)) result.kind.push('Rust');
  if (latin.includes('MEI\x0c\x0b\x0a\x0b\x0e') || /pyi-windows-manifest|PyInstaller/.test(latin)) result.kind.push('Python (PyInstaller bundle)');
  if (/Electron\/\d|electron\.asar/.test(latin)) result.kind.push('Electron');
  if (/launch4j/i.test(latin)) result.kind.push('Java wrapper (Launch4j)');
  if (/Inno Setup|Nullsoft Install|WiX/i.test(latin.slice(0, 2_000_000))) result.kind.push('Installer');
  if (result.kind.includes('Python (PyInstaller bundle)')) find('EXE-BUNDLE-PY', 'Info', 'PyInstaller bundle', 'The Python packages inside the archive are not listed here. Scan the project\'s requirements.txt / pip freeze for exact versions.');
  if (result.kind.includes('Electron')) find('EXE-BUNDLE-ELECTRON', 'Info', 'Electron app', 'npm packages are inside resources\\app.asar. Run "npm audit" on the project\'s package-lock.json for exact versions.');

  const sigDir = pe.dirs[4];
  const signed = !!(sigDir && sigDir.size > 0);
  const dc = pe.dllChars;
  const hard = { aslr: !!(dc & 0x40), highEntropyVA: !!(dc & 0x20), dep: !!(dc & 0x100), cfg: !!(dc & 0x4000), safeSeh: !!(dc & 0x400) || pe.is64, forceIntegrity: !!(dc & 0x80), signed };
  result.hardening = hard;
  result.pe = { machine: pe.machine, bits: pe.bits, isDll: pe.isDll, compiled: pe.timestamp ? new Date(pe.timestamp * 1000).toISOString().slice(0, 10) : null, sections: pe.sections.map((s) => s.name) };

  if (!hard.aslr) find('EXE-ASLR', 'Medium', 'ASLR is not enabled (/DYNAMICBASE)', 'Memory addresses are predictable, which makes memory-corruption bugs easier to exploit. Rebuild with /DYNAMICBASE (and /HIGHENTROPYVA for 64-bit).');
  else if (pe.is64 && !hard.highEntropyVA) find('EXE-HIGHENTROPY', 'Low', 'High-entropy ASLR is not enabled', 'Rebuild the 64-bit binary with /HIGHENTROPYVA.');
  if (!hard.dep) find('EXE-DEP', 'Medium', 'DEP / NX is not enabled (/NXCOMPAT)', 'Data pages can be executed. Rebuild with /NXCOMPAT.');
  if (!hard.cfg && !result.kind.includes('.NET (managed)') && !result.kind.includes('Go')) find('EXE-CFG', 'Low', 'Control Flow Guard is not enabled (/guard:cf)', 'Native code built without CFG has weaker protection against control-flow hijacking.');

  const sig = opts.signature && opts.signature.status ? opts.signature : null;
  if (sig) {
    result.signature = { status: sig.status, subject: sig.subject || '' };
    if (sig.status === 'Valid') find('EXE-SIGN-OK', 'Info', 'Authenticode signature is valid', sig.subject ? 'Signed by ' + sig.subject : 'Valid signature');
    else if (sig.status === 'NotSigned') find('EXE-SIGN', 'Low', 'Not code-signed', 'The file has no Authenticode signature, so its origin and integrity cannot be verified. Sign internal releases with the company certificate.');
    else find('EXE-SIGN-BAD', 'High', 'Code-signing signature is not valid (' + sig.status + ')', 'Windows reports the signature as ' + sig.status + (sig.subject ? ' (signer ' + sig.subject + ')' : '') + '. The file may have been modified, or the certificate is expired, revoked or untrusted.');
  } else if (!signed) find('EXE-SIGN', 'Low', 'Not code-signed', 'The file has no Authenticode signature, so its origin and integrity cannot be verified. Sign internal releases with the company certificate.');
  else find('EXE-SIGN-OK', 'Info', 'Authenticode signature present (not verified here)', 'Run Get-AuthenticodeSignature on Windows to check validity, expiry and the signer.');

  const packed = [];
  for (const s of pe.sections) {
    if (/^(UPX\d|\.aspack|\.themida|\.vmp\d|\.petite|MPRESS\d)/i.test(s.name)) packed.push(s.name);
    else if (s.rawSize > 8192 && s.rawPtr + s.rawSize <= buf.length && !/^\.(rsrc|reloc)$/.test(s.name)) {
      const sample = buf.subarray(s.rawPtr, s.rawPtr + Math.min(s.rawSize, 4 * 1024 * 1024));
      if (entropy(sample) > 7.4) packed.push(s.name + ' (high entropy)');
    }
  }
  if (packed.length) find('EXE-PACKED', 'Info', 'Packed or encrypted sections', 'Sections: ' + packed.join(', ') + '. Component and string detection is incomplete. Scan the unpacked build output instead.');

  if (result.imports.dangerous.length) find('EXE-UNSAFE-API', 'Low', 'Unsafe C string functions imported', result.imports.dangerous.join(', ') + '. These have no bounds checking. Whether this is exploitable depends on how the code calls them, so review those call sites.');
  if (result.imports.exec.length) find('EXE-EXEC-API', 'Info', 'Imports process-launch / download APIs', result.imports.exec.join(', ') + '. Check that no user-controlled input reaches them (command injection).');

  const pdb = /RSDS[\s\S]{20}([A-Za-z]:\\[^\0\r\n]{3,240}\.pdb)\0/.exec(latin);
  if (pdb) find('EXE-PDB', 'Low', 'Debug (PDB) path is embedded', 'Reveals the build machine and folder layout: ' + pdb[1] + '. Use /PDBALTPATH or strip it in release builds.');

  for (const [label, re, sev] of SECRETS) {
    re.lastIndex = 0;
    let m, n = 0;
    const seen = new Set();
    while ((m = re.exec(latin)) && n++ < 20) {
      const v = m[1] || m[0];
      if (seen.has(v)) continue;
      seen.add(v);
      if (/^(password|pwd|\*+|x+|null|none|\{.*\})$/i.test(v)) continue;
      find('EXE-SECRET', sev === 'critical' ? 'Critical' : 'High', 'Possible hard-coded secret: ' + label,
        (sev === 'critical' ? 'A PEM private key block is embedded in the file.' : 'Value starts with "' + mask(v) + '" (masked).') + ' Move it to a secrets store or environment configuration and rotate it.');
    }
  }

  try { require('./exe-refine').refine(result, { buf, latin, pe, opts }); } catch (e) { /* VC_EXEREFINE_V1: keep the original result */ }
  const order = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  result.findings.sort((a, b) => order[a.severity] - order[b.severity]);
  return result;
}

function walk(p, dll, out = []) {
  let st; try { st = fs.statSync(p); } catch { return out; }
  if (st.isFile()) { if (/\.exe$/i.test(p) || (dll && /\.dll$/i.test(p))) out.push(p); return out; }
  for (const e of fs.readdirSync(p, { withFileTypes: true })) if (e.name !== 'node_modules' && e.name !== '$RECYCLE.BIN') walk(path.join(p, e.name), dll, out);
  return out;
}

module.exports = { analyzeFile, analyzeBuffer, walk };

if (require.main === module) {
  const args = process.argv.slice(2);
  const target = args.find((a) => !a.startsWith('--'));
  if (!target) { console.log('Usage: node exe-analyze.js <file-or-folder> [--json] [--dll]'); process.exit(1); }
  const files = walk(target, args.includes('--dll'));
  const results = files.map((f) => { try { return analyzeFile(f); } catch (e) { return { file: f, error: e.message, findings: [], components: [] }; } });
  if (args.includes('--json')) console.log(JSON.stringify(results, null, 2));
  else for (const r of results) {
    console.log('\n' + r.file + (r.error ? '\n  ERROR: ' + r.error : ''));
    if (r.pe) console.log('  ' + r.pe.machine + ' ' + (r.pe.isDll ? 'DLL' : 'EXE') + ', compiled ' + r.pe.compiled + (r.kind.length ? ', ' + r.kind.join(' / ') : '') + (r.versionInfo.ProductName ? ', product "' + r.versionInfo.ProductName + ' ' + (r.versionInfo.FileVersion || '') + '"' : ''));
    if (r.components.length) console.log('  Components: ' + r.components.slice(0, 12).map((c) => c.name + ' ' + c.version).join(', ') + (r.components.length > 12 ? ' ... +' + (r.components.length - 12) : ''));
    for (const f of r.findings) console.log('  [' + f.severity + '] ' + f.title);
  }
  console.log('\n' + files.length + ' file(s) analysed. Static analysis only - nothing was executed.');
}
