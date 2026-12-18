'use strict';
// VC_EXEREFINE_V1 - refinements for the executable analyzer. Lives in lib/collectors next to exe-analyze.js.
// Called once per file at the end of analyzeBuffer(). STATIC only: bytes are read, never executed. No network.
//   1. what kind of program it is (.NET Framework, modern .NET, Visual Basic 6, Delphi, MFC, native)
//   2. imported DLL names and referenced ActiveX controls (.ocx)
//   3. the signing certificate read from the file itself (subject, issuer, validity, self-signed)
//   4. a signature finding that tells "changed after signing" apart from "certificate not trusted here"
//   5. a vendor-mismatch finding (file names Microsoft, but is signed by someone else)
// Any error in here is swallowed by the caller, so the original result is always kept.
const crypto = require('node:crypto');

const APPHOST_MARK = 'c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2'; // sha256("foobar"): placeholder in .NET apphost launchers

// ------------------------------------------------------------------ kind of program
function classify(result, latin, pe, sidecars) {
  const dlls = new Set((result.imports.dlls || []).map((d) => String(d).toLowerCase()));
  const add = (k) => { if (!result.kind.includes(k)) result.kind.push(k); };
  const managed = !!(pe.dirs[14] && pe.dirs[14].rva);
  const names = new Set(pe.sections.map((s) => s.name));
  if (managed) {
    const fw = /\.NETFramework,Version=v(\d(?:\.\d){1,2})/.exec(latin);
    const core = /\.NETCoreApp,Version=v(\d+\.\d+)/.exec(latin);
    const clr = /BSJB[\s\S]{12}(v\d\.\d\.\d{3,6})/.exec(latin);
    if (dlls.has('mscoree.dll')) add('.NET Framework' + (fw ? ' ' + fw[1] : clr ? ' (CLR ' + clr[1] + ')' : ''));
    else add('.NET (modern, managed)' + (core ? ' ' + core[1] : ''));
  } else if (latin.includes(APPHOST_MARK) || (sidecars && (sidecars.runtime || sidecars.deps))) {
    add('.NET (apphost launcher; the program code is in the matching .dll)');
  }
  if (dlls.has('msvbvm60.dll')) add('Visual Basic 6');
  if (dlls.has('msvbvm50.dll')) add('Visual Basic 5');
  if (names.has('CODE') && names.has('DATA') && names.has('BSS')) add('Delphi / C++Builder (Borland linker)');
  if ([...dlls].some((d) => /^mfc\d+u?d?\.dll$/.test(d))) add('MFC (shared DLL)');
  if (!managed && !result.kind.length) add('Native (not otherwise classified)');
  return { vb: dlls.has('msvbvm60.dll') || dlls.has('msvbvm50.dll') };
}

function activeX(latin) {
  const out = new Set();
  const re = /([A-Za-z0-9_-]{3,32}\.ocx)\b/gi;
  let m, n = 0;
  while ((m = re.exec(latin)) && n++ < 300) out.add(m[1].toLowerCase());
  return [...out].slice(0, 40);
}

// ------------------------------------------------------------------ signing certificate (PKCS#7 inside the PE)
function derRead(b, o) {
  if (o < 0 || o + 2 > b.length) return null;
  const tag = b[o];
  let p = o + 1, len = b[p++], indef = false;
  if (len === 0x80) { indef = true; len = -1; } else if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || p + n > b.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p++];
  }
  return { tag, start: p, len, indef };
}
function derEnd(b, o, h, depth = 0) {
  if (!h.indef) return h.start + h.len;
  if (depth > 12) return -1;
  let q = h.start;
  while (q + 1 < b.length && !(b[q] === 0 && b[q + 1] === 0)) {
    const c = derRead(b, q);
    if (!c) return -1;
    const e = derEnd(b, q, c, depth + 1);
    if (e < 0) return -1;
    q = e;
  }
  return q + 2;
}
function derChildren(b, h, depth = 0) {
  const out = [];
  const limit = h.indef ? b.length : h.start + h.len;
  let q = h.start;
  while (q + 1 < b.length && q < limit && out.length < 64) {
    if (h.indef && b[q] === 0 && b[q + 1] === 0) break;
    const c = derRead(b, q);
    if (!c) break;
    const e = derEnd(b, q, c, depth);
    if (e < 0 || e > b.length || e <= q) break;
    out.push({ o: q, h: c, end: e });
    q = e;
  }
  return out;
}
const oneLine = (s) => String(s || '').split(/\r?\n/).filter(Boolean).join(', ');
const day = (s) => { const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s) : d.toISOString().slice(0, 10); };

function readCert(buf, pe, wantSubject) {
  const dir = pe.dirs[4];
  if (!dir || !dir.size || dir.rva <= 0 || dir.rva + 8 > buf.length) return null;   // for this directory "rva" is a FILE offset
  const total = buf.readUInt32LE(dir.rva), type = buf.readUInt16LE(dir.rva + 6);
  if (type !== 2 || total < 16) return null;
  const blob = buf.subarray(dir.rva + 8, Math.min(buf.length, dir.rva + Math.min(total, dir.size)));
  const root = derRead(blob, 0);
  if (!root || root.tag !== 0x30) return null;
  const rc = derChildren(blob, root);
  const explicit = rc.find((c) => c.h.tag === 0xa0);
  if (!explicit) return null;
  const sdw = derChildren(blob, explicit.h)[0];
  if (!sdw) return null;
  const certsWrap = derChildren(blob, sdw.h).find((c) => c.h.tag === 0xa0);
  if (!certsWrap) return null;
  const certs = [];
  for (const c of derChildren(blob, certsWrap.h)) {
    if (c.h.tag !== 0x30) continue;
    try { certs.push(new crypto.X509Certificate(blob.subarray(c.o, c.end))); } catch { /* skip unreadable */ }
  }
  if (!certs.length) return null;
  const issuers = new Set(certs.filter((c) => c.subject !== c.issuer).map((c) => c.issuer));
  let leaf = certs.find((c) => !issuers.has(c.subject)) || certs[0];
  if (wantSubject) {
    const cn = /CN=([^,]+)/i.exec(String(wantSubject));
    const hit = cn && certs.find((c) => c.subject.toLowerCase().includes(('CN=' + cn[1]).toLowerCase()));
    if (hit) leaf = hit;
  }
  const to = new Date(leaf.validTo);
  return {
    subject: oneLine(leaf.subject), issuer: oneLine(leaf.issuer),
    notBefore: day(leaf.validFrom), notAfter: day(leaf.validTo),
    selfSigned: leaf.subject === leaf.issuer, expired: !Number.isNaN(to.getTime()) && to.getTime() < Date.now(),
    thumbprint: leaf.fingerprint256 ? leaf.fingerprint256.replace(/:/g, '').toLowerCase() : null, certificates: certs.length,
  };
}

function certText(c) {
  return 'Certificate: ' + c.subject + '; issuer ' + c.issuer + '; valid ' + c.notBefore + ' to ' + c.notAfter +
    (c.selfSigned ? '; self-signed' : '') + (c.expired ? '; the validity period has ended (a timestamp may still keep the signature valid)' : '') + '.';
}

function refineSignature(result, buf, pe, opts) {
  const sig = result.signature || null;
  const cert = readCert(buf, pe, sig && sig.subject);
  if (cert) result.signatureCert = cert;
  const idx = result.findings.findIndex((f) => f.id === 'EXE-SIGN-BAD');
  if (sig && idx >= 0) {
    const st = String(sig.status);
    const ct = cert ? ' ' + certText(cert) : '';
    if (st === 'HashMismatch') {
      result.findings[idx] = { id: 'EXE-SIGN-TAMPER', severity: 'High', title: 'File was changed after it was signed (HashMismatch)',
        detail: 'Windows reports HashMismatch: the content no longer matches the signature. Check this file against a trusted original (compare SHA-256) before using it.' + ct };
    } else if (st === 'NotTrusted' || st === 'UnknownError') {
      result.findings[idx] = { id: 'EXE-SIGN-BAD', severity: 'Medium', title: 'Code-signing certificate is not trusted on this server (' + st + ')',
        detail: 'Windows could not validate the signature (status ' + st + '), which usually means the certificate chain does not end in a root this server trusts (an internal or self-signed certificate). A changed file would show as HashMismatch. ' +
          'Check that the certificate is your own code-signing certificate and that its root is trusted on the servers that run this file.' + ct };
    }
  } else if (!sig && cert) {
    const i = result.findings.findIndex((f) => f.id === 'EXE-SIGN-OK');
    if (i >= 0) result.findings[i].detail = result.findings[i].detail + ' ' + certText(cert);
  }
  // vendor mismatch: the file names Microsoft, but the signer is somebody else
  const vi = result.versionInfo || {};
  const claim = [vi.LegalCopyright, vi.CompanyName, vi.ProductName].filter(Boolean).join(' ');
  const signer = (sig && sig.subject) || (cert && cert.subject) || '';
  const status = sig ? String(sig.status) : (cert ? 'present' : 'NotSigned');
  if (/microsoft/i.test(claim) && signer && status !== 'NotSigned' && !/microsoft/i.test(signer)) {
    result.findings.push({ id: 'EXE-SIGN-VENDOR', severity: 'Medium', title: 'Signed by someone other than the vendor named in the file',
      detail: 'Check it against a fresh download from the vendor (compare SHA-256). The version information names Microsoft, but the signer is ' + signer +
        '. Vendor files normally keep the vendor\'s own signature, so this copy was probably re-signed or modified.' });
  }
}

// ------------------------------------------------------------------ entry point
function refine(result, ctx) {
  const { buf, latin, pe, opts } = ctx;
  let info = { vb: false };
  try { info = classify(result, latin, pe, opts && opts.sidecars); } catch { /* keep going */ }
  try {
    result.ocx = activeX(latin);
    if (result.ocx.length) result.findings.push({ id: 'EXE-OCX', severity: 'Info', title: 'ActiveX controls referenced (.ocx)',
      detail: result.ocx.join(', ') + '. These controls are separate files with their own versions and security history. Check the versions installed on the server against the vendor advisories.' });
  } catch { /* optional */ }
  try { refineSignature(result, buf, pe, opts || {}); } catch { /* keep the original signature finding */ }
  if (info.vb) {
    const note = ' Visual Basic 6 programs cannot get this flag from the VB6 linker. Running editbin from a current Visual Studio with the same switch on the existing file can be tried; test the program afterwards.';
    for (const f of result.findings) if (f.id === 'EXE-ASLR' || f.id === 'EXE-DEP') f.detail += note;
    result.findings.push({ id: 'EXE-VB6', severity: 'Info', title: 'Visual Basic 5/6 program',
      detail: 'Built with Visual Basic 5/6 (imports the msvbvm runtime). Third-party .ocx and .dll files it uses are listed separately; they are the usual source of known vulnerabilities.' });
  }
}

module.exports = { refine, classify, activeX, readCert, certText };
