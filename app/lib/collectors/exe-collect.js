'use strict';
// VC_APPSCAN_V1 - turns the executables sent by windows-collect.ps1 into a COMPACT result for the inventory.
// The file bytes are analysed here (static analysis, never executed) and then dropped, so the stored inventory
// (used by re-verify) holds only components, hashes and findings - not the executables themselves.
const crypto = require('node:crypto');
const { analyzeBuffer } = require('./exe-analyze');

const baseName = (f) => String(f || '').split(/[\\/]/).pop();
const asArray = (x) => (x == null ? [] : Array.isArray(x) ? x : [x]);
const str = (v) => (v == null ? '' : String(v).trim());
const parse = (t) => { try { return t ? JSON.parse(String(t).replace(/^\uFEFF/, '')) : null; } catch { return null; } };

function decode(rec) {
  const b64 = typeof rec.contentBase64 === 'string' ? rec.contentBase64 : null;
  if (!b64) return null;
  if (b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new Error('Base64 payload is malformed.');
  const buf = Buffer.from(b64, 'base64');
  if (rec.size != null && Number(rec.size) !== buf.length) throw new Error('Byte count mismatch: the transfer may be truncated.');
  if (rec.sha256 && crypto.createHash('sha256').update(buf).digest('hex') !== String(rec.sha256).toLowerCase()) throw new Error('SHA-256 mismatch: the transfer did not preserve the bytes.');
  return buf;
}

function process(list) {
  const executables = [];
  const folderErrors = [], skipped = [], failed = [];
  for (const rec of asArray(list)) {
    if (!rec || typeof rec !== 'object') continue;
    if (rec.status === 'error' && !rec.file) { folderErrors.push(`${str(rec.folder)}: ${str(rec.error).slice(0, 200)}`); continue; }
    const file = str(rec.file);
    const base = {
      file, size: Number(rec.size) || 0, sha256: str(rec.sha256) || null, modified: str(rec.modified) || null,
      signature: { status: str(rec.signatureStatus), subject: str(rec.signatureSubject) },
      versionInfo: { FileVersion: str(rec.fileVersion), ProductVersion: str(rec.productVersion), ProductName: str(rec.productName), CompanyName: str(rec.company) },
    };
    if (rec.status === 'skipped') { executables.push({ ...base, status: 'skipped', reason: str(rec.skipReason), components: [], findings: [] }); skipped.push(`${baseName(file)} (${str(rec.skipReason) || 'not transferred'})`); continue; }
    if (rec.status === 'error') { executables.push({ ...base, status: 'error', reason: str(rec.error), components: [], findings: [] }); failed.push(`${baseName(file)}: ${str(rec.error).slice(0, 120)}`); continue; }
    try {
      const buf = decode(rec);
      if (!buf) throw new Error('No file content was received.');
      const a = analyzeBuffer(buf, {
        file, size: base.size || buf.length,
        sidecars: { deps: parse(rec.depsJson), runtime: parse(rec.runtimeConfigJson) },
        signature: base.signature.status ? base.signature : null,
      });
      executables.push({
        ...base, status: 'analyzed', sha256: a.sha256, kind: a.kind, pe: a.pe, hardening: a.hardening,
        versionInfo: { ...a.versionInfo, ...Object.fromEntries(Object.entries(base.versionInfo).filter(([, v]) => v)) },
        imports: { dangerous: a.imports.dangerous, exec: a.imports.exec, dlls: (a.imports.dlls || []).slice(0, 80), ocx: a.ocx || [] }, signatureCert: a.signatureCert || null, // VC_EXEREFINE_V1
        components: a.components.slice(0, 300),
        findings: a.findings.map((f) => ({ id: f.id, severity: f.severity, title: f.title, detail: f.detail })),
      });
    } catch (e) { executables.push({ ...base, status: 'error', reason: e.message, components: [], findings: [] }); failed.push(`${baseName(file)}: ${e.message}`); }
  }

  // configuration checks: one row per kind of problem, listing the files (kept out of the CVE counts)
  const checks = [];
  const byId = new Map();
  for (const x of executables) for (const f of x.findings || []) {
    if (f.severity === 'Info') continue;
    if (!byId.has(f.id)) byId.set(f.id, { f, files: [] });
    byId.get(f.id).files.push({ x, f });
  }
  for (const [id, g] of byId) {
    const names = g.files.map((e) => baseName(e.x.file));
    const high = ['Critical', 'High'].includes(g.f.severity);
    const detail = id === 'EXE-SECRET' || id === 'EXE-SIGN-BAD'
      ? g.files.slice(0, 8).map((e) => `${e.x.file}: ${e.f.detail}`).join(' | ')
      : `${names.length} executable(s): ${names.slice(0, 10).join(', ')}${names.length > 10 ? ` and ${names.length - 10} more` : ''}`;
    checks.push({
      id: 'exe-' + id.slice(4).toLowerCase(), title: id === 'EXE-SECRET' ? 'Executables: possible hard-coded secrets' : `Executables: ${g.f.title.replace(/\s*\(.*\)$/, '')}`, state: high ? 'fail' : 'review',
      detail: detail.slice(0, 1800), severity: high ? (g.f.severity === 'Critical' ? 'High' : g.f.severity) : g.f.severity, advice: g.f.detail.replace(/^.*?(Rebuild|Move|Sign|Review|Check|Use)/, '$1').slice(0, 400),
    });
  }
  if (skipped.length) checks.push({ id: 'exe-skipped', title: 'Executables: not analysed (too large or transfer limit)', state: 'review', detail: skipped.slice(0, 15).join(', '), severity: 'Low', advice: 'Raise the transfer limits in windows-collect.ps1, or analyse these files with exe-analyze.js on the server.' });
  if (failed.length) checks.push({ id: 'exe-failed', title: 'Executables: analysis failed', state: 'review', detail: failed.slice(0, 10).join(' | '), severity: 'Low', advice: 'Check that the files are readable by the collection account.' });
  if (folderErrors.length) checks.push({ id: 'exe-folders', title: 'Executable folders could not be read', state: 'review', detail: folderErrors.join(' | ').slice(0, 800), severity: 'Low', advice: 'Check the folder path and that the collection account can read it.' });
  return { executables, checks };
}

module.exports = { process };
