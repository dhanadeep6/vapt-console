'use strict';
// VC_OCXVER_V1 - reports the installed file version of the ActiveX controls (.ocx) that executables reference
// (typical for Visual Basic 6 programs) and, when a fixed version is configured below, raises a finding for older copies.
//
// Inputs (raw inventory):
//   inv.executables[].imports.ocx = ['mscomctl.ocx', ...]       (from exe-analyze.js)
//   inv.ocxFiles = [{ name, path, version, fileVersion, company }]  (from windows-collect.ps1, VC_OCXVER_V1 block)
//
// IMPORTANT: a CVE finding is raised ONLY for a rule whose fixedVersion is set. Leave it null until you have confirmed the
// fixed file version from Microsoft's bulletin file-information table. With null, the control's installed version is
// reported in the scan notes and no CVE is claimed.

const RULES = {
  'mscomctl.ocx': {
    cve: 'CVE-2012-0158',
    label: 'MSCOMCTL.OCX (Windows Common Controls)',
    advisory: 'MS12-027 (2664258)',
    fixedVersion: null, // e.g. '6.1.98.39' - set ONLY after confirming it in the MS12-027 file information for this OS/VB6 runtime
  },
};

const baseName = (f) => String(f || '').split(/[\\/]/).pop();
const parseV = (v) => { const m = /^\s*(\d+(?:\.\d+)*)/.exec(String(v == null ? '' : v)); return m ? m[1].split('.').map(Number) : null; };
function cmp(a, b) {
  const pa = parseV(a), pb = parseV(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x < y ? -1 : 1; }
  return 0;
}

function matchOcx(db, inv) {
  const findings = [], notes = [];
  const files = Array.isArray(inv && inv.ocxFiles) ? inv.ocxFiles : [];
  const exes = Array.isArray(inv && inv.executables) ? inv.executables : [];
  const used = new Map(); // ocx name -> exe base names
  for (const x of exes) for (const n of (x && x.imports && x.imports.ocx) || []) {
    const k = String(n).toLowerCase();
    if (!used.has(k)) used.set(k, new Set());
    used.get(k).add(baseName(x.file));
  }
  const coverage = { referenced: used.size, collected: files.length, findings: 0, collectorData: files.length > 0 };
  if (!used.size) return { findings, notes, coverage };
  if (!files.length) {
    notes.push('Executables reference ActiveX controls (' + [...used.keys()].slice(0, 8).join(', ') + '), but this inventory has no OCX file versions. Run a new Scan (not Re-verify) after installing the OCX version collector.');
    return { findings, notes, coverage };
  }
  const byName = new Map();
  for (const f of files) { if (!f || !f.name) continue; const k = String(f.name).toLowerCase(); if (!byName.has(k)) byName.set(k, []); byName.get(k).push(f); }
  const lines = [], missing = [];
  for (const [name, exeSet] of used) {
    const copies = byName.get(name) || [];
    if (!copies.length) { missing.push(name); continue; }
    lines.push(name + ' ' + copies.map((c) => (c.version || c.fileVersion || '?') + ' (' + c.path + ')').join(', ') + ' - used by ' + exeSet.size + ' exe(s)');
    const rule = RULES[name];
    if (!rule || !rule.fixedVersion) continue;
    for (const c of copies) {
      const d = cmp(c.version, rule.fixedVersion);
      if (d === null || d >= 0) continue;
      findings.push({
        cve: rule.cve,
        component: `${rule.label} (installed file, used by ${exeSet.size} executable(s))`,
        installedVersion: String(c.version),
        fixedVersion: rule.fixedVersion,
        detectedBy: 'NVD',
        confidence: 'Medium',
        basis: `Installed file ${c.path} has version ${c.version}; ${rule.advisory} lists ${rule.fixedVersion} as the fixed version (configured in ocx-versions.js). `
          + 'Referenced by: ' + [...exeSet].slice(0, 6).join(', ') + (exeSet.size > 6 ? ' and more' : '') + '. The control is only reachable if the application hosts it; confirm before treating as exploitable.',
        fixKey: `ocx:${name}:${c.path}`,
        fixAction: `Install the update for ${rule.advisory} (or a newer Visual Basic 6.0 common controls package) so that ${name} is ${rule.fixedVersion} or later.`,
        references: [`https://nvd.nist.gov/vuln/detail/${rule.cve}`],
      });
      coverage.findings++;
    }
  }
  if (lines.length) notes.push('ActiveX controls referenced by executables and their installed file versions: ' + lines.join('; ') + '.');
  if (missing.length && !(Array.isArray(inv.libraryFiles) && inv.libraryFiles.length)) notes.push('Referenced by executables but not found in System32, SysWOW64 or the scanned folders: ' + missing.join(', ') + '. They may be registered from another path.'); // VC_VB6_EVIDENCE_V1
  const pending = [...used.keys()].filter((n) => RULES[n] && !RULES[n].fixedVersion && byName.has(n));
  for (const n of pending) notes.push(`${RULES[n].label}: version listed above; ${RULES[n].cve} is not raised because no fixed version is configured. Compare it with ${RULES[n].advisory}, then set fixedVersion in ocx-versions.js.`);
  return { findings, notes, coverage };
}

module.exports = { matchOcx, cmp, parseV, RULES };
