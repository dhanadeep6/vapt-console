// VC_DLL_OCX_V1: conservative reporting; no CVEs inferred from filename alone.
'use strict';
function assessLibraries(inv) {
  const files = Array.isArray(inv.libraryFiles) ? inv.libraryFiles : [];
  const errors = Array.isArray(inv.libraryErrors) ? inv.libraryErrors : [];
  const notes = [];
  const counts = { dll: files.filter(x=>x.type==='.dll').length, ocx: files.filter(x=>x.type==='.ocx').length };
  notes.push(`DLL/OCX inventory: ${counts.dll} DLL(s), ${counts.ocx} OCX control(s) inventoried (metadata only, no automatic CVE attribution).`);
  const refs = new Set((inv.executables||[]).flatMap(x=>((x.imports||{}).ocx||[]).map(n=>String(n).toLowerCase())));
  for(const name of refs) {
    const matches=files.filter(x=>String(x.name).toLowerCase()===name);
    if(matches.length) notes.push(`Referenced ActiveX ${name}: ${matches.map(x=>`${x.version||'version unknown'} at ${x.path}`).join('; ')}`);
    else notes.push(`Referenced ActiveX ${name}: not located by bounded DLL/OCX inventory; not evidence of a vulnerability.`);
  }
  for(const e of errors.slice(0,8)) notes.push('DLL/OCX coverage: '+e);
  return {notes,coverage:{dllOcx:counts,limitations:errors.slice(0,8)},findings:[]};
}
module.exports={assessLibraries};
