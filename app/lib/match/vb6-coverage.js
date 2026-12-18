'use strict';
// VC_VB6_EVIDENCE_V1: targeted, read-only, no guessed CVEs.
const path=require('node:path');
const TRACKED={
 'mscomctl.ocx':'Microsoft Common Controls',
 'mscomct2.ocx':'Microsoft Common Controls 2',
 'comct232.ocx':'Microsoft Common Controls 2 (legacy)',
 'msdatgrd.ocx':'Microsoft DataGrid',
 'msflxgrd.ocx':'Microsoft FlexGrid',
 'tabctl32.ocx':'Microsoft Tabbed Dialog',
 'comdlg32.ocx':'Microsoft Common Dialog',
 'msvbvm60.dll':'Microsoft Visual Basic 6 runtime',
 'msadodc.ocx':'Microsoft ADO Data Control',
 'richtx32.ocx':'Microsoft RichText',
 'vb6stkit.dll':'Microsoft VB6 setup toolkit',
 'msdbrpt.dll':'Microsoft DataReport',
 'msdbrptr.dll':'Microsoft DataReport runtime',
 'oleaut32.dll':'Microsoft OLE Automation',
 'asycfilt.dll':'Microsoft Automation type marshaler'
};
const SYSTEM=new Set(['hhctrl.ocx','wshom.ocx','tdc.ocx','sysmon.ocx','dmview.ocx','msscript.ocx','riched32.dll']);
function run(inv){
 const lib=Array.isArray(inv.libraryFiles)?inv.libraryFiles:[];
 const ex=Array.isArray(inv.executables)?inv.executables:[];
 const ref=new Map();
 for(const x of ex)for(const n of ((x.imports||{}).ocx||[])){
  const key=String(n).toLowerCase(); if(!ref.has(key))ref.set(key,new Set());ref.get(key).add(path.win32.basename(String(x.file||'')));
 }
 const found=new Map();
 for(const f of lib){const k=String(f.name||'').toLowerCase();if(!found.has(k))found.set(k,[]);found.get(k).push(f);}
 const items=[];let mapped=0,system=0,unknown=0;
 for(const f of lib){
  const name=String(f.name||'').toLowerCase(),version=String(f.version||'').trim();
  const vendor=String(f.company||'').trim();
  const verified=vendor.toLowerCase()==='microsoft corporation'&&Object.hasOwn(TRACKED,name);
  const sys=SYSTEM.has(name)&&vendor.toLowerCase()==='microsoft corporation';
  const category=verified?'vb6-vendor-identified':sys?'windows-covered-by-os':'unmapped';
  if(verified)mapped++;else if(sys)system++;else unknown++;
  items.push({file:String(f.path||''),name,version,product:String(f.product||''),company:vendor,category,
    usedBy:ref.has(name)?[...ref.get(name)]:[],
    assessment:verified?'Vendor identity verified; no file-specific CVE rule established. Review Microsoft updates.':sys?'Covered by Windows OS patch assessment, not counted again.':'No verified identity or advisory mapping.'});
 }
 const missing=[...ref.keys()].filter(k=>!found.has(k));
 const notes=['VB6 DLL/OCX coverage: '+lib.length+' files; '+mapped+' Microsoft VB6 component copies identified, '+system+' Windows components covered by OS assessment, '+unknown+' unmapped. No CVEs inferred from age or filename.'];
 if(missing.length)notes.push('Referenced ActiveX not found in combined DLL/OCX inventory: '+missing.join(', ')+'.');
 return {findings:[],notes,coverage:{total:lib.length,vb6Identified:mapped,windowsCovered:system,unmapped:unknown,items,missing}};
}
module.exports={run,TRACKED};
