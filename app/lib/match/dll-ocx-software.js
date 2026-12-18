// VC_DLL_OCX_SOFTWARE_V1: separate, conservative adapter to the existing software matcher.
'use strict';
const fs=require('node:fs');
const path=require('node:path');
const {matchSoftware}=require('./software');
const paths=require('../paths');
const RULEFILE=path.join(paths.config,'dll-ocx-identities.json');
function run(db,inv){
  const findings=[],notes=[],coverage={files:0,eligible:0,matched:0,unmapped:[],review:[]};
  const files=Array.isArray(inv.libraryFiles)?inv.libraryFiles:[];
  coverage.files=files.length;
  let config={identities:[]};
  try { config=JSON.parse(fs.readFileSync(RULEFILE,'utf8')); } catch(e){notes.push('DLL/OCX software matching: identity configuration unavailable ('+e.message+').');return {findings,notes,coverage};}
  const rules=Array.isArray(config.identities)?config.identities:[];
  const seen=new Set();
  for(const f of files){
    const name=String(f.name||'').toLowerCase(),company=String(f.company||'').trim(),product=String(f.product||'').trim(),version=String(f.version||'').trim();
    const k=String(f.path||'').toLowerCase();if(seen.has(k))continue;seen.add(k);
    const r=rules.find(x=>x.enabled===true&&String(x.file||'').toLowerCase()===name&&String(x.company||'').toLowerCase()===company.toLowerCase()&&String(x.product||'').toLowerCase()===product.toLowerCase());
    if(!r){coverage.unmapped.push({file:f.path,name,reason:'No enabled exact file/company/product identity'});continue;}
    if(!/^\d+(?:\.\d+){1,3}$/.test(version)){coverage.review.push({file:f.path,reason:'Version not safely comparable'});continue;}
    // This delegates to the existing naming, NVD, CVE List and MSRC engines.
    // The mapped software name must already be recognized by the existing product identities.
    const sw={name:String(r.softwareName||''),publisher:company,version};
    if(!sw.name){coverage.review.push({file:f.path,reason:'Missing softwareName mapping'});continue;}
    coverage.eligible++;
    try {
      const res=matchSoftware(db,[sw],inv);
      const item=(res.coverage.items||[])[0];
      if(!item?.identity?.recognized){coverage.review.push({file:f.path,reason:'Software identity not recognized: '+sw.name});continue;}
      for(const finding of res.findings||[]){
        // The product build may not equal the individual DLL build. Keep such findings for review only.
        coverage.review.push({file:f.path,cve:finding.cve,reason:'Candidate product CVE: confirm DLL-to-product version equivalence before attribution'});
      }
      coverage.matched++;
    } catch(e){coverage.review.push({file:f.path,reason:'Matcher error: '+e.message});}
  }
  notes.push('DLL/OCX software matching: '+coverage.files+' files, '+coverage.eligible+' mapped, '+coverage.matched+' product identities evaluated; candidate CVEs remain under review until file/product version equivalence is verified.');
  if(coverage.unmapped.length)notes.push('DLL/OCX unmapped: '+coverage.unmapped.length+' files lack an enabled exact identity mapping.');
  return {findings,notes,coverage};
}
module.exports={run};
