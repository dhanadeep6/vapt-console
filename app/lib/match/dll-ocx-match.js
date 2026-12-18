// VC_DLL_OCX_MATCH_V2 - independent evidence-based matcher. No collector changes.
'use strict';
// Only confirmed, explicitly configured vendor file-version rules can produce CVE findings.
// The initial verified rule is MS12-060, which superseded MS12-027.
const RULES = {
  'mscomctl.ocx': [{
    cve: 'CVE-2012-0158', vendor: 'Microsoft',
    fixed: '6.1.98.34',
    advisory: 'MS12-060 (supersedes MS12-027)',
    reference: 'https://support.microsoft.com/en-us/servicing/os/windows/2012/08/ms12-060-description-of-the-security-update-for-visual-basic-6-0-service-pack-6-august-14-2012'
  }]
};
const TRACKED = new Set(['mscomctl.ocx','mscomct2.ocx','msdatgrd.ocx','msflxgrd.ocx','tabctl32.ocx','comdlg32.ocx']);
function canonical(v) {
  const s=String(v||'').trim();
  // Microsoft versions: 6.01.9834 == 6.1.98.34. Do not apply this to unrelated libraries.
  let m=/^6\.0?1\.(98)(\d{2})$/.exec(s);
  if(m) return [6,1,Number(m[1]),Number(m[2])];
  m=/^6\.0?1\.98\.(\d{1,3})$/.exec(s);
  if(m) return [6,1,98,Number(m[1])];
  return null;
}
function compare(a,b){for(let i=0;i<4;i++)if(a[i]!==b[i])return a[i]<b[i]?-1:1;return 0;}
function matchLibraries(db, inv) {
  const files=Array.isArray(inv.libraryFiles)?inv.libraryFiles:[];
  const exes=Array.isArray(inv.executables)?inv.executables:[];
  const refs=new Map();
  for(const ex of exes)for(const n of ((ex.imports||{}).ocx||[])){
    const k=String(n).toLowerCase();if(!refs.has(k))refs.set(k,new Set());refs.get(k).add(String(ex.file||''));
  }
  const notes=[],findings=[],status=[],seen=new Set();
  for(const f of files){
    const name=String(f.name||'').toLowerCase(),path=String(f.path||'');
    if(!TRACKED.has(name)||!refs.has(name))continue;
    const key=path.toLowerCase();if(seen.has(key))continue;seen.add(key);
    const v=String(f.version||f.productVersion||'').trim();
    const rules=RULES[name]||[];
    if(!rules.length){
      status.push({name,path,version:v,state:'advisory-not-mapped'});
      notes.push('DLL/OCX review: '+name+' '+v+' at '+path+'; no verified file-version advisory rule configured. No CVE inferred.');
      continue;
    }
    for(const rule of rules){
      const a=canonical(v),b=canonical(rule.fixed);
      if(!a||!b){
        status.push({name,path,version:v,state:'undecided'});
        notes.push('DLL/OCX review: '+name+' '+v+' at '+path+'; version cannot be safely compared to '+rule.advisory+'.');
      } else if(compare(a,b)>=0){
        status.push({name,path,version:v,state:'fixed-version-met'});
        notes.push('DLL/OCX CVE assessment: '+name+' '+v+' at '+path+' meets '+rule.advisory+' fixed file version '+rule.fixed+'; '+rule.cve+' not reported for this copy.');
      } else {
        status.push({name,path,version:v,state:'outdated-file-review'});
        const used=[...refs.get(name)].map(p=>p.split(/[\\/]/).pop());
        findings.push({cve:rule.cve,component:name+' (potentially outdated file at '+path+')',installedVersion:v,fixedVersion:rule.fixed,
          detectedBy:'Microsoft vendor file-version advisory',confidence:'Low',
          basis:'Version below '+rule.advisory+' fixed file version. Referenced by '+used.slice(0,8).join(', ')+'. Registration, loading and exploitability are not proven.',
          fixKey:'ocx:'+name+':'+key,fixAction:'Verify use/registration and update the affected control using vendor-approved packages.',
          references:[rule.reference,'https://nvd.nist.gov/vuln/detail/'+rule.cve]});
      }
    }
  }
  return {findings,notes,coverage:{inspected:status.length,items:status}};
}
module.exports={matchLibraries,canonical,compare,RULES};
