'use strict';
// VC VAPT scan profile policy v1. Standalone backend module, NOT a complete backend patch.
// Integrate into authenticated scan-start route and scheduled-job creation.
// No network calls, filesystem modifications, or automatic penetration tests.
const MODES = Object.freeze(['standard','full']);
const MAX_ROOTS = 32;
const MAX_ROOT_LENGTH = 260;
const DEFAULTS = Object.freeze({
  standard: { fullFilesystem: false, executableMetadata: true, dependencyInventory: true,
    serviceDiscovery: true, urlDiscovery: true, safeWebChecks: true },
  full: { fullFilesystem: true, executableMetadata: true, dependencyInventory: true,
    serviceDiscovery: true, urlDiscovery: true, safeWebChecks: true }
});
function err(message, status=400) { const e=new Error(message);e.status=status;return e; }
function validateRoots(input, allowedRoots) {
  if (!Array.isArray(allowedRoots) || !allowedRoots.length) throw err('No administrator-approved scan roots configured',503);
  if (!Array.isArray(input) || !input.length || input.length>MAX_ROOTS) throw err('Choose 1 to 32 approved roots');
  const allowed=new Map(allowedRoots.map(r=>[String(r).toLowerCase(),String(r)]));
  const out=[];
  for(const value of input){
    if(typeof value!=='string'||value.length>MAX_ROOT_LENGTH) throw err('Invalid scan root');
    // Compare exact canonical configured roots, never trust a client-supplied arbitrary path.
    const found=allowed.get(value.toLowerCase());
    if(!found) throw err('Requested scan root is not approved',403);
    if(!out.includes(found))out.push(found);
  }
  return out;
}
function buildScanRequest(body, context) {
  if(!context || !['admin','user'].includes(context.role)||!context.userId) throw err('Sign-in required',401);
  if(!body||typeof body!=='object'||Array.isArray(body))throw err('Invalid scan request');
  const mode=body.mode||'standard';
  if(!MODES.includes(mode))throw err('Scan mode must be standard or full');
  const assetIds=body.assetIds;
  if(!Array.isArray(assetIds)||!assetIds.length||assetIds.length>200||assetIds.some(x=>typeof x!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(x)))throw err('Select 1 to 200 valid assets');
  const uniqueAssets=[...new Set(assetIds)];
  const roots=mode==='full'?validateRoots(body.roots,context.approvedRoots):[];
  // User requests require Admin approval. Even Admins cannot enable intrusive testing here.
  return Object.freeze({
    mode, assetIds:uniqueAssets, roots, checks:{...DEFAULTS[mode]},
    intrusivePentest:false, phishingClassification:'review-only',
    requestedBy:String(context.userId), requestedRole:context.role,
    approvalStatus:context.role==='admin'?'approved':'pending_admin',
    requestedAt:new Date().toISOString(),
    limits:{maxCpuWorkers:1,maxConcurrentAssets:2,maxPerAsset:1},
    auditAction:'scan.request'
  });
}
function dailyRequest(assetIds, approvedRoots, schedulerId='vapt-scheduler') {
  return buildScanRequest({mode:'full',assetIds,roots:approvedRoots},
    {role:'admin',userId:schedulerId,approvedRoots});
}
module.exports={MODES,DEFAULTS,buildScanRequest,dailyRequest};
if(require.main===module){
 const assert=require('node:assert/strict');
 const roots=['C:\\','D:\\'];
 const u=buildScanRequest({mode:'full',assetIds:['a1'],roots:['C:\\']},{role:'user',userId:'6514',approvedRoots:roots});
 assert.equal(u.approvalStatus,'pending_admin');assert.equal(u.checks.fullFilesystem,true);assert.equal(u.intrusivePentest,false);
 assert.throws(()=>buildScanRequest({mode:'full',assetIds:['a1'],roots:['E:\\']},{role:'admin',userId:'6514',approvedRoots:roots}));
 const d=dailyRequest(['a1'],roots);assert.equal(d.mode,'full');
 console.log('Scan-profile policy self-tests passed (no live scan executed).');
}
