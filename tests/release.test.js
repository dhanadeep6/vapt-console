'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(),'vapt-'));
process.env.VC_DATA_DIR = tmp;
for (const key of ['SERVER','DATABASE','USER','PASSWORD']) process.env['VAPT_SQL_'+key]='';
const db = require('../app/lib/db');
test.after(()=>{db.close();fs.rmSync(tmp,{recursive:true,force:true});});

test('SQL configuration is all or nothing',()=>{
  const config = require('../app/lib/storage/config');
  assert.equal(config({}),null);
  assert.throws(()=>config({VAPT_SQL_USER:'demo'}));
  const c=config({VAPT_SQL_SERVER:'sql.example.org',VAPT_SQL_USER:'demo',VAPT_SQL_DATABASE:'demo',VAPT_SQL_PASSWORD:'test'});
  assert.equal(c.options.encrypt,true);
  assert.equal(c.options.trustServerCertificate,false);
});

test('row adapter restores records and rolls back failed writes',()=>{
  const {DatabaseSync} = require('node:sqlite');
  const {attach}=require('../app/lib/storage/records');
  const rows = new Map();
  let fail=false;
  function open(){
    const d=new DatabaseSync(':memory:');
    d.exec('CREATE TABLE audit(id INTEGER PRIMARY KEY, data BLOB)');
    return attach(d,{close(){},request(batch){
      if (!batch) return {revision:0,rows:[...rows.values()]};
      if (fail) throw Error('offline');
      for(const r of batch.rows) if(r.payload) rows.set(r.id,r); else rows.delete(r.id);
    }});
  }
  let d=open();
  d.prepare('INSERT INTO audit(data) VALUES(?)').run(Buffer.from('hello'));
  d.close();
  d=open();
  assert.equal(Buffer.from(d.prepare('SELECT data FROM audit').get().data).toString(),'hello');
  fail=true;
  assert.throws(()=>d.prepare('DELETE FROM audit').run(),/offline/);
  assert.equal(d.prepare('SELECT count(*) AS n FROM audit').get().n,1);
  d.close();
});

test('local login protects assets, metrics, admin and audit routes',async t=>{
  const auth=require('../app/lib/auth');
  const server=require('../app/lib/server').createServer(()=>{});
  auth.addUser('tester','LongExample!678');
  db.close();
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  t.after(()=>server.close());
  const base='http://127.0.0.1:'+server.address().port;
  for(const p of ['/api/assets','/api/admin/security-audit','/metrics','/api/admin/readiness']){
    assert.equal((await fetch(base+p)).status,401,p);
  }
  assert.equal((await fetch(base+'/dashboard',{redirect:'manual'})).status,302);
  const login=async password=>fetch(base+'/api/auth/login',{method:'POST',headers:{Origin:base,'Content-Type':'application/json'},body:JSON.stringify({username:'tester',password})});
  assert.equal((await login('wrong')).status,401);
  const session=await login('LongExample!678');
  assert.equal(session.status,200);
  const headers={cookie:session.headers.get('set-cookie').split(';')[0],Origin:base};
  for(const p of ['/dashboard','/api/reports/workload?board=main','/api/reports/workload?download=1','/api/admin/security-audit','/api/admin/readiness','/api/assets','/api/admin/users']){
    const r=await fetch(base+p,{headers,redirect:'manual'});
    assert.equal(r.status,200,p+' '+(await r.text()).slice(0,100));
  }
  for (const role of ['viewer','analyst','auditor']) {
    auth.addUser(role,'RoleCheck123!',role);
    const result=await auth.login({},role,'RoleCheck123!');
    const h={cookie:auth.cookie(result.token,{}).split(';')[0],Origin:base,'Content-Type':'application/json'};
    assert.equal((await fetch(base+'/api/admin/users',{headers:h})).status,403);
    assert.equal((await fetch(base+'/api/audit',{headers:h})).status,role==='auditor'?200:403);
    assert.equal((await fetch(base+'/api/assets',{method:'POST',headers:h,body:'{}'})).status,403);
    const review=await fetch(base+'/api/reviews',{method:'POST',headers:h,body:'{}'});
    assert.equal(review.status===403,role!=='analyst');
  }
  assert.throws(()=>auth.removeUser('tester'),/last administrator/);
  const inventoryUrl=base+'/api/admin/sbom';
  const upload=body=>fetch(inventoryUrl,{method:'POST',headers:{...headers,'Content-Type':'application/json'},body:JSON.stringify(body)});
  assert.equal((await upload({spdxVersion:'SPDX-2.3',packages:[{name:'example'}]})).status,200);
  assert.equal((await upload({})).status,400);
  assert.equal((await (await fetch(inventoryUrl,{headers})).json()).components[0].name,'example');
  assert.equal((await fetch(inventoryUrl)).status,401);
  const denied=await fetch(base+'/api/admin/security-audit/settings',{
    method:'PUT',headers:{...headers,Origin:'https://example.invalid'},body:'{}'
  });
  assert.equal(denied.status,403);
  const healthHeaders=(await fetch(base+'/api/health')).headers;
  assert.equal(healthHeaders.get('cache-control'),'no-store');
  assert.equal(healthHeaders.get('cross-origin-resource-policy'),'same-origin');
  assert.throws(()=>auth.addUser('__proto__','Example12345'),/User name/);
  const auditUrl=base+'/api/admin/security-audit';
  const initial=await (await fetch(auditUrl,{headers})).json();
  assert.equal(initial.settings.migration,'');
  assert.deepEqual(initial.runs,[]);
  const save=body=>fetch(auditUrl+'/settings',{
    method:'PUT',headers:{...headers,'Content-Type':'application/json'},body:JSON.stringify(body)
  });
  assert.equal((await save({ports:'invalid'})).status,400);
  assert.equal((await save({ports:''})).status,200);
  assert.equal((await (await fetch(auditUrl,{headers})).json()).settings.migration,'');
  const health=await (await fetch(base+'/api/admin/readiness',{headers})).json();
  assert.equal(health.storage,'sqlite');
  assert.equal(health.feed,'Missing or unreadable');
  await fetch(base+'/api/auth/logout',{method:'POST',headers});
  assert.equal((await fetch(base+'/api/assets',{headers})).status,401);
});

test('coverage warnings distinguish inconclusive results',()=>{
  const warnings=require('../app/lib/scan/coverage');
  assert.equal(warnings({}, {unsupportedRanges:2}).length,2);
  assert.deepEqual(warnings({packages:['sample']},{}),[]);
});

test('browser entry points reference existing scripts and styles',()=>{
  const web=path.resolve(__dirname,'../app/web');
  for(const page of ['login.html','shell.html','index.html']){
    const html=fs.readFileSync(path.join(web,page),'utf8');
    for(const [,file] of html.matchAll(/(?:href|src)="\/static\/([\w.-]+)/g)){
      assert.ok(fs.existsSync(path.join(web,file)),file);
    }
  }
});

test('deep scan requires an administrator session', async ()=>{
  const bridge=require('../app/lib/scan-bridge');
  const status=await bridge.handle({}, {}, '/api/v50/status', {}, {
    auth:{isAdmin:()=>false}, send:(_,status)=>status
  });
  assert.equal(status,403);
});

test('the console does not embed legacy viewer token links',()=>{
  for(const name of ['app.js','shell.html','index.html']){
    const source=fs.readFileSync(path.resolve(__dirname,'../app/web',name),'utf8');
    assert.doesNotMatch(source,/fast-view-btn|[?&]token=/i);
  }
});

test('authenticator check matches the six-digit time vector and blocks replay',()=>{
  const totp=require('../app/lib/totp');
  const seed=Buffer.from('12345678901234567890');
  assert.equal(totp.base32(Buffer.from('hello')),'NBSWY3DP');
  assert.equal(totp.code(seed,1),'287082');
  const account={name:'mfa-test',mfa:totp.enroll(seed,'mfa-test')};
  assert.equal(totp.verify(account,'',59000),false);
  assert.equal(totp.verify(account,'287082',59000),true);
  assert.equal(totp.verify(account,'287082',59000),false);
});
