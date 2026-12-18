'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const path=require('node:path');

test('browser scripts compile and the release manifest matches its lockfile',()=>{
  for(const name of fs.readdirSync(path.join(__dirname,'../app/web')).filter(f=>f.endsWith('.js'))){
    const text=fs.readFileSync(path.join(__dirname,'../app/web',name),'utf8');
    new vm.Script(text,{filename:name});
  }
  const lock=require('../package-lock.json');
  assert.equal(lock.version,require('../package.json').version);
  assert.equal(lock.packages[''].version,lock.version);
});

test('public documentation points to implemented integration routes',()=>{
  const spec=require('../docs/openapi.json');
  const server=fs.readFileSync(path.join(__dirname,'../app/lib/server.js'),'utf8');
  for(const [route,methods] of Object.entries(spec.paths)){
    for(const method of Object.keys(methods)){
      assert.ok(server.replaceAll(' ','').includes("route('"+method.toUpperCase()+"','"+route+"'"),route);
    }
  }
});
