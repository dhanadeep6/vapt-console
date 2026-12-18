'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {dedupe} = require('../app/lib/match');
const {pickScore,priority} = require('../app/lib/match/enrich');

test('duplicate references survive confidence ordering and missing metadata',()=>{
  const a={cve:'CVE-2099-9999',component:'Library',confidence:'High',references:['one'],detectedBy:'vendor'};
  const b={...a,component:'library',confidence:'Low',references:['two'],detectedBy:'feed'};
  for (const list of [[a,b],[b,a]]) {
    const [item]=dedupe([...list,{...a,references:undefined}]);
    assert.equal(item.confidence,'High');
    assert.deepEqual(item.references.sort(),['one','two']);
    assert.deepEqual(item.sources.sort(),['feed','vendor']);
  }
  assert.equal(dedupe([{cve:'a|b',component:'c'},{cve:'a',component:'b|c'}]).length,2);
});

test('score selection ignores invalid values and ranks modern scores',()=>{
  const score=(version,score)=>({version,score,source:'nvd@nist.gov'});
  assert.equal(pickScore([score('unknown',10),score('3.1',9),score('4.0',8)]).score,8);
  assert.equal(pickScore([score('4.0',11),score('3.1',null)]),null);
  assert.match(priority({epss:{score:0.1},severity:'Medium'}),/Elevated likelihood/);
  assert.equal(priority({epss:{score:2}}),'P4 - Planned');
});
