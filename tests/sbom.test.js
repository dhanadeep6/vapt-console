'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {parse}=require('../app/lib/sbom');
const cdx=components=>({bomFormat:'CycloneDX',specVersion:'1.6',components});

test('nested CycloneDX inventories merge exact duplicates and retain version distinctions',()=>{
  const lib={name:'lib',version:'1.0.0',purl:'pkg:npm/lib@1.0.0'};
  const r=parse(cdx([{name:'parent',components:[lib,lib,{name:'lib',version:'2'}]},{}]));
  assert.equal(r.components.length,3);
  assert.equal(r.missingVersions,1);
  assert.equal(r.skipped,1);
  assert.equal(r.duplicates,1);
});

test('SPDX inventory retains package identifiers and drops unrelated fields',()=>{
  const r=parse({spdxVersion:'SPDX-2.3',packages:[{name:'widget',versionInfo:'2',comment:'ignored',
    externalRefs:[{referenceType:'purl',referenceLocator:'pkg:npm/widget@2'}]}]});
  assert.deepEqual(r.components,[{name:'widget',group:'',version:'2',purl:'pkg:npm/widget@2'}]);
  for(const invalid of [null,{},cdx([]),cdx(Array(5001).fill({name:'test'})),cdx([{name:'ok',purl:'https://example.org'}])]) {
    assert.throws(()=>parse(invalid));
  }
});
