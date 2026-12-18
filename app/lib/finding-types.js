// VC_FINDING_TYPES_V1 - consistent category rules for SQL and browser.
'use strict';
const SQL = `CASE
 WHEN lower(f.component) LIKE '%(nuget%' OR lower(f.component) LIKE '%.net%' OR lower(f.component) LIKE '%asp.net%' OR lower(f.component) LIKE '%dotnet%' OR lower(f.component) LIKE '%microsoft.net%' THEN 'dotnet'
 WHEN lower(f.component) LIKE '%(pypi%' OR lower(f.component) LIKE '%python%' OR lower(f.component) LIKE '%pip %' THEN 'python'
 WHEN lower(f.component) LIKE '%(npm%' OR lower(f.component) LIKE '%node.js%' OR lower(f.component) LIKE '%nodejs%' OR lower(f.component) LIKE '%pnpm%' THEN 'node'
 WHEN lower(f.component) LIKE '%embedded in %.exe%' OR lower(f.component) LIKE '%.exe%' OR lower(f.component) LIKE '%.dll%' OR lower(f.component) LIKE '%.ocx%' OR lower(f.component) LIKE '%native library%' OR lower(f.component) LIKE '%go standard library%' THEN 'exe'
 ELSE 'other' END`;
function category(f){
 const s=String(f.component||'').toLowerCase();
 if(s.includes('(nuget')||s.includes('.net')||s.includes('asp.net')||s.includes('dotnet')||s.includes('microsoft.net'))return 'dotnet';
 if(s.includes('(pypi')||s.includes('python')||s.includes('pip '))return 'python';
 if(s.includes('(npm')||s.includes('node.js')||s.includes('nodejs')||s.includes('pnpm'))return 'node';
 if(/embedded in .*\.exe|\.exe|\.dll|\.ocx|native library|go standard library/.test(s))return 'exe';
 return 'other';
}
module.exports={SQL,category};
