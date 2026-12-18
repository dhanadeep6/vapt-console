'use strict';
const fs = require('node:fs');
const path = require('node:path');
function config(env) {
  if (!env) {
    const file = path.join(require('../paths').root, '.env');
    env = { ...(fs.existsSync(file) ? require('node:util').parseEnv(fs.readFileSync(file,'utf8')) : {}), ...process.env };
  }
  const fields = ['SERVER','DATABASE','USER','PASSWORD'].map(k => env['VAPT_SQL_'+k] || '');
  if (!fields.some(Boolean)) return null;
  if (!fields.every(v => v.trim())) throw Error('Set all four VAPT_SQL settings or leave all empty.');
  const [server,database,user,password] = fields;
  return {server,database,user,password,options:{encrypt:true,trustServerCertificate:false}};
}
module.exports = config;
