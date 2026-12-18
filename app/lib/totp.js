'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function base32(bytes) {
  const bits = Array.from(bytes,b=>b.toString(2).padStart(8,'0')).join('');
  return bits.match(/.{1,5}/g).map(chunk=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(chunk.padEnd(5,'0'),2)]).join('');
}

function code(seed, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = crypto.createHmac('sha1',seed).update(counter).digest();
  const value = digest.readUInt32BE(digest[19] & 15) & 0x7fffffff;
  return String(value % 1000000).padStart(6,'0');
}

function key(create) {
  const file = path.join(require('./paths').data,'authenticator.key');
  if (create && !fs.existsSync(file)) fs.writeFileSync(file,crypto.randomBytes(32),{flag:'wx',mode:0o600});
  return fs.readFileSync(file);
}

function enroll(seed,user) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm',key(true),iv);
  cipher.setAAD(Buffer.from(user));
  const data = Buffer.concat([cipher.update(seed),cipher.final()]);
  return Buffer.concat([iv,cipher.getAuthTag(),data]).toString('base64');
}

function verify(account,input,now=Date.now()) {
  if (!account.mfa) return true;
  if (!/^[0-9]{6}$/.test(String(input))) return false;
  const blob = Buffer.from(account.mfa,'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm',key(false),blob.subarray(0,12));
  decipher.setAuthTag(blob.subarray(12,28));
  decipher.setAAD(Buffer.from(account.name));
  const seed = Buffer.concat([decipher.update(blob.subarray(28)),decipher.final()]);
  const step = Math.floor(now/30000);
  for (const n of [step,step-1,step+1]) {
    if (n > (account.lastStep ?? -1) && crypto.timingSafeEqual(Buffer.from(code(seed,n)),Buffer.from(String(input)))) {
      account.lastStep=n;
      return true;
    }
  }
  return false;
}
module.exports={code,base32,enroll,verify};
