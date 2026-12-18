'use strict';
/*
 * VC v15 - minimal SSH-2 client for READ-ONLY collection from Cisco switches (IOS / IOS-XE / NX-OS).
 * Node.js built-ins only (no npm packages). Runs as its own process (started by collectors/cisco.js),
 * because the scan worker blocks all in-process networking. Input: one JSON object on stdin.
 * Output: one JSON object on stdout. Passwords are never written to disk or logged.
 *
 * Supported (what Cisco devices offer):
 *   kex      curve25519-sha256, ecdh-sha2-nistp256/384/521, diffie-hellman-group14-sha256/sha1, group16-sha512, group1-sha1
 *   hostkey  ssh-ed25519, ecdsa-sha2-nistp256/384/521, rsa-sha2-256/512, ssh-rsa
 *   cipher   aes128/192/256-ctr, aes128/192/256-cbc, 3des-cbc
 *   mac      hmac-sha2-256, hmac-sha2-512, hmac-sha1, hmac-sha1-96
 *   auth     password, keyboard-interactive
 * Host keys are pinned per host:port in a JSON file (first trust only via "Test & trust host key").
 */
const net = require('node:net');
const dgram = require('node:dgram');
const fs = require('node:fs');
const crypto = require('node:crypto');

const M = { DISCONNECT: 1, IGNORE: 2, UNIMPLEMENTED: 3, DEBUG: 4, SERVICE_REQUEST: 5, SERVICE_ACCEPT: 6, KEXINIT: 20, NEWKEYS: 21, KEX_INIT: 30, KEX_REPLY: 31,
  UA_REQUEST: 50, UA_FAILURE: 51, UA_SUCCESS: 52, UA_BANNER: 53, UA_INFO_REQUEST: 60, UA_INFO_RESPONSE: 61, GLOBAL_REQUEST: 80, REQUEST_FAILURE: 82,
  CH_OPEN: 90, CH_OPEN_OK: 91, CH_OPEN_FAIL: 92, CH_WINDOW_ADJUST: 93, CH_DATA: 94, CH_EXT_DATA: 95, CH_EOF: 96, CH_CLOSE: 97, CH_REQUEST: 98, CH_SUCCESS: 99, CH_FAILURE: 100 };

const KEX = {
  'curve25519-sha256': { kind: 'x25519', hash: 'sha256' },
  'curve25519-sha256@libssh.org': { kind: 'x25519', hash: 'sha256' },
  'ecdh-sha2-nistp256': { kind: 'ecdh', curve: 'prime256v1', hash: 'sha256' },
  'ecdh-sha2-nistp384': { kind: 'ecdh', curve: 'secp384r1', hash: 'sha384' },
  'ecdh-sha2-nistp521': { kind: 'ecdh', curve: 'secp521r1', hash: 'sha512' },
  'diffie-hellman-group14-sha256': { kind: 'dh', group: 'modp14', hash: 'sha256' },
  'diffie-hellman-group16-sha512': { kind: 'dh', group: 'modp16', hash: 'sha512' },
  'diffie-hellman-group14-sha1': { kind: 'dh', group: 'modp14', hash: 'sha1' },
  'diffie-hellman-group1-sha1': { kind: 'dh', group: 'modp2', hash: 'sha1' },
};
const HOSTKEY = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'];
const CIPHER = {
  'aes128-ctr': { name: 'aes-128-ctr', key: 16, iv: 16, block: 16 }, 'aes192-ctr': { name: 'aes-192-ctr', key: 24, iv: 16, block: 16 }, 'aes256-ctr': { name: 'aes-256-ctr', key: 32, iv: 16, block: 16 },
  'aes128-cbc': { name: 'aes-128-cbc', key: 16, iv: 16, block: 16 }, 'aes192-cbc': { name: 'aes-192-cbc', key: 24, iv: 16, block: 16 }, 'aes256-cbc': { name: 'aes-256-cbc', key: 32, iv: 16, block: 16 },
  '3des-cbc': { name: 'des-ede3-cbc', key: 24, iv: 8, block: 8 },
};
const MAC = {
  'hmac-sha2-256-etm@openssh.com': { alg: 'sha256', key: 32, len: 32, etm: true }, 'hmac-sha2-512-etm@openssh.com': { alg: 'sha512', key: 64, len: 64, etm: true },
  'hmac-sha2-256': { alg: 'sha256', key: 32, len: 32 }, 'hmac-sha2-512': { alg: 'sha512', key: 64, len: 64 },
  'hmac-sha1': { alg: 'sha1', key: 20, len: 20 }, 'hmac-sha1-96': { alg: 'sha1', key: 20, len: 12 },
  'hmac-sha1-etm@openssh.com': { alg: 'sha1', key: 20, len: 20, etm: true },
};
// Weak algorithms are offered last, only so that older switches can still be assessed (they are reported as findings).
const WEAK = new Set(['diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'ssh-rsa', '3des-cbc', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc', 'hmac-sha1', 'hmac-sha1-96', 'hmac-sha1-etm@openssh.com']);
const CLIENT_ID = 'SSH-2.0-VC_VAPT_ReadOnly_1.0';

// ---------- wire encoding ----------
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const str = (x) => { const b = Buffer.isBuffer(x) ? x : Buffer.from(String(x), 'utf8'); return Buffer.concat([u32(b.length), b]); };
const bool = (v) => Buffer.from([v ? 1 : 0]);
const byte = (n) => Buffer.from([n]);
function mpint(buf) {
  let i = 0;
  while (i < buf.length && buf[i] === 0) i++;
  let b = buf.subarray(i);
  if (b.length && b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return str(b);
}
class Reader {
  constructor(buf, off = 0) { this.b = buf; this.o = off; }
  byte() { if (this.o + 1 > this.b.length) throw new Error('Malformed SSH packet'); return this.b[this.o++]; }
  u32() { if (this.o + 4 > this.b.length) throw new Error('Malformed SSH packet'); const v = this.b.readUInt32BE(this.o); this.o += 4; return v; }
  bool() { return this.byte() !== 0; }
  buf() { const n = this.u32(); if (this.o + n > this.b.length) throw new Error('Malformed SSH packet'); const v = this.b.subarray(this.o, this.o + n); this.o += n; return v; }
  str() { return this.buf().toString('utf8'); }
  list() { const s = this.str(); return s ? s.split(',') : []; }
}
const stripZero = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; return b.subarray(i); };
const b64u = (b) => Buffer.from(b).toString('base64url');
const pad = (b, n) => (b.length >= n ? b.subarray(b.length - n) : Buffer.concat([Buffer.alloc(n - b.length), b]));

function verifyHostKey(ks, sigBlob, H, negotiated) {
  const r = new Reader(ks);
  const type = r.str();
  const sr = new Reader(sigBlob);
  const sigType = sr.str();
  const sig = sr.buf();
  if (type === 'ssh-rsa') {
    const e = r.buf(), n = r.buf();
    const key = crypto.createPublicKey({ key: { kty: 'RSA', n: b64u(stripZero(n)), e: b64u(stripZero(e)) }, format: 'jwk' });
    const want = negotiated === 'rsa-sha2-512' ? 'rsa-sha2-512' : negotiated === 'rsa-sha2-256' ? 'rsa-sha2-256' : 'ssh-rsa';
    if (sigType !== want) throw new Error(`Host key signature type ${sigType} does not match ${want}`);
    return crypto.verify(sigType === 'rsa-sha2-512' ? 'sha512' : sigType === 'rsa-sha2-256' ? 'sha256' : 'sha1', H, key, sig);
  }
  if (type.startsWith('ecdsa-sha2-')) {
    const curve = r.str(), q = r.buf();
    const spec = { nistp256: ['P-256', 32, 'sha256'], nistp384: ['P-384', 48, 'sha384'], nistp521: ['P-521', 66, 'sha512'] }[curve];
    if (!spec) throw new Error(`Unsupported ECDSA curve ${curve}`);
    const [crv, L, h] = spec;
    const key = crypto.createPublicKey({ key: { kty: 'EC', crv, x: b64u(q.subarray(1, 1 + L)), y: b64u(q.subarray(1 + L)) }, format: 'jwk' });
    const rr = new Reader(sig);
    const rs = Buffer.concat([pad(stripZero(rr.buf()), L), pad(stripZero(rr.buf()), L)]);
    return crypto.verify(h, H, { key, dsaEncoding: 'ieee-p1363' }, rs);
  }
  if (type === 'ssh-ed25519') {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: b64u(r.buf()) }, format: 'jwk' });
    return crypto.verify(null, H, key, sig);
  }
  throw new Error(`Unsupported host key type ${type}`);
}
const fingerprint = (ks) => `SHA256:${crypto.createHash('sha256').update(ks).digest('base64').replace(/=+$/, '')}`;

// ---------- transport ----------
class SshClient {
  constructor(opt) {
    this.opt = opt;
    this.inBuf = Buffer.alloc(0);
    this.queue = [];
    this.waiters = [];
    this.sendSeq = 0;
    this.recvSeq = 0;
    this.enc = null;
    this.dec = null;
    this.firstBlock = null;
    this.serverId = null;
    this.closed = false;
    this.error = null;
    this.chan = null;
    this.out = '';
    this.banner = '';
    this.info = {};
  }
  connect() {
    return new Promise((resolve, reject) => {
      const s = net.connect({ host: this.opt.host, port: this.opt.port || 22 });
      this.sock = s;
      s.setNoDelay(true);
      const t = setTimeout(() => { s.destroy(); reject(new Error(`Cannot reach ${this.opt.host}:${this.opt.port || 22} (timed out)`)); }, 15000);
      let idBuf = '';
      const onIdData = (d) => {
        idBuf += d.toString('latin1');
        for (;;) {
          const nl = idBuf.indexOf('\n');
          if (nl < 0) { if (idBuf.length > 8192) { s.destroy(); reject(new Error('No SSH identification from device')); } return; }
          const line = idBuf.slice(0, nl).replace(/\r$/, '');
          idBuf = idBuf.slice(nl + 1);
          if (line.startsWith('SSH-')) {
            clearTimeout(t);
            this.serverId = line;
            s.removeListener('data', onIdData);
            s.on('data', (x) => this.onData(x));
            if (idBuf.length) this.onData(Buffer.from(idBuf, 'latin1'));
            return resolve();
          }
        }
      };
      s.on('data', onIdData);
      s.on('connect', () => s.write(`${CLIENT_ID}\r\n`));
      s.on('error', (e) => { clearTimeout(t); this.fail(e); reject(new Error(`Cannot connect to ${this.opt.host}:${this.opt.port || 22}: ${e.message}`)); });
      s.on('close', () => { this.closed = true; this.fail(new Error('Connection closed by the device')); });
    });
  }
  fail(e) {
    if (!this.error) this.error = e;
    for (const w of this.waiters.splice(0)) w.reject(this.error);
  }
  onData(d) {
    this.inBuf = Buffer.concat([this.inBuf, d]);
    try {
      for (;;) {
        const p = this.readPacket();
        if (!p) break;
        this.dispatch(p);
      }
    } catch (e) { this.fail(e); this.sock.destroy(); }
  }
  readPacket() {
    if (!this.dec) {
      if (this.inBuf.length < 4) return null;
      const len = this.inBuf.readUInt32BE(0);
      if (len > 262144) throw new Error('SSH packet too large');
      if (this.inBuf.length < 4 + len) return null;
      const pkt = this.inBuf.subarray(0, 4 + len);
      this.inBuf = this.inBuf.subarray(4 + len);
      this.recvSeq = (this.recvSeq + 1) >>> 0;
      return pkt.subarray(5, 4 + len - pkt[4]);
    }
    const bs = this.dec.block;
    if (this.dec.mac.etm) {
      // encrypt-then-MAC: length in clear, MAC over the ciphertext, then decrypt
      if (this.inBuf.length < 4) return null;
      const len = this.inBuf.readUInt32BE(0), macLen = this.dec.mac.len;
      if (len > 262144 || len % bs !== 0) throw new Error('SSH packet corrupt (bad length)');
      if (this.inBuf.length < 4 + len + macLen) return null;
      const enc = this.inBuf.subarray(0, 4 + len);
      const mac = this.inBuf.subarray(4 + len, 4 + len + macLen);
      const want = crypto.createHmac(this.dec.mac.alg, this.dec.macKey).update(u32(this.recvSeq)).update(enc).digest().subarray(0, macLen);
      if (!crypto.timingSafeEqual(want, mac)) throw new Error('SSH message authentication failed');
      const plain = this.dec.cipher.update(enc.subarray(4));
      this.inBuf = this.inBuf.subarray(4 + len + macLen);
      this.recvSeq = (this.recvSeq + 1) >>> 0;
      return plain.subarray(1, len - plain[0]);
    }
    if (!this.firstBlock) {
      if (this.inBuf.length < bs) return null;
      this.firstBlock = this.dec.cipher.update(this.inBuf.subarray(0, bs));
      this.inBuf = this.inBuf.subarray(bs);
    }
    const len = this.firstBlock.readUInt32BE(0);
    if (len > 262144 || (len + 4) % bs !== 0) throw new Error('SSH packet corrupt (decryption failed)');
    const rest = 4 + len - bs, macLen = this.dec.mac.len;
    if (this.inBuf.length < rest + macLen) return null;
    const plain = Buffer.concat([this.firstBlock, rest ? this.dec.cipher.update(this.inBuf.subarray(0, rest)) : Buffer.alloc(0)]);
    const mac = this.inBuf.subarray(rest, rest + macLen);
    this.inBuf = this.inBuf.subarray(rest + macLen);
    this.firstBlock = null;
    const want = crypto.createHmac(this.dec.mac.alg, this.dec.macKey).update(u32(this.recvSeq)).update(plain).digest().subarray(0, macLen);
    if (!crypto.timingSafeEqual(want, mac)) throw new Error('SSH message authentication failed');
    this.recvSeq = (this.recvSeq + 1) >>> 0;
    return plain.subarray(5, 4 + len - plain[4]);
  }
  dispatch(p) {
    const t = p[0];
    if (t === M.IGNORE || t === M.DEBUG || t === M.UNIMPLEMENTED) return;
    if (t === M.DISCONNECT) { const r = new Reader(p, 1); r.u32(); this.fail(new Error(`Device disconnected: ${r.str() || 'no reason'}`)); return; }
    if (t === M.GLOBAL_REQUEST) { const r = new Reader(p, 1); r.str(); if (r.bool()) this.send(byte(M.REQUEST_FAILURE)); return; }
    if (this.chan && t >= M.CH_WINDOW_ADJUST && t <= M.CH_FAILURE && t !== M.CH_SUCCESS && t !== M.CH_FAILURE) return this.onChannel(t, p);
    if (t === M.UA_BANNER) { const r = new Reader(p, 1); this.banner += r.str(); return; }
    if (t === M.KEXINIT && this.enc) { this.fail(new Error('Device started a key re-exchange; not supported - rerun the scan')); return; }
    const w = this.waiters.shift();
    if (w) w.resolve(p); else this.queue.push(p);
  }
  next(timeout = 30000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    if (this.error) return Promise.reject(this.error);
    return new Promise((resolve, reject) => {
      const w = { resolve: (p) => { clearTimeout(tm); resolve(p); }, reject: (e) => { clearTimeout(tm); reject(e); } };
      const tm = setTimeout(() => { const i = this.waiters.indexOf(w); if (i >= 0) this.waiters.splice(i, 1); reject(new Error('Device did not answer in time')); }, timeout);
      this.waiters.push(w);
    });
  }
  async expect(...types) {
    const p = await this.next();
    if (!types.includes(p[0])) throw new Error(`Unexpected SSH message ${p[0]} (expected ${types.join('/')})`);
    return p;
  }
  send(payload) {
    const bs = this.enc ? this.enc.block : 8;
    const etm = !!(this.enc && this.enc.mac.etm);
    let padLen = bs - (((etm ? 1 : 5) + payload.length) % bs);
    if (padLen < 4) padLen += bs;
    const len = 1 + payload.length + padLen;
    const pkt = Buffer.alloc(4 + len);
    pkt.writeUInt32BE(len, 0);
    pkt[4] = padLen;
    payload.copy(pkt, 5);
    crypto.randomFillSync(pkt, 5 + payload.length, padLen);
    let out = pkt;
    if (etm) {
      const body = Buffer.concat([pkt.subarray(0, 4), this.enc.cipher.update(pkt.subarray(4))]);
      const mac = crypto.createHmac(this.enc.mac.alg, this.enc.macKey).update(u32(this.sendSeq)).update(body).digest().subarray(0, this.enc.mac.len);
      out = Buffer.concat([body, mac]);
    } else if (this.enc) {
      const mac = crypto.createHmac(this.enc.mac.alg, this.enc.macKey).update(u32(this.sendSeq)).update(pkt).digest().subarray(0, this.enc.mac.len);
      out = Buffer.concat([this.enc.cipher.update(pkt), mac]);
    }
    this.sendSeq = (this.sendSeq + 1) >>> 0;
    if (!this.sock.destroyed) this.sock.write(out);
  }
  kexinitPayload() {
    const names = (o) => Buffer.from(o.join(','));
    return Buffer.concat([byte(M.KEXINIT), crypto.randomBytes(16), str(names(Object.keys(KEX))), str(names(HOSTKEY)),
      str(names(Object.keys(CIPHER))), str(names(Object.keys(CIPHER))), str(names(Object.keys(MAC))), str(names(Object.keys(MAC))),
      str('none'), str('none'), str(''), str(''), bool(false), u32(0)]);
  }
  /** Reads the device's algorithm lists (no login). */
  async offers() {
    const mine = this.kexinitPayload();
    this.send(mine);
    const theirs = await this.expect(M.KEXINIT);
    const r = new Reader(theirs, 17);
    const o = { kex: r.list(), hostKey: r.list(), cipherCs: r.list(), cipherSc: r.list(), macCs: r.list(), macSc: r.list() };
    this.info.offers = o;
    return { mine, theirs, o };
  }
  async handshake() {
    const { mine, theirs, o } = await this.offers();
    const pick = (client, server, what) => { const a = client.find((x) => server.includes(x)); if (!a) throw new Error(`No common ${what} algorithm with the device (device offers: ${server.join(', ')})`); return a; };
    const kexName = pick(Object.keys(KEX), o.kex, 'key exchange');
    const hkName = pick(HOSTKEY, o.hostKey, 'host key');
    const cCs = pick(Object.keys(CIPHER), o.cipherCs, 'cipher'), cSc = pick(Object.keys(CIPHER), o.cipherSc, 'cipher');
    const mCs = pick(Object.keys(MAC), o.macCs, 'MAC'), mSc = pick(Object.keys(MAC), o.macSc, 'MAC');
    this.info.negotiated = { kex: kexName, hostKey: hkName, cipher: cCs, mac: mCs };
    const kx = KEX[kexName];
    let clientPub, finish;
    if (kx.kind === 'x25519') {
      const kp = crypto.generateKeyPairSync('x25519');
      clientPub = kp.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
      finish = (serverPub) => crypto.diffieHellman({ privateKey: kp.privateKey, publicKey: crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), serverPub]), format: 'der', type: 'spki' }) });
    } else if (kx.kind === 'ecdh') {
      const ec = crypto.createECDH(kx.curve);
      clientPub = ec.generateKeys();
      finish = (serverPub) => ec.computeSecret(serverPub);
    } else {
      const dh = crypto.getDiffieHellman(kx.group);
      clientPub = dh.generateKeys();
      finish = (serverPub) => dh.computeSecret(serverPub);
    }
    this.send(Buffer.concat([byte(M.KEX_INIT), kx.kind === 'dh' ? mpint(clientPub) : str(clientPub)]));
    const reply = new Reader(await this.expect(M.KEX_REPLY), 1);
    const ks = reply.buf();
    const serverPub = reply.buf();
    const sig = reply.buf();
    const K = mpint(finish(kx.kind === 'dh' ? stripZero(serverPub) : serverPub));
    const H = crypto.createHash(kx.hash).update(Buffer.concat([str(CLIENT_ID), str(this.serverId), str(mine), str(theirs), str(ks),
      kx.kind === 'dh' ? mpint(clientPub) : str(clientPub), kx.kind === 'dh' ? mpint(stripZero(serverPub)) : str(serverPub), K])).digest();
    if (!verifyHostKey(ks, sig, H, hkName)) throw new Error('Device host key signature is INVALID - connection refused');
    this.info.hostKeyType = new Reader(ks).str();
    this.info.fingerprint = fingerprint(ks);
    this.checkPin();
    this.send(byte(M.NEWKEYS));
    const sid = H;
    const derive = (letter, need) => {
      let k = crypto.createHash(kx.hash).update(K).update(H).update(letter).update(sid).digest();
      while (k.length < need) k = Buffer.concat([k, crypto.createHash(kx.hash).update(K).update(H).update(k).digest()]);
      return k.subarray(0, need);
    };
    const mk = (cName, mName, ivL, keyL, macL, dir) => {
      const c = CIPHER[cName], m = MAC[mName];
      const ci = (dir === 'enc' ? crypto.createCipheriv : crypto.createDecipheriv)(c.name, derive(keyL, c.key), derive(ivL, c.iv));
      ci.setAutoPadding(false);
      return { cipher: ci, block: c.block, mac: m, macKey: derive(macL, m.key) };
    };
    this.enc = mk(cCs, mCs, 'A', 'C', 'E', 'enc');
    const dec = mk(cSc, mSc, 'B', 'D', 'F', 'dec');
    await this.expect(M.NEWKEYS);
    this.dec = dec;
  }
  checkPin() {
    const file = this.opt.knownHostsFile;
    const key = `${String(this.opt.host).toLowerCase()}:${this.opt.port || 22}`;
    if (!file) return;
    let pins = {};
    try { pins = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { pins = {}; }
    const cur = pins[key];
    if (cur && cur.fingerprint !== this.info.fingerprint) {
      throw new Error(`HOST KEY CHANGED for ${key}: trusted ${cur.fingerprint}, device now shows ${this.info.fingerprint}. If the switch was replaced or its key regenerated, use "Test & trust host key"; otherwise investigate before scanning.`);
    }
    if (!cur) {
      if (!this.opt.trustNew) throw new Error(`Switch host key is not trusted yet (${this.info.fingerprint}). Open the asset > Connection & credential > "Test & trust host key" once.`);
      pins[key] = { fingerprint: this.info.fingerprint, type: this.info.hostKeyType, trustedAt: new Date().toISOString() };
      fs.writeFileSync(`${file}.tmp`, JSON.stringify(pins, null, 2));
      fs.renameSync(`${file}.tmp`, file);
      this.info.newlyTrusted = true;
    } else if (this.opt.trustNew && cur.fingerprint === this.info.fingerprint) this.info.alreadyTrusted = true;
  }
  async auth(user, password) {
    this.send(Buffer.concat([byte(M.SERVICE_REQUEST), str('ssh-userauth')]));
    await this.expect(M.SERVICE_ACCEPT);
    // VC_CBS_V29: ask which login the device wants ('none') first. Cisco Business switches (CBS250/350, Catalyst
    // 1200/1300) accept it and then ask "User Name:" / "Password:" on the screen. Other devices answer with their
    // list of methods - no password is sent and no login attempt is used up.
    this.send(Buffer.concat([byte(M.UA_REQUEST), str(user), str('ssh-connection'), str('none')]));
    let p = await this.expect(M.UA_SUCCESS, M.UA_FAILURE);
    if (p[0] === M.UA_SUCCESS) { this.info.authMethod = 'none (login on the switch screen)'; return; }
    this.info.offeredAuth = new Reader(p, 1).list();
    this.send(Buffer.concat([byte(M.UA_REQUEST), str(user), str('ssh-connection'), str('password'), bool(false), str(password)]));
    p = await this.expect(M.UA_SUCCESS, M.UA_FAILURE);
    if (p[0] === M.UA_SUCCESS) { this.info.authMethod = 'password'; return; }
    const methods = new Reader(p, 1).list();
    if (!methods.includes('keyboard-interactive')) throw new Error(`Login failed for user "${user}" (wrong username or password; the device offers: ${(this.info.offeredAuth || methods).join(', ') || 'no other method'})`);
    this.send(Buffer.concat([byte(M.UA_REQUEST), str(user), str('ssh-connection'), str('keyboard-interactive'), str(''), str('')]));
    for (let i = 0; i < 5; i++) {
      p = await this.expect(M.UA_SUCCESS, M.UA_FAILURE, M.UA_INFO_REQUEST);
      if (p[0] === M.UA_SUCCESS) { this.info.authMethod = 'keyboard-interactive'; return; }
      if (p[0] === M.UA_FAILURE) throw new Error(`Login failed for user "${user}" (wrong username or password)`);
      const r = new Reader(p, 1); r.str(); r.str(); r.str();
      const n = r.u32();
      const answers = [];
      for (let k = 0; k < n; k++) { r.str(); r.bool(); answers.push(str(password)); }
      this.send(Buffer.concat([byte(M.UA_INFO_RESPONSE), u32(n), ...answers]));
    }
    throw new Error('Login failed (too many prompts)');
  }
  async shell() {
    this.send(Buffer.concat([byte(M.CH_OPEN), str('session'), u32(0), u32(2 * 1048576), u32(32768)]));
    const p = await this.expect(M.CH_OPEN_OK, M.CH_OPEN_FAIL);
    if (p[0] === M.CH_OPEN_FAIL) throw new Error('Device refused to open a session channel');
    const r = new Reader(p, 1); r.u32();
    this.chan = { remote: r.u32(), window: r.u32(), maxPkt: r.u32(), consumed: 0 };
    this.send(Buffer.concat([byte(M.CH_REQUEST), u32(this.chan.remote), str('pty-req'), bool(true), str('vt100'), u32(511), u32(200), u32(0), u32(0), str(Buffer.from([0]))]));
    await this.expect(M.CH_SUCCESS, M.CH_FAILURE);
    this.send(Buffer.concat([byte(M.CH_REQUEST), u32(this.chan.remote), str('shell'), bool(true)]));
    const s = await this.expect(M.CH_SUCCESS, M.CH_FAILURE);
    if (s[0] === M.CH_FAILURE) throw new Error('Device refused an interactive shell');
  }
  onChannel(t, p) {
    const r = new Reader(p, 1);
    r.u32();
    if (t === M.CH_DATA || t === M.CH_EXT_DATA) {
      if (t === M.CH_EXT_DATA) r.u32();
      const d = r.buf();
      this.out += d.toString('utf8');
      this.chan.consumed += d.length;
      if (this.chan.consumed > 1048576) { this.send(Buffer.concat([byte(M.CH_WINDOW_ADJUST), u32(this.chan.remote), u32(this.chan.consumed)])); this.chan.consumed = 0; }
      if (this.onOut) this.onOut();
    } else if (t === M.CH_WINDOW_ADJUST) this.chan.window += r.u32();
    else if (t === M.CH_REQUEST) { r.str(); if (r.bool()) this.send(Buffer.concat([byte(M.CH_FAILURE), u32(this.chan.remote)])); }
    else if (t === M.CH_EOF || t === M.CH_CLOSE) { this.chanClosed = true; if (this.onOut) this.onOut(); }
  }
  write(text) {
    const b = Buffer.from(text, 'utf8');
    for (let i = 0; i < b.length; i += 16384) this.send(Buffer.concat([byte(M.CH_DATA), u32(this.chan.remote), str(b.subarray(i, i + 16384))]));
  }
  /** Waits until fn(outputSoFar) is true. Answers "--More--" pagers automatically. */
  waitFor(fn, timeout = 60000) {
    return new Promise((resolve, reject) => {
      const check = () => {
        if (/(--More--|<--- More --->|More: <space>,[^\n]*)\s*$/.test(this.out.slice(-160))) { this.out = this.out.replace(/\s*(--More--|<--- More --->|More: <space>,[^\n]*)\s*$/, '\n'); this.write(' '); return; } // VC_CBS_V29: CBS pager
        if (fn(this.out)) { done(); resolve(this.out); } else if (this.chanClosed || this.error) { done(); reject(this.error || new Error('Session closed by the device')); }
      };
      const tm = setTimeout(() => { done(); reject(new Error('Timed out waiting for the switch prompt')); }, timeout);
      const done = () => { clearTimeout(tm); this.onOut = null; };
      this.onOut = check;
      check();
    });
  }
  close() {
    try { if (this.chan && !this.chanClosed) this.write('exit\n'); } catch { /* ignore */ }
    try { this.send(Buffer.concat([byte(M.DISCONNECT), u32(11), str('done'), str('')])); } catch { /* ignore */ }
    setTimeout(() => this.sock.destroy(), 200);
  }
}

// ---------- CLI session ----------
const clean = (s) => s.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').replace(/[^\n]\x08/g, '').replace(/\x08/g, '').replace(/\r/g, '');
const PROMPT_RE = /(?:^|\n)([A-Za-z0-9][A-Za-z0-9._\-/:]{0,62})(\([^)\n]{0,40}\))?([>#])\s*$/;
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const USER_PROMPT = /(user ?name|login)\s*:\s*$/i;
const PASS_PROMPT = /pass(word|code)\s*:\s*$/i;
async function cli(c, opt) {
  const ready = (o) => { const t = clean(o).slice(-200); return PROMPT_RE.test(t) || USER_PROMPT.test(t) || PASS_PROMPT.test(t); };
  await c.waitFor(ready, 30000);
  // Some switches ask for Username/Password again inside the session (line login / AAA after SSH).
  let sentPass = false; // VC_CBS_V29: a rejected on-screen login is never retried (account lockout)
  for (let i = 0; i < 4 && !PROMPT_RE.test(clean(c.out).slice(-200)); i++) {
    const t = clean(c.out).slice(-200);
    if (/% (Authentication failed|Login invalid|Bad passwords?)/i.test(clean(c.out)) || (sentPass && /(Authentication failed|Login invalid|Bad passwords?|Access denied|Login failed)/i.test(clean(c.out)))) throw new Error('Switch rejected the login at its own Username/Password prompt (wrong username or password)');
    let send = null;
    if (USER_PROMPT.test(t)) { if (sentPass) throw new Error('Switch rejected the login at its own User Name / Password prompt (wrong username or password) - not retried, so the account is not locked'); send = opt.shellUser || opt.username; }
    else if (PASS_PROMPT.test(t)) { if (sentPass) throw new Error('Switch rejected the login at its own User Name / Password prompt (wrong username or password) - not retried, so the account is not locked'); send = opt.password; sentPass = true; }
    if (send === null) break;
    c.out = '';
    c.write(`${send}\n`);
    await c.waitFor(ready, 30000);
  }
  if (!PROMPT_RE.test(clean(c.out).slice(-200))) throw new Error('Logged in, but the switch did not show a command prompt (> or #)');
  let m = clean(c.out).slice(-200).match(PROMPT_RE);
  const host = m[1];
  let mode = m[3];
  const promptRe = new RegExp(`(?:^|\\n)${esc(host)}(?:\\([^)\\n]{0,40}\\))?([>#])\\s*$`);
  const run = async (cmd, timeout = 90000) => {
    c.out = '';
    c.write(`${cmd}\n`);
    const raw = clean(await c.waitFor((o) => promptRe.test(clean(o).slice(-200)), timeout));
    const lines = raw.split('\n');
    if (lines.length && lines[0].includes(cmd.slice(0, 20))) lines.shift();
    if (lines.length && promptRe.test(`\n${lines[lines.length - 1]}`)) lines.pop();
    return lines.join('\n').replace(/^\n+|\s+$/g, '');
  };
  const result = { hostname: host, promptMode: mode, privileged: mode === '#', enable: 'not-needed', outputs: {} };
  if (mode === '>' && opt.enable) {
    c.out = '';
    c.write('enable\n');
    await c.waitFor((o) => /password:\s*$/i.test(clean(o)) || promptRe.test(clean(o).slice(-200)), 20000);
    if (/password:\s*$/i.test(clean(c.out))) {
      c.out = '';
      c.write(`${opt.enable}\n`);
      await c.waitFor((o) => promptRe.test(clean(o).slice(-200)) || /password:\s*$/i.test(clean(o)), 20000);
      if (/password:\s*$/i.test(clean(c.out))) { c.write('\x03\n'); await c.waitFor((o) => promptRe.test(clean(o).slice(-200)), 20000).catch(() => {}); }
    }
    m = clean(c.out).slice(-200).match(promptRe);
    mode = m ? m[1] : mode;
    result.enable = mode === '#' ? 'ok' : 'failed';
    result.privileged = mode === '#';
  } else if (mode === '>') result.enable = 'no-enable-password';
  result.promptMode = mode;
  for (const cmd of ['terminal length 0', 'terminal width 0', 'terminal datadump']) { /* VC_CBS_V29: datadump = no paging on Cisco Business switches */ try { await run(cmd, 20000); } catch { /* not supported */ } }
  for (const cmd of opt.commands) {
    try { result.outputs[cmd] = await run(cmd); } catch (e) { result.outputs[cmd] = `%VC-ERROR: ${e.message}`; }
  }
  return result;
}

// ---------- network-side probes (no login) ----------
function tcpOpen(host, port, ms = 3000) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port });
    const done = (v) => { s.destroy(); resolve(v); };
    s.setTimeout(ms, () => done(false));
    s.on('connect', () => done(true));
    s.on('error', () => done(false));
  });
}
function berLen(n) { return n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]); }
const tlv = (t, v) => Buffer.concat([Buffer.from([t]), berLen(v.length), v]);
function snmpGet(host, community, ms = 2500) {
  const reqId = crypto.randomInt(1, 0x7fffffff);
  const int = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return tlv(0x02, b); };
  const oid = Buffer.from([0x2b, 6, 1, 2, 1, 1, 1, 0]); // 1.3.6.1.2.1.1.1.0 sysDescr
  const vb = tlv(0x30, tlv(0x30, Buffer.concat([tlv(0x06, oid), Buffer.from([0x05, 0x00])])));
  const pdu = tlv(0xa0, Buffer.concat([int(reqId), int(0), int(0), vb]));
  const msg = tlv(0x30, Buffer.concat([tlv(0x02, Buffer.from([1])), tlv(0x04, Buffer.from(community)), pdu]));
  return new Promise((resolve) => {
    const sock = dgram.createSocket(host.includes(':') ? 'udp6' : 'udp4');
    const done = (v) => { clearTimeout(t); try { sock.close(); } catch { /* ignore */ } resolve(v); };
    const t = setTimeout(() => done(null), ms);
    sock.on('error', () => done(null));
    sock.on('message', (buf) => {
      let last = null;
      const walk = (b, o, end) => {
        while (o < end) {
          const tag = b[o]; let len = b[o + 1], h = 2;
          if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | b[o + 2 + i]; h = 2 + n; }
          if (tag === 0x30 || tag === 0xa2) walk(b, o + h, o + h + len); else if (tag === 0x04) last = b.subarray(o + h, o + h + len).toString('utf8');
          o += h + len;
        }
      };
      try { walk(buf, 0, buf.length); } catch { /* ignore */ }
      done(last);
    });
    sock.send(msg, 161, host);
  });
}

// ---------- main ----------
async function main(opt) {
  const res = { ok: false, mode: opt.mode, host: opt.host, port: opt.port || 22, startedAt: new Date().toISOString() };
  const deadline = setTimeout(() => { process.stdout.write(JSON.stringify({ ...res, ok: false, error: 'Switch collection timed out' })); process.exit(0); }, opt.timeoutMs || 600000);
  try {
    const ports = {};
    for (const p of [22, 23, 80, 443]) ports[p] = await tcpOpen(opt.host, p === 22 ? opt.port || 22 : p);
    res.openPorts = Object.entries(ports).filter(([, v]) => v).map(([k]) => Number(k));
    res.snmp = {};
    for (const comm of ['public', 'private']) { const v = await snmpGet(opt.host, comm); if (v) res.snmp[comm] = v.slice(0, 600); }
    if (!ports[22] && !(opt.port && opt.port !== 22)) { if (opt.mode === 'full') throw new Error(`SSH port ${opt.port || 22} is not reachable on ${opt.host}`); }
    const c = new SshClient(opt);
    try {
      await c.connect();
      res.sshServerId = c.serverId;
      if (opt.mode === 'probe') { await c.offers(); res.ssh = c.info; res.ok = true; return res; }
      await c.handshake();
      res.ssh = c.info;
      if (opt.mode === 'trust-only') { res.ok = true; return res; }
      await c.auth(opt.username, opt.password);
      res.loginBanner = c.banner.slice(0, 2000);
      await c.shell();
      res.cli = await cli(c, opt);
      res.ok = true;
    } finally { c.close(); }
  } catch (e) { res.error = e.message; } finally { clearTimeout(deadline); }
  res.weakAlgorithms = res.ssh?.offers ? [...new Set([...res.ssh.offers.kex, ...res.ssh.offers.hostKey, ...res.ssh.offers.cipherSc, ...res.ssh.offers.macSc].filter((x) => WEAK.has(x) || /arcfour|des-cbc$|md5|blowfish|group-exchange-sha1/.test(x)))] : [];
  return res;
}

if (require.main === module) {
  let input = '';
  process.stdin.on('data', (d) => { input += d; });
  process.stdin.on('end', async () => {
    let opt;
    try { opt = JSON.parse(input); } catch { process.stdout.write(JSON.stringify({ ok: false, error: 'Invalid input' })); return; }
    const r = await main(opt);
    process.stdout.write(JSON.stringify(r), () => process.exit(0));
  });
}
module.exports = { main, SshClient, verifyHostKey, clean };
