'use strict';
// Blocks every in-process network API in the scan worker, so matching provably cannot call out.
// (Collection uses separate powershell.exe / ssh.exe processes that talk only to the target server.)
function install() {
  const deny = () => { throw new Error('Network access is disabled inside the scan worker'); };
  globalThis.fetch = deny;
  globalThis.WebSocket = undefined;
  const net = require('node:net');
  net.connect = net.createConnection = deny;
  net.Socket.prototype.connect = deny;
  for (const m of ['node:http', 'node:https', 'node:http2']) {
    const mod = require(m);
    for (const fn of ['request', 'get', 'connect']) if (typeof mod[fn] === 'function') mod[fn] = deny;
  }
  const dns = require('node:dns');
  for (const fn of ['lookup', 'resolve', 'resolve4', 'resolve6']) dns[fn] = deny;
  dns.promises.lookup = deny;
  const tls = require('node:tls');
  tls.connect = deny;
  const dgram = require('node:dgram');
  dgram.createSocket = deny;
}
module.exports = { install };
