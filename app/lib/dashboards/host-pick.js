'use strict';
/*
 * VC VAPT update 53 - hostname or IP address for an asset (VC_V53_IP).
 * An asset can have a host name, an IP address, or both.
 *   - host name set and it resolves  -> the host name is used (needed for Windows Kerberos)
 *   - host name set but does not resolve, IP set -> the IP address is used for this scan / test
 *   - only an IP address             -> the IP address is stored as the host as well, so it is used directly
 * Nothing is weakened: WinRM, SSH host keys and credentials work exactly as before. A Windows server reached by IP
 * needs WinRM over HTTPS or the IP in WinRM TrustedHosts on this computer (Kerberos needs the name).
 */
const dns = require('node:dns').promises;
const net = require('node:net');

function resolves(host, ms = 3000) {
  return Promise.race([
    dns.lookup(host).then(() => true, () => false),
    new Promise((r) => setTimeout(() => r(false), ms).unref()),
  ]);
}

/** Returns { asset, via: 'host' | 'ip', note } - asset is a copy whose .host is the address to connect to. */
async function pick(asset) {
  const a = { ...asset };
  const ip = String(a.ip || '').trim();
  if (!ip || !a.host || a.host === ip || net.isIP(a.host)) return { asset: a, via: 'host', note: '' };
  if (await resolves(a.host)) return { asset: a, via: 'host', note: '' };
  const note = `Host name ${a.host} does not resolve - using the IP address ${ip}.${a.os === 'windows' ? ' Windows by IP needs WinRM HTTPS or the IP in WinRM TrustedHosts.' : ''}`;
  a.host = ip;
  return { asset: a, via: 'ip', note };
}

module.exports = { pick, _test: { resolves } };
