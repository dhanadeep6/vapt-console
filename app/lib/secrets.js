'use strict';
// Credentials are encrypted with Windows DPAPI (bound to the Windows account running this app).
// The plain password is passed to PowerShell through an environment variable, never written to disk,
// and the encrypted blob can only be decrypted by the same account on the same computer.
const { spawn } = require('node:child_process');

function runPs(script, env, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    if (process.platform !== 'win32') return reject(new Error('Credential storage requires Windows (DPAPI).'));
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { env: { ...process.env, ...env }, windowsHide: true });
    let out = '', err = '';
    const t = setTimeout(() => { child.kill(); reject(new Error('PowerShell timed out')); }, timeoutMs);
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('error', (e) => { clearTimeout(t); reject(e); });
    child.on('close', (code) => {
      clearTimeout(t);
      if (code !== 0) return reject(new Error(err.trim().slice(0, 400) || `PowerShell exit ${code}`));
      resolve(out.trim());
    });
  });
}

async function protect(password) {
  if (!password || password.length > 512) throw new Error('Password is required (max 512 characters)');
  const blob = await runPs('ConvertTo-SecureString $env:VC_PLAIN -AsPlainText -Force | ConvertFrom-SecureString', { VC_PLAIN: password });
  if (!/^[0-9a-f]+$/i.test(blob)) throw new Error('Unexpected DPAPI output');
  return blob;
}

module.exports = { protect, runPs };
