'use strict';
/*
 * VC v13.3 - minimal SMTP sender (no npm packages; the console stays dependency-free).
 *   host SMTP_HOST, port SMTP_PORT, secure=false (plain connection, upgraded with STARTTLS when the server offers it),
 *   certificate not verified (rejectUnauthorized: false).
 *
 * NO AUTHENTICATION by default: the console never sends AUTH / username / password.
 * The mail server must allow relay from this server's IP (port 25).
 *   SMTP_AUTH=true      -> (optional) log in again using SMTP_USER + SMTP_PASS
 *   SMTP_STARTTLS=false -> (optional) never upgrade to TLS, stay plain on port 25
 *   SMTP_SECURE=true    -> TLS from the start (e.g. port 465)
 *   MAIL_FROM           -> sender address (falls back to SMTP_USER)
 *   SMTP_HELO           -> (optional) name sent in EHLO/HELO (default: this computer's name)
 *   SMTP_DEBUG=true     -> write the SMTP conversation to app.log (passwords are never written)
 *   VAPT_MAIL_MODE      -> when reports are sent: daily (default) | scheduled | all | off  (see daily-mail.js)
 * Settings come from the .env file in the scanner folder; it is re-read on every send, so no restart is needed.
 */
const fs = require('node:fs');
const net = require('node:net');
const tls = require('node:tls');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const paths = require('./paths');

/** Reads <scanner folder>\.env (KEY=value lines, # comments, optional quotes). Real environment variables win. */
function loadEnv() {
  const out = {};
  let text = '';
  try { text = fs.readFileSync(path.join(paths.root, '.env'), 'utf8'); } catch { /* no .env */ }
  for (const line of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    let v = m[2];
    if (/^"(.*)"$/.test(v) || /^'(.*)'$/.test(v)) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    out[m[1]] = v;
  }
  for (const k of Object.keys(out)) if (process.env[k] !== undefined && process.env[k] !== '') out[k] = process.env[k];
  for (const k of ['SMTP_HOST', 'SMTP_PORT', 'SMTP_AUTH', 'SMTP_USER', 'SMTP_PASS', 'SMTP_SECURE', 'SMTP_STARTTLS', 'SMTP_TLS_REJECT_UNAUTHORIZED', 'SMTP_HELO', 'SMTP_DEBUG', 'MAIL_FROM', 'VAPT_MAIL_MODE', 'VAPT_MAIL_TO', 'VAPT_MAIL_CC', 'VAPT_MAIL_BCC', 'VAPT_MAIL_ALWAYS', 'VAPT_CONSOLE_URL', 'VAPT_MAIL_SUBJECT_PREFIX']) {
    if (out[k] === undefined && process.env[k] !== undefined) out[k] = process.env[k];
  }
  return out;
}

const list = (s) => String(s || '').split(/[,;]/).map((x) => x.trim()).filter(Boolean);
const EMAIL = /^[^\s@<>()",;:]+@[^\s@<>()",;:]+\.[^\s@<>()",;:]+$/;
const yes = (v) => /^(1|true|yes|on)$/i.test(String(v || '').trim());
const no = (v) => /^(0|false|no|off)$/i.test(String(v || '').trim());
/** Login only when SMTP_AUTH=true AND both SMTP_USER and SMTP_PASS are set. Default = no authentication. */
const useAuth = (env) => yes(env.SMTP_AUTH) && !!env.SMTP_USER && !!env.SMTP_PASS;

function b64lines(buf) { return Buffer.from(buf).toString('base64').replace(/.{1,76}/g, '$&\r\n'); }
function encWord(s) { return /^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${Buffer.from(s, 'utf8').toString('base64')}?=`; }
function addr(a) { return `<${a}>`; }

/** Builds the RFC 5322 message (multipart: text + HTML, optional attachments). */
function buildMessage({ from, to, cc, subject, text, html, attachments = [] }) {
  const id = crypto.randomBytes(12).toString('hex');
  const host = (from.split('@')[1] || 'localhost').replace(/[^\w.-]/g, '');
  const alt = `alt-${id}`, mix = `mix-${id}`;
  const head = [
    `From: ${addr(from)}`, `To: ${to.map(addr).join(', ')}`, ...(cc.length ? [`Cc: ${cc.map(addr).join(', ')}`] : []),
    `Subject: ${encWord(subject)}`, `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`, `Message-ID: <${id}@${host}>`,
    'MIME-Version: 1.0', 'X-Mailer: VAPT Console', 'Auto-Submitted: auto-generated',
  ];
  const altPart = [
    `--${alt}`, 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', '', b64lines(text || ''),
    `--${alt}`, 'Content-Type: text/html; charset=UTF-8', 'Content-Transfer-Encoding: base64', '', b64lines(html || ''),
    `--${alt}--`, '',
  ].join('\r\n');
  let body;
  if (attachments.length) {
    head.push(`Content-Type: multipart/mixed; boundary="${mix}"`);
    body = [`--${mix}`, `Content-Type: multipart/alternative; boundary="${alt}"`, '', altPart,
      ...attachments.flatMap((a) => [`--${mix}`, `Content-Type: ${a.type || 'application/octet-stream'}; name="${a.filename}"`,
        `Content-Disposition: attachment; filename="${a.filename}"`, 'Content-Transfer-Encoding: base64', '', b64lines(a.content)]),
      `--${mix}--`, ''].join('\r\n');
  } else {
    head.push(`Content-Type: multipart/alternative; boundary="${alt}"`);
    body = altPart;
  }
  return `${head.join('\r\n')}\r\n\r\n${body}`;
}

/** Small SMTP conversation. Resolves { accepted, response }. */
function smtpSend(env, envelope, message, trace = () => {}) {
  const host = env.SMTP_HOST, secure = yes(env.SMTP_SECURE);
  const port = Number(env.SMTP_PORT || (secure ? 465 : 25));
  const tlsOpts = { servername: net.isIP(host) ? undefined : host, rejectUnauthorized: yes(env.SMTP_TLS_REJECT_UNAUTHORIZED) };
  return new Promise((resolve, reject) => {
    let sock, buf = '', waiter = null, done = false, tlsPhase = false;
    const fail = (e) => { if (done) return; done = true; try { sock.destroy(); } catch { /* ignore */ } reject(e instanceof Error ? e : new Error(String(e))); };
    const onData = (d) => {
      buf += d.toString('utf8');
      // complete reply = last line is "NNN text" (space after the code)
      const lines = buf.split('\r\n');
      for (let i = 0; i < lines.length - 1; i++) {
        if (/^\d{3} /.test(lines[i]) || /^\d{3}$/.test(lines[i])) {
          const reply = lines.slice(0, i + 1);
          for (const l of reply) trace(`S: ${l}`);
          buf = lines.slice(i + 1).join('\r\n');
          const w = waiter; waiter = null;
          if (w) w({ code: Number(reply[reply.length - 1].slice(0, 3)), lines: reply });
          return;
        }
      }
    };
    const read = () => new Promise((res) => { waiter = res; if (buf.includes('\r\n')) onData(Buffer.alloc(0)); });
    const attach = (s) => {
      sock = s;
      sock.setTimeout(30000, () => fail(new Error(`SMTP timeout talking to ${host}:${port}`)));
      sock.on('data', onData);
      sock.on('error', (e) => fail(tlsPhase ? new Error(`STARTTLS (TLS upgrade) failed: ${e.message} - the mail server offered TLS but the handshake did not complete. Set SMTP_STARTTLS=false in .env to send on a plain connection`) : new Error(`SMTP connection to ${host}:${port} failed: ${e.message}${/ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ENOTFOUND|EAI_AGAIN|ECONNRESET/.test(`${e.code} ${e.message}`) ? ` - check the host name, DNS and that the firewall allows this server to reach ${host} on port ${port}` : ''}`)));
    };
    const cmd = async (line, ok, label, hide) => {
      if (line !== null) { trace(`C: ${hide || (line.length > 200 ? `(message body, ${line.length} bytes)` : line)}`); sock.write(`${line}\r\n`); }
      const r = await read();
      const okList = Array.isArray(ok) ? ok : [ok];
      if (!okList.includes(r.code)) throw new Error(`SMTP ${label || (line || 'greeting').split(' ')[0]} rejected: ${r.lines.join(' | ').slice(0, 300)}`);
      return r;
    };
    const run = async () => {
      await cmd(null, 220, 'greeting');
      const me = (env.SMTP_HELO || os.hostname() || 'localhost').replace(/[^\w.-]/g, '') || 'localhost';
      let ehlo;
      try { ehlo = await cmd(`EHLO ${me}`, 250, 'EHLO'); } catch { ehlo = await cmd(`HELO ${me}`, 250, 'HELO'); ehlo = { ...ehlo, lines: [] }; }
      if (!secure && !no(env.SMTP_STARTTLS) && ehlo.lines.some((l) => /STARTTLS/i.test(l))) {
        await cmd('STARTTLS', 220, 'STARTTLS');
        sock.removeAllListeners('data'); sock.removeAllListeners('error'); sock.setTimeout(0);
        const plain = sock;
        trace('-- STARTTLS: switching to TLS --');
        tlsPhase = true;
        try {
          await new Promise((res, rej) => {
            const t = tls.connect({ socket: plain, ...tlsOpts }, res);
            attach(t);
            t.once('error', rej);
          });
        } catch (e) { throw new Error(`STARTTLS (TLS upgrade) failed: ${e.message} - set SMTP_STARTTLS=false in .env to send on a plain connection`); }
        tlsPhase = false;
        ehlo = await cmd(`EHLO ${me}`, 250, 'EHLO');
      }
      // Authentication is skipped unless SMTP_AUTH=true (relay by server IP).
      if (useAuth(env)) {
        const caps = ehlo.lines.join(' ').toUpperCase();
        if (/AUTH[ =][^|]*PLAIN/.test(caps)) await cmd(`AUTH PLAIN ${Buffer.from(`\0${env.SMTP_USER}\0${env.SMTP_PASS}`).toString('base64')}`, 235, 'login', 'AUTH PLAIN ****');
        else {
          await cmd('AUTH LOGIN', 334, 'login');
          await cmd(Buffer.from(env.SMTP_USER).toString('base64'), 334, 'login', '(user name)');
          await cmd(Buffer.from(env.SMTP_PASS).toString('base64'), 235, 'login', '****');
        }
      }
      await cmd(`MAIL FROM:<${envelope.from}>`, 250, 'MAIL FROM');
      const accepted = [], rejected = [];
      let lastRcpt = '';
      for (const r of envelope.to) {
        trace(`C: RCPT TO:<${r}>`);
        sock.write(`RCPT TO:<${r}>\r\n`);
        const res = await read();
        if (res.code === 250 || res.code === 251) accepted.push(r); else { rejected.push(r); lastRcpt = res.lines.join(' | ').slice(0, 200); }
      }
      if (!accepted.length) throw new Error(`SMTP rejected every recipient (${rejected.join(', ')}): ${lastRcpt} - the mail server does not allow relay from this server without authentication. Ask the mail administrator to allow this server's IP to relay, or set SMTP_AUTH=true with SMTP_USER/SMTP_PASS`);
      await cmd('DATA', 354, 'DATA');
      const data = message.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..');
      const r = await cmd(`${data}\r\n.`, 250, 'message');
      trace('C: QUIT');
      sock.write('QUIT\r\n');
      done = true; sock.end();
      resolve({ accepted, rejected, response: r.lines.join(' ').slice(0, 200) });
    };
    const onConnect = () => { trace(`-- connected to ${host}:${port}${secure ? ' (TLS)' : ''} --`); run().catch(fail); };
    try {
      if (secure) attach(tls.connect({ host, port, ...tlsOpts }, onConnect));
      else attach(net.connect({ host, port }, onConnect));
    } catch (e) { fail(e); }
  });
}

/**
 * Sends an e-mail. Recipients default to VAPT_MAIL_TO / VAPT_MAIL_CC / VAPT_MAIL_BCC from .env.
 * Returns { success, messageId?, accepted, rejected, error? } - never throws (like email.service.js).
 */
async function sendMail({ to, cc, bcc, subject, text, html, attachments, trace } = {}) {
const env = loadEnv();
const tr = trace || (yes(env.SMTP_DEBUG) ? (l) => console.log(`[smtp] ${l}`) : () => {});
  try {
    const from = env.MAIL_FROM || env.SMTP_USER;
    const T = to ? list(to) : list(env.VAPT_MAIL_TO), Cc = cc ? list(cc) : list(env.VAPT_MAIL_CC), B = bcc ? list(bcc) : list(env.VAPT_MAIL_BCC);
    if (!env.SMTP_HOST) throw new Error('SMTP_HOST is not set in .env');
    if (!from || !EMAIL.test(from)) throw new Error('MAIL_FROM (sender address) is not set or invalid in .env');
    if (!T.length) throw new Error('VAPT_MAIL_TO is not set in .env');
    const bad = [...T, ...Cc, ...B].filter((a) => !EMAIL.test(a));
    if (bad.length) throw new Error(`Invalid e-mail address(es) in .env: ${bad.join(', ')}`);
    const msg = buildMessage({ from, to: T, cc: Cc, subject, text, html, attachments });
    const r = await smtpSend(env, { from, to: [...new Set([...T, ...Cc, ...B])] }, msg, tr);
    return { success: true, accepted: r.accepted, rejected: r.rejected, response: r.response };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

module.exports = { sendMail, loadEnv, buildMessage, _yes: yes };

// Test from the command line (scanner folder):  node app\lib\mailer.js --test
if (require.main === module && process.argv.includes('--test')) {
  const env = loadEnv();
  console.log(`SMTP ${env.SMTP_HOST || '(not set)'}:${env.SMTP_PORT || ''}  from ${env.MAIL_FROM || env.SMTP_USER || '(not set)'}  to ${env.VAPT_MAIL_TO || '(not set)'}${env.VAPT_MAIL_CC ? `  cc ${env.VAPT_MAIL_CC}` : ''}`);
  console.log(`Auth: ${useAuth(env) ? `LOGIN as ${env.SMTP_USER}` : 'NONE (relay by server IP)'}   STARTTLS: ${yes(env.SMTP_SECURE) ? 'n/a (SMTP_SECURE)' : no(env.SMTP_STARTTLS) ? 'off' : 'auto'}   Report mode (VAPT_MAIL_MODE): ${(env.VAPT_MAIL_MODE || 'daily').toLowerCase()}`);
  console.log('--- SMTP conversation (S = server, C = this console) ---');
  sendMail({
    trace: (l) => console.log(l),
    subject: `${env.VAPT_MAIL_SUBJECT_PREFIX || '[VC VAPT]'} Test e-mail`,
    text: 'Test e-mail from the VAPT Console. If you received this, the daily report e-mail settings work.',
    html: '<p style="font-family:Segoe UI,Arial,sans-serif">Test e-mail from the <b>VAPT Console</b>.<br>If you received this, the daily report e-mail settings work.</p>',
  }).then((r) => {
    console.log(r.success ? `SENT - accepted: ${r.accepted.join(', ')}${r.rejected.length ? `; rejected: ${r.rejected.join(', ')}` : ''}` : `FAILED - ${r.error}`);
    process.exit(r.success ? 0 : 1);
  });
}