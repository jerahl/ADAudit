'use strict';
// Minimal dependency-free SMTP client for alert delivery.
// Supports implicit TLS (port 465), plain SMTP (port 25/relay), and AUTH LOGIN.
const net = require('node:net');
const tls = require('node:tls');
const { getSetting } = require('./db');

function smtpExchange(socket, timeoutMs = 15000) {
  let buffer = '';
  let pending = null;
  socket.setEncoding('utf8');
  socket.on('data', (chunk) => {
    buffer += chunk;
    // A complete reply ends with "<code><space>" on the last line
    const lines = buffer.split('\r\n').filter(Boolean);
    const last = lines[lines.length - 1];
    if (last && /^\d{3} /.test(last) && pending) {
      const resolve = pending.resolve;
      pending = null;
      const reply = buffer;
      buffer = '';
      resolve(reply);
    }
  });
  return {
    read() {
      return new Promise((resolve, reject) => {
        pending = { resolve, reject };
        const t = setTimeout(() => reject(new Error('SMTP timeout')), timeoutMs);
        const orig = resolve;
        pending.resolve = (v) => { clearTimeout(t); orig(v); };
        socket.once('error', reject);
      });
    },
    async cmd(line, expectCodes) {
      socket.write(line + '\r\n');
      const reply = await this.read();
      const code = parseInt(reply.slice(0, 3), 10);
      if (expectCodes && !expectCodes.includes(code)) {
        throw new Error(`SMTP ${line.split(' ')[0]} failed: ${reply.trim().slice(0, 200)}`);
      }
      return reply;
    },
  };
}

async function sendMail({ to, subject, body }) {
  const host = getSetting('smtp_host');
  const port = parseInt(getSetting('smtp_port', '587'), 10) || 587;
  const secure = getSetting('smtp_secure', 'false') === 'true'; // implicit TLS (465)
  const user = getSetting('smtp_user');
  const pass = getSetting('smtp_pass');
  const from = getSetting('smtp_from') || 'adauditpro@localhost';
  if (!host) throw new Error('SMTP host not configured');

  const socket = await new Promise((resolve, reject) => {
    const s = secure
      ? tls.connect({ host, port, servername: host }, () => resolve(s))
      : net.connect({ host, port }, () => resolve(s));
    s.once('error', reject);
    s.setTimeout(15000, () => { s.destroy(); reject(new Error('SMTP connect timeout')); });
  });

  const x = smtpExchange(socket);
  try {
    await x.read(); // greeting
    await x.cmd('EHLO adauditpro.local', [250]);
    if (user && pass) {
      await x.cmd('AUTH LOGIN', [334]);
      await x.cmd(Buffer.from(user).toString('base64'), [334]);
      await x.cmd(Buffer.from(pass).toString('base64'), [235]);
    }
    await x.cmd(`MAIL FROM:<${from}>`, [250]);
    for (const rcpt of String(to).split(/[;,]/).map((s) => s.trim()).filter(Boolean)) {
      await x.cmd(`RCPT TO:<${rcpt}>`, [250, 251]);
    }
    await x.cmd('DATA', [354]);
    const msg = [
      `From: AD Audit Pro <${from}>`,
      `To: ${to}`,
      `Subject: ${subject}`,
      `Date: ${new Date().toUTCString()}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      '',
      body.replace(/\n\./g, '\n..'),
      '.',
    ].join('\r\n');
    await x.cmd(msg, [250]);
    await x.cmd('QUIT', [221]).catch(() => {});
  } finally {
    socket.destroy();
  }
}

module.exports = { sendMail };
