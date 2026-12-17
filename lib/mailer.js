'use strict';

const net = require('net');
const tls = require('tls');
const os = require('os');
const crypto = require('crypto');

const SEVERITY_RANK = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1
};

const SEVERITY_COLORS = {
  CRITICAL: '#dc2626',
  HIGH: '#ea580c',
  MEDIUM: '#d97706',
  LOW: '#2563eb',
  INFO: '#64748b'
};

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeHref(url) {
  if (!url || !/^https?:\/\//i.test(String(url))) return '#';
  return String(url);
}

function parseRecipients(raw) {
  return String(raw || '')
    .split(/[,;\n\r]+/)
    .map((r) => r.trim())
    .filter((r) => r.includes('@'));
}

function encodeHeaderWord(text) {
  const clean = String(text || '').replace(/[\r\n]+/g, ' ').trim();
  if (/^[\x20-\x7E]*$/.test(clean)) return clean;
  return `=?UTF-8?B?${Buffer.from(clean, 'utf8').toString('base64')}?=`;
}

function createSmtpSession(socket) {
  let buffer = '';
  let waiter = null;
  let closed = false;
  let lastError = null;

  const onData = (chunk) => {
    buffer += chunk.toString('utf8');
    tryResolve();
  };

  const onError = (err) => {
    lastError = err;
    if (waiter) {
      const w = waiter;
      waiter = null;
      w.reject(err);
    }
  };

  const onClose = () => {
    closed = true;
    if (waiter) {
      const w = waiter;
      waiter = null;
      w.reject(lastError || new Error('SMTP connection closed unexpectedly'));
    }
  };

  function attach(sock) {
    sock.on('data', onData);
    sock.on('error', onError);
    sock.on('close', onClose);
  }

  function detach(sock) {
    sock.removeListener('data', onData);
    sock.removeListener('error', onError);
    sock.removeListener('close', onClose);
  }

  function tryResolve() {
    if (!waiter) return;
    const lines = buffer.split(/\r?\n/);
    // Keep any incomplete trailing fragment in buffer
    const completeLines = lines.slice(0, -1);
    if (completeLines.length === 0) return;

    // A complete SMTP response ends with a line whose 4th character is a space: "NNN "
    let endIdx = -1;
    for (let i = 0; i < completeLines.length; i += 1) {
      if (/^\d{3} /.test(completeLines[i])) {
        endIdx = i;
        break;
      }
    }
    if (endIdx === -1) return;

    const consumed = completeLines.slice(0, endIdx + 1);
    const remaining = lines.slice(endIdx + 1).join('\r\n');
    buffer = remaining;

    const lastLine = consumed[consumed.length - 1];
    const code = parseInt(lastLine.slice(0, 3), 10);
    const message = consumed.join('\n');

    const w = waiter;
    waiter = null;
    w.resolve({ code, message });
  }

  let activeSocket = socket;
  attach(activeSocket);

  function readResponse(timeoutMs = 15000) {
    if (lastError) return Promise.reject(lastError);
    if (closed) return Promise.reject(new Error('SMTP connection is closed'));

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (waiter) {
          waiter = null;
          reject(new Error('SMTP response timed out'));
        }
      }, timeoutMs);

      waiter = {
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        }
      };
      tryResolve();
    });
  }

  async function command(line, expectedCodes) {
    activeSocket.write(`${line}\r\n`);
    const res = await readResponse();
    if (expectedCodes && !expectedCodes.includes(res.code)) {
      throw new Error(`SMTP error (${res.code}): ${res.message}`);
    }
    return res;
  }

  function upgradeTls(host) {
    return new Promise((resolve, reject) => {
      detach(activeSocket);
      const tlsSocket = tls.connect(
        {
          socket: activeSocket,
          servername: host,
          rejectUnauthorized: true
        },
        () => {
          activeSocket = tlsSocket;
          attach(activeSocket);
          resolve(tlsSocket);
        }
      );
      tlsSocket.once('error', reject);
    });
  }

  function sendRawBody(rawMessage) {
    return readResponse().then(() => {
      throw new Error('Unexpected data before body');
    }).catch(() => {});
  }

  async function sendDataPayload(rawMessage) {
    // RFC 5321 dot-stuffing and CRLF normalization
    const normalized = rawMessage.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..');
    activeSocket.write(`${normalized}\r\n.\r\n`);
    const res = await readResponse(30000);
    if (res.code !== 250) {
      throw new Error(`SMTP DATA rejected (${res.code}): ${res.message}`);
    }
    return res;
  }

  function close() {
    try {
      activeSocket.end();
    } catch {
      // ignore
    }
  }

  return {
    readResponse,
    command,
    upgradeTls,
    sendDataPayload,
    sendRawBody,
    close
  };
}

function connectSocket({ host, port, security }) {
  return new Promise((resolve, reject) => {
    const onErr = (err) => reject(err);
    if (security === 'tls') {
      const sock = tls.connect(
        { host, port, servername: host, rejectUnauthorized: true },
        () => {
          sock.removeListener('error', onErr);
          resolve(sock);
        }
      );
      sock.once('error', onErr);
    } else {
      const sock = net.connect({ host, port }, () => {
        sock.removeListener('error', onErr);
        resolve(sock);
      });
      sock.once('error', onErr);
    }
  });
}

async function sendRawSmtp({ host, port, security, username, password, fromEmail, recipients, rawMessage }) {
  const socket = await connectSocket({ host, port, security });
  const session = createSmtpSession(socket);
  const heloHost = os.hostname() || 'localhost';

  try {
    const greeting = await session.readResponse();
    if (greeting.code !== 220) {
      throw new Error(`Unexpected SMTP greeting (${greeting.code}): ${greeting.message}`);
    }

    let ehlo = await session.command(`EHLO ${heloHost}`, [250]);

    if (security === 'starttls') {
      if (!/STARTTLS/i.test(ehlo.message)) {
        throw new Error('SMTP server does not advertise STARTTLS support');
      }
      await session.command('STARTTLS', [220]);
      await session.upgradeTls(host);
      ehlo = await session.command(`EHLO ${heloHost}`, [250]);
    }

    if (username) {
      const pass = password || '';
      if (/AUTH\b[^\n]*LOGIN/i.test(ehlo.message)) {
        await session.command('AUTH LOGIN', [334]);
        await session.command(Buffer.from(username, 'utf8').toString('base64'), [334]);
        await session.command(Buffer.from(pass, 'utf8').toString('base64'), [235]);
      } else {
        const authToken = Buffer.from(`\u0000${username}\u0000${pass}`, 'utf8').toString('base64');
        await session.command(`AUTH PLAIN ${authToken}`, [235]);
      }
    }

    await session.command(`MAIL FROM:<${fromEmail}>`, [250]);
    for (const rcpt of recipients) {
      await session.command(`RCPT TO:<${rcpt}>`, [250, 251]);
    }
    await session.command('DATA', [354]);
    await session.sendDataPayload(rawMessage);
    try {
      await session.command('QUIT', [221, 250]);
    } catch {
      // ignore quit error after successful delivery
    }
  } finally {
    session.close();
  }
}

function buildDigestEmail(findings, settings, { isPreview = false, isTest = false } = {}) {
  const emailCfg = settings.email || {};
  const list = Array.isArray(findings) ? findings : [];
  const sorted = [...list].sort(
    (a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)
  );

  const criticalCount = sorted.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = sorted.filter((f) => f.severity === 'HIGH').length;
  const todayStr = new Date().toLocaleDateString('en-US', {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    year: 'numeric'
  });

  const prefix = isTest ? '[TEST] ' : '';
  let subject = `${prefix}[VulnWatch] Morning Security Brief (${todayStr}) — ${sorted.length} Potential Finding${sorted.length === 1 ? '' : 's'}`;
  if (criticalCount > 0) {
    subject = `${prefix}[CRITICAL: ${criticalCount}] VulnWatch Morning Alert (${todayStr}) — ${sorted.length} Potential Vulnerabilities`;
  } else if (sorted.length === 0) {
    subject = `${prefix}[VulnWatch] Morning Security Brief (${todayStr}) — No New Findings`;
  }

  const dashboardUrl = safeHref(emailCfg.dashboardUrl || 'http://localhost:3456');

  const textLines = [
    `VulnWatch Morning Vulnerability Alert — ${todayStr}`,
    `Total findings: ${sorted.length} (Critical: ${criticalCount}, High: ${highCount})`,
    `Dashboard: ${dashboardUrl}`,
    ''
  ];

  if (sorted.length === 0) {
    textLines.push('No new vulnerabilities matched your technology stack in this scan.');
  } else {
    for (const f of sorted) {
      const techs = (f.matchedTechnologies || []).join(', ') || 'General';
      const cves = (f.cves || []).join(', ');
      textLines.push(`[${f.severity}] ${f.title}`);
      textLines.push(`  Stack: ${techs}${cves ? ` | CVEs: ${cves}` : ''}${f.isKev ? ' | CISA KEV (Actively Exploited)' : ''}`);
      textLines.push(`  Source: ${f.sourceName}`);
      if (f.link) textLines.push(`  Link: ${f.link}`);
      if (f.summary) textLines.push(`  Summary: ${f.summary}`);
      textLines.push('');
    }
  }

  const rowsHtml = sorted
    .map((f) => {
      const color = SEVERITY_COLORS[f.severity] || '#64748b';
      const techs = (f.matchedTechnologies || []).map((t) => `<span style="display:inline-block;background:#e2e8f0;color:#0f172a;padding:2px 7px;border-radius:4px;font-size:11px;margin-right:4px;">${escapeHtml(t)}</span>`).join('');
      const cves = (f.cves || []).map((c) => `<span style="display:inline-block;background:#ede9fe;color:#5b21b6;padding:2px 7px;border-radius:4px;font-size:11px;margin-right:4px;font-family:monospace;">${escapeHtml(c)}</span>`).join('');
      const kevBadge = f.isKev
        ? '<span style="display:inline-block;background:#991b1b;color:#ffffff;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700;margin-left:6px;">ACTIVELY EXPLOITED</span>'
        : '';
      const linkHref = safeHref(f.link);
      return `
        <tr>
          <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;vertical-align:top;">
            <div style="margin-bottom:6px;">
              <span style="display:inline-block;background:${color};color:#ffffff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:0.4px;">${escapeHtml(f.severity)}</span>
              ${kevBadge}
              <span style="color:#64748b;font-size:12px;margin-left:8px;">${escapeHtml(f.sourceName || '')}</span>
            </div>
            <div style="font-size:15px;font-weight:600;color:#0f172a;margin-bottom:6px;">
              ${linkHref !== '#' ? `<a href="${escapeHtml(linkHref)}" style="color:#1d4ed8;text-decoration:none;">${escapeHtml(f.title)}</a>` : escapeHtml(f.title)}
            </div>
            ${f.summary ? `<div style="font-size:13px;color:#334155;line-height:1.45;margin-bottom:8px;">${escapeHtml(f.summary)}</div>` : ''}
            <div>${techs}${cves}</div>
          </td>
        </tr>`;
    })
    .join('');

  const html = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>${escapeHtml(subject)}</title></head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f1f5f9;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="660" cellspacing="0" cellpadding="0" style="max-width:660px;width:100%;background:#ffffff;border-radius:10px;overflow:hidden;border:1px solid #cbd5e1;">
          <tr>
            <td style="background:#0f172a;color:#f8fafc;padding:20px 24px;">
              <div style="font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#38bdf8;font-weight:700;">VulnWatch Daily Security Warning</div>
              <div style="font-size:20px;font-weight:700;margin-top:4px;">${escapeHtml(todayStr)}${isPreview ? ' (Preview)' : isTest ? ' (Test Email)' : ''}</div>
              <div style="font-size:13px;color:#cbd5e1;margin-top:6px;">
                <strong>${sorted.length}</strong> finding${sorted.length === 1 ? '' : 's'} &middot;
                <strong style="color:#f87171;">${criticalCount}</strong> Critical &middot;
                <strong style="color:#fb923c;">${highCount}</strong> High
              </div>
            </td>
          </tr>
          ${
            sorted.length === 0
              ? `<tr><td style="padding:28px 24px;color:#334155;font-size:14px;">No new vulnerabilities matched your watched technology stack in this morning's scan.</td></tr>`
              : rowsHtml
          }
          <tr>
            <td style="background:#f8fafc;padding:16px 24px;border-top:1px solid #e2e8f0;font-size:12px;color:#475569;">
              Review, acknowledge, or add notes in the <a href="${escapeHtml(dashboardUrl)}" style="color:#2563eb;font-weight:600;">VulnWatch Web Dashboard</a>.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;

  return {
    subject,
    text: textLines.join('\n'),
    html
  };
}

function buildMimeMessage({ fromName, fromEmail, recipients, subject, text, html }) {
  const boundary = `----=_VulnWatch_${crypto.randomBytes(12).toString('hex')}`;
  const fromHeader = fromName
    ? `${encodeHeaderWord(fromName)} <${fromEmail}>`
    : `<${fromEmail}>`;

  const headers = [
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${crypto.randomUUID()}@vulnwatch.local>`,
    `From: ${fromHeader}`,
    `To: ${recipients.join(', ')}`,
    `Subject: ${encodeHeaderWord(subject)}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    ''
  ];

  const body = [
    `--${boundary}`,
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
    '',
    Buffer.from(text, 'utf8').toString('base64').replace(/(.{76})/g, '$1\r\n'),
    `--${boundary}`,
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
    '',
    Buffer.from(html, 'utf8').toString('base64').replace(/(.{76})/g, '$1\r\n'),
    `--${boundary}--`,
    ''
  ];

  return [...headers, ...body].join('\r\n');
}

async function deliverEmail({ settings, subject, text, html }) {
  const emailCfg = settings.email || {};
  const host = String(emailCfg.host || '').trim();
  const port = Number(emailCfg.port || 587);
  const security = emailCfg.security || 'starttls';
  const username = String(emailCfg.username || '').trim();
  const password = process.env.SMTP_PASSWORD || emailCfg.password || '';
  const fromEmail = String(emailCfg.fromEmail || username || '').trim();
  const fromName = String(emailCfg.fromName || 'VulnWatch Alerts').trim();
  const recipients = parseRecipients(emailCfg.recipients);

  if (!host) throw new Error('SMTP host is not configured');
  if (!fromEmail || !fromEmail.includes('@')) throw new Error('Valid From Email address is required');
  if (recipients.length === 0) throw new Error('At least one valid recipient email address is required');

  const rawMessage = buildMimeMessage({
    fromName,
    fromEmail,
    recipients,
    subject,
    text,
    html
  });

  await sendRawSmtp({
    host,
    port,
    security,
    username,
    password,
    fromEmail,
    recipients,
    rawMessage
  });

  return { sent: true, recipientCount: recipients.length };
}

/**
 * Send the scheduled morning email digest ONLY when email push is enabled.
 */
async function sendMorningDigest(newFindings, settings) {
  const emailCfg = (settings && settings.email) || {};
  if (!emailCfg.enabled) {
    return { skipped: true, reason: 'Email push is disabled (ready in Settings when needed)' };
  }

  const minRank = SEVERITY_RANK[emailCfg.minSeverity || 'MEDIUM'] || 3;
  const eligible = (newFindings || []).filter(
    (f) => (SEVERITY_RANK[f.severity] || 1) >= minRank
  );

  if (eligible.length === 0 && !emailCfg.sendWhenEmpty) {
    return { skipped: true, reason: 'No findings met the minimum email severity threshold' };
  }

  const digest = buildDigestEmail(eligible, settings, { isPreview: false, isTest: false });
  return deliverEmail({ settings, ...digest });
}

/**
 * Send a test email on demand so SMTP settings can be verified before enabling push.
 */
async function sendTestEmail(findingsSample, settings) {
  const digest = buildDigestEmail(findingsSample, settings, { isPreview: false, isTest: true });
  return deliverEmail({ settings, ...digest });
}

module.exports = {
  buildDigestEmail,
  sendMorningDigest,
  sendTestEmail
};
