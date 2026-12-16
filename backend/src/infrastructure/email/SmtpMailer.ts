/**
 * ====================================================================================================
 * MODULE: Modular Pure-Node SMTP Email Adapter (SmtpMailer.ts)
 * ----------------------------------------------------------------------------------------------------
 * Implements the `EmailSender` port using Node's built-in `node:tls` and `node:net` sockets with
 * zero third-party dependencies. Supports:
 * - Implicit TLS (SMTPS port 465, e.g. smtp.gmail.com)
 * - Explicit STARTTLS (SMTP port 587)
 * - AUTH PLAIN authentication, MIME multipart/alternative (plain + HTML), and RFC 5321 dot-stuffing
 * ====================================================================================================
 */

import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { EmailMessage, EmailSender } from '../../application/ports.ts';

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
  from: string;
  timeoutMs?: number;
}

/** No-op fallback mailer used in offline/memory test suites when SMTP credentials are absent. */
export class NoopMailer implements EmailSender {
  readonly isConfigured = false;
  async send(_msg: EmailMessage): Promise<void> {
    // intentionally no-op when SMTP is unconfigured
  }
}

class SmtpLineReader {
  private buf = '';
  private waiters: Array<(line: string) => void> = [];
  private lines: string[] = [];
  private err: Error | null = null;

  constructor(socket: net.Socket | tls.TLSSocket) {
    this.attach(socket);
  }

  attach(socket: net.Socket | tls.TLSSocket): void {
    socket.on('data', (chunk: Buffer) => {
      this.buf += chunk.toString('utf8');
      let idx = this.buf.indexOf('\n');
      while (idx >= 0) {
        const line = this.buf.slice(0, idx).replace(/\r$/, '');
        this.buf = this.buf.slice(idx + 1);
        const w = this.waiters.shift();
        if (w) w(line);
        else this.lines.push(line);
        idx = this.buf.indexOf('\n');
      }
    });
    socket.on('error', (e) => { this.err = e; });
  }

  private nextLine(timeoutMs: number): Promise<string> {
    if (this.err) return Promise.reject(this.err);
    if (this.lines.length > 0) return Promise.resolve(this.lines.shift()!);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('SMTP server response timed out.')), timeoutMs);
      this.waiters.push((line) => {
        clearTimeout(timer);
        resolve(line);
      });
    });
  }

  async readReply(timeoutMs: number): Promise<{ code: number; lines: string[] }> {
    const out: string[] = [];
    while (true) {
      const line = await this.nextLine(timeoutMs);
      out.push(line);
      const m = line.match(/^(\d{3})([ -])/);
      if (m && m[2] === ' ') {
        return { code: Number(m[1]), lines: out };
      }
      if (!m) {
        return { code: 0, lines: out };
      }
    }
  }
}

const cleanHeader = (v: string): string => v.replace(/[\r\n]+/g, ' ').trim();
const extractAddr = (v: string): string => {
  const m = v.match(/<([^>]+)>/);
  return (m ? m[1]! : v).replace(/[\r\n<>]/g, '').trim();
};

const dotStuff = (body: string): string =>
  body
    .replace(/\r?\n/g, '\r\n')
    .replace(/^\./gm, '..');

function buildMimePayload(fromHeader: string, msg: EmailMessage): string {
  const boundary = `----osint-${crypto.randomBytes(12).toString('hex')}`;
  const msgId = `<${crypto.randomUUID()}@osint-framework>`;
  const headers = [
    `From: ${cleanHeader(fromHeader)}`,
    `To: ${cleanHeader(msg.to)}`,
    `Subject: ${cleanHeader(msg.subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${msgId}`,
    'MIME-Version: 1.0',
  ];

  if (!msg.html) {
    headers.push('Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 8bit', '');
    return dotStuff(`${headers.join('\r\n')}\r\n${msg.text}`);
  }

  headers.push(`Content-Type: multipart/alternative; boundary="${boundary}"`, '');
  const parts = [
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    msg.text,
    `--${boundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    msg.html,
    `--${boundary}--`,
  ];
  return dotStuff(`${headers.join('\r\n')}\r\n${parts.join('\r\n')}`);
}

export class SmtpMailer implements EmailSender {
  private readonly cfg: SmtpConfig;
  readonly isConfigured: boolean;

  constructor(cfg: SmtpConfig) {
    this.cfg = {
      ...cfg,
      pass: cfg.pass.replace(/\s+/g, ''), // normalize Google 16-char App Passwords cleanly
      from: cfg.from || cfg.user,
    };
    this.isConfigured = Boolean(this.cfg.host && this.cfg.user && this.cfg.pass);
  }

  private async openAuthenticatedSession(): Promise<{
    socket: net.Socket | tls.TLSSocket;
    reader: SmtpLineReader;
    cmd: (line: string, expectCode: number) => Promise<void>;
  }> {
    const timeoutMs = this.cfg.timeoutMs ?? 15000;
    let socket: net.Socket | tls.TLSSocket = await new Promise((resolve, reject) => {
      const s = this.cfg.secure
        ? tls.connect({ host: this.cfg.host, port: this.cfg.port, servername: this.cfg.host, rejectUnauthorized: true }, () => resolve(s))
        : net.connect({ host: this.cfg.host, port: this.cfg.port }, () => resolve(s));
      s.setTimeout(timeoutMs, () => {
        s.destroy();
        reject(new Error(`SMTP connection timed out (${this.cfg.host}:${this.cfg.port}).`));
      });
      s.once('error', reject);
    });

    const reader = new SmtpLineReader(socket);

    const expect = async (expected: number): Promise<void> => {
      const reply = await reader.readReply(timeoutMs);
      if (reply.code !== expected) {
        throw new Error(`SMTP error (expected ${expected}, got ${reply.code}): ${reply.lines.join(' | ')}`);
      }
    };

    const write = (line: string): Promise<void> =>
      new Promise((resolve, reject) => {
        socket.write(`${line}\r\n`, 'utf8', (err) => (err ? reject(err) : resolve()));
      });

    const cmd = async (line: string, expected: number): Promise<void> => {
      await write(line);
      await expect(expected);
    };

    try {
      await expect(220);
      await cmd('EHLO osint-framework.local', 250);

      if (!this.cfg.secure) {
        await cmd('STARTTLS', 220);
        const upgraded = await new Promise<tls.TLSSocket>((resolve, reject) => {
          const ts = tls.connect({ socket, servername: this.cfg.host, rejectUnauthorized: true }, () => resolve(ts));
          ts.once('error', reject);
        });
        socket = upgraded;
        reader.attach(socket);
        await cmd('EHLO osint-framework.local', 250);
      }

      const authToken = Buffer.from(`\0${this.cfg.user}\0${this.cfg.pass}`, 'utf8').toString('base64');
      await cmd(`AUTH PLAIN ${authToken}`, 235);
      return { socket, reader, cmd };
    } catch (err) {
      socket.destroy();
      throw err;
    }
  }

  /** Tests SMTP login credentials cleanly (EHLO + AUTH + QUIT) without sending an email. */
  async verifyConnection(): Promise<boolean> {
    if (!this.isConfigured) return false;
    const { socket, cmd } = await this.openAuthenticatedSession();
    try {
      await cmd('QUIT', 221);
      return true;
    } finally {
      socket.destroy();
    }
  }

  async send(msg: EmailMessage): Promise<void> {
    if (!this.isConfigured) {
      throw new Error('SMTP mailer is not configured.');
    }
    const { socket, reader, cmd } = await this.openAuthenticatedSession();
    try {
      const mailFrom = extractAddr(this.cfg.from || this.cfg.user);
      const rcptTo = extractAddr(msg.to);
      await cmd(`MAIL FROM:<${mailFrom}>`, 250);
      await cmd(`RCPT TO:<${rcptTo}>`, 250);
      await cmd('DATA', 354);
      const mime = buildMimePayload(this.cfg.from || this.cfg.user, msg);
      await new Promise<void>((resolve, reject) => {
        socket.write(`${mime}\r\n.\r\n`, 'utf8', (err) => (err ? reject(err) : resolve()));
      });
      const reply = await reader.readReply(this.cfg.timeoutMs ?? 15000);
      if (reply.code !== 250) {
        throw new Error(`SMTP DATA rejected (${reply.code}): ${reply.lines.join(' | ')}`);
      }
      await cmd('QUIT', 221).catch(() => undefined);
    } finally {
      socket.destroy();
    }
  }
}
