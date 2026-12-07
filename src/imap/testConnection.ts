import { ImapFlow } from "imapflow";
import nodemailer from "nodemailer";

export interface ConnectionSettings {
  imapHost: string;
  imapPort: number;
  imapTls: boolean;
  username: string;
  password: string;
  smtpHost?: string;
  smtpPort?: number;
  smtpTls?: boolean;
}

export interface CheckResult {
  ok: boolean;
  message: string;
}

export interface ConnectionTestResult {
  imap: CheckResult;
  smtp: CheckResult | null; // null = no SMTP configured
}

const TIMEOUT_MS = 15_000;

function describeError(e: any): string {
  // imapflow puts the server's answer in responseText / authenticationFailed
  if (e?.authenticationFailed) return "Login failed — check username/password (Gmail/Outlook need an app password)";
  if (e?.code === "EAUTH") return "Login failed — check username/password (Gmail/Outlook need an app password)";
  if (e?.code === "ENOTFOUND") return `Host not found (${e.hostname ?? "DNS lookup failed"})`;
  if (e?.code === "ECONNREFUSED") return "Connection refused — wrong host or port?";
  if (e?.code === "ETIMEDOUT" || e?.code === "ETIMEOUT" || e?.code === "CONNECT_TIMEOUT") return "Connection timed out — wrong host/port or blocked by a firewall?";
  if (typeof e?.code === "string" && /CERT|SSL|TLS/i.test(e.code)) return `TLS problem: ${e.message}`;
  const text = e?.responseText || e?.response || e?.message || String(e);
  return String(text).slice(0, 300);
}

export async function testImap(s: ConnectionSettings): Promise<CheckResult> {
  const client = new ImapFlow({
    host: s.imapHost,
    port: s.imapPort,
    secure: s.imapTls,
    auth: { user: s.username, pass: s.password },
    logger: false,
    connectionTimeout: TIMEOUT_MS,
    greetingTimeout: TIMEOUT_MS,
    socketTimeout: TIMEOUT_MS,
  } as any);
  // Avoid unhandled 'error' events crashing the process
  client.on("error", () => {});
  try {
    await client.connect();
    const mailboxes = await client.list();
    return { ok: true, message: `Login OK — ${mailboxes.length} folder(s) found` };
  } catch (e) {
    return { ok: false, message: describeError(e) };
  } finally {
    try { await client.logout(); } catch { client.close(); }
  }
}

export async function testSmtp(s: ConnectionSettings): Promise<CheckResult | null> {
  if (!s.smtpHost) return null;
  const port = s.smtpPort || 587;
  const transport = nodemailer.createTransport({
    host: s.smtpHost,
    port,
    // same logic as send_mail: implicit TLS on 465, STARTTLS otherwise
    secure: s.smtpTls !== false && port === 465,
    auth: { user: s.username, pass: s.password },
    tls: { rejectUnauthorized: true },
    connectionTimeout: TIMEOUT_MS,
    greetingTimeout: TIMEOUT_MS,
    socketTimeout: TIMEOUT_MS,
  });
  try {
    await transport.verify();
    return { ok: true, message: "Login OK — ready to send" };
  } catch (e) {
    return { ok: false, message: describeError(e) };
  } finally {
    transport.close();
  }
}

export async function testConnection(s: ConnectionSettings): Promise<ConnectionTestResult> {
  const [imap, smtp] = await Promise.all([testImap(s), testSmtp(s)]);
  return { imap, smtp };
}
