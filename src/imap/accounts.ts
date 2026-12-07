import { randomUUID } from "crypto";
import { getDb } from "../db/database.js";
import { encrypt, decrypt } from "./crypto.js";
import type { ImapAccount, AccountGrant } from "../types.js";

interface CreateAccountInput {
  userId: string;
  label: string;
  imapHost: string;
  imapPort: number;
  imapTls: boolean;
  username: string;
  password: string;
  smtpHost?: string;
  smtpPort?: number;
  smtpTls?: boolean;
}

export function createAccount(input: CreateAccountInput): ImapAccount {
  const db = getDb();
  const id = randomUUID();
  const { ciphertext, iv } = encrypt(input.password);
  db.prepare(`
    INSERT INTO imap_accounts (id, user_id, label, imap_host, imap_port, imap_tls, username, password_encrypted, password_iv, smtp_host, smtp_port, smtp_tls)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id, input.userId, input.label, input.imapHost, input.imapPort,
    input.imapTls ? 1 : 0, input.username, ciphertext, iv,
    input.smtpHost || null, input.smtpPort || 587, input.smtpTls !== false ? 1 : 0
  );
  return db.prepare("SELECT * FROM imap_accounts WHERE id = ?").get(id) as ImapAccount;
}

export function getAccountsByUser(userId: string): ImapAccount[] {
  return getDb().prepare("SELECT * FROM imap_accounts WHERE user_id = ? ORDER BY created_at").all(userId) as ImapAccount[];
}

export function getAccount(id: string): ImapAccount | null {
  return (getDb().prepare("SELECT * FROM imap_accounts WHERE id = ?").get(id) as ImapAccount) || null;
}

export function getAccountPassword(account: ImapAccount): string {
  return decrypt(account.password_encrypted, account.password_iv);
}

/**
 * Deletes the account. Agent tokens limited to specific accounts lose this one;
 * tokens left without any account are revoked.
 */
export function deleteAccount(id: string, userId: string): boolean {
  const db = getDb();
  return db.transaction(() => {
    if (!db.prepare("SELECT 1 FROM imap_accounts WHERE id = ? AND user_id = ?").get(id, userId)) return false;
    // Pending authorization codes reference the account (FK) → remove them first
    db.prepare("DELETE FROM oauth_codes WHERE account_id = ?").run(id);
    const remaining = getAccountsByUser(userId).filter((a) => a.id !== id);
    const tokens = db.prepare("SELECT id, account_id, account_ids FROM oauth_tokens WHERE user_id = ? AND revoked = 0")
      .all(userId) as { id: string; account_id: string; account_ids: string | null }[];
    for (const t of tokens) {
      const grant = parseAccountGrant(t.account_ids, t.account_id);
      if (grant === "*") {
        // keep the NOT NULL/primary account_id pointing at an existing account
        if (t.account_id === id) {
          if (remaining.length === 0) db.prepare("UPDATE oauth_tokens SET revoked = 1 WHERE id = ?").run(t.id);
          else db.prepare("UPDATE oauth_tokens SET account_id = ? WHERE id = ?").run(remaining[0].id, t.id);
        }
        continue;
      }
      if (!grant.includes(id)) continue;
      const rest = grant.filter((a) => a !== id);
      if (rest.length === 0) {
        db.prepare("UPDATE oauth_tokens SET revoked = 1 WHERE id = ?").run(t.id);
      } else {
        db.prepare("UPDATE oauth_tokens SET account_id = ?, account_ids = ? WHERE id = ?")
          .run(rest[0], serializeAccountGrant(rest), t.id);
      }
    }
    db.prepare("DELETE FROM imap_accounts WHERE id = ? AND user_id = ?").run(id, userId);
    return true;
  })();
}

// -- Account grants (which IMAP accounts an OAuth token may use) --

export function parseAccountGrant(accountIds: string | null, legacyAccountId: string): AccountGrant {
  if (!accountIds) return [legacyAccountId];
  if (accountIds === "*") return "*";
  try {
    const parsed = JSON.parse(accountIds);
    if (Array.isArray(parsed)) return parsed.map(String);
  } catch {}
  return [legacyAccountId];
}

export function serializeAccountGrant(grant: AccountGrant): string {
  return grant === "*" ? "*" : JSON.stringify(grant);
}

/** Accounts of the user that the grant covers. */
export function getGrantedAccounts(userId: string, grant: AccountGrant): ImapAccount[] {
  const all = getAccountsByUser(userId);
  return grant === "*" ? all : all.filter((a) => grant.includes(a.id));
}

/**
 * Parse a submitted account selection (`all_accounts=1` or one/many `account_ids`)
 * against the user's accounts. Returns the grant or an error message.
 */
export function grantFromForm(body: any, userId: string): { grant: AccountGrant; primary: string } | { error: string } {
  const accounts = getAccountsByUser(userId);
  if (accounts.length === 0) return { error: "No email account configured. Add one on the dashboard first." };
  if (body?.all_accounts === "1") return { grant: "*", primary: accounts[0].id };
  const raw = body?.account_ids;
  const selected = [...new Set((Array.isArray(raw) ? raw : raw ? [raw] : []).map(String))];
  if (selected.length === 0) return { error: "At least one email account must be selected" };
  if (!selected.every((id) => accounts.some((a) => a.id === id))) return { error: "Account does not belong to you" };
  return { grant: selected, primary: selected[0] };
}
