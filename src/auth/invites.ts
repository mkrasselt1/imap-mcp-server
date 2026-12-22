import { randomBytes } from "crypto";
import { getDb } from "../db/database.js";
import { hashToken } from "../oauth/tokenHash.js";
import { createUser } from "./users.js";
import type { User } from "../types.js";

export const INVITE_DAYS = 7;

export interface Invite {
  code_hash: string;
  created_at: string;
  expires_at: string;
}

/** Returns the plain code. It is shown once; only its hash is stored. */
export function createInvite(): string {
  const code = randomBytes(16).toString("base64url");
  const now = Date.now();
  getDb().prepare("INSERT INTO invite_codes (code_hash, created_at, expires_at) VALUES (?, ?, ?)")
    .run(hashToken(code), new Date(now).toISOString(), new Date(now + INVITE_DAYS * 24 * 3600 * 1000).toISOString());
  return code;
}

export function listInvites(): Invite[] {
  return getDb().prepare("SELECT * FROM invite_codes WHERE expires_at > ? ORDER BY created_at ASC")
    .all(new Date().toISOString()) as Invite[];
}

export function revokeInvite(codeHash: string): void {
  getDb().prepare("DELETE FROM invite_codes WHERE code_hash = ?").run(codeHash);
}

/**
 * Consumes the code and creates the user in one transaction. Returns null if the code is
 * unknown, expired or already used. If creating the user fails, the code stays valid.
 */
export function createUserWithInvite(code: string, username: string, password: string): User | null {
  const db = getDb();
  return db.transaction(() => {
    const used = db.prepare("DELETE FROM invite_codes WHERE code_hash = ? AND expires_at > ?")
      .run(hashToken(code), new Date().toISOString());
    return used.changes === 1 ? createUser(username, password) : null;
  })();
}
