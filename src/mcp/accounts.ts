import { getGrantedAccounts } from "../imap/accounts.js";
import type { ImapAccount, TokenContext } from "../types.js";

/**
 * Resolve which IMAP account a tool call should use.
 * `selector` may be an account id, label, or email/login (case-insensitive).
 * Without a selector the token's only account is used; if the token covers
 * several accounts the agent has to choose one.
 */
export function resolveAccount(ctx: TokenContext, selector?: string): ImapAccount {
  const accounts = getGrantedAccounts(ctx.userId, ctx.accounts);
  if (accounts.length === 0) {
    throw new Error("No email account available for this connection. Add or re-authorize an account in the web dashboard.");
  }

  if (!selector) {
    if (accounts.length === 1) return accounts[0];
    throw new Error(
      `This connection has access to ${accounts.length} email accounts — pass 'account' to choose one: ` +
      accounts.map((a) => `"${a.label}" (${a.username})`).join(", ") +
      ". If this tool offers no 'account' parameter, your client is using an outdated tool list — " +
      "disconnect and reconnect the connector (or start a new chat) to load the current tools."
    );
  }

  const s = selector.trim().toLowerCase();
  const byId = accounts.find((a) => a.id === selector.trim());
  if (byId) return byId;
  const matches = accounts.filter((a) => a.label.toLowerCase() === s || a.username.toLowerCase() === s);
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) {
    throw new Error(`Account '${selector}' is ambiguous — use the account id from list_accounts.`);
  }
  throw new Error(
    `Unknown account '${selector}'. Available: ` + accounts.map((a) => `"${a.label}" (${a.username})`).join(", ")
  );
}

export function listGrantedAccounts(ctx: TokenContext) {
  return getGrantedAccounts(ctx.userId, ctx.accounts).map((a) => ({
    id: a.id,
    label: a.label,
    email: a.username,
    canSend: !!a.smtp_host,
  }));
}
