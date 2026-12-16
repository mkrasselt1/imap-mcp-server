import { getImapClient } from "../../imap/client.js";
import { checkPermission } from "../permissions.js";
import { resolveAccount } from "../accounts.js";
import type { TokenContext } from "../../types.js";

/** Normalize a custom flag/keyword: trim, cap length, reject control chars and IMAP-reserved characters. */
function normalizeFlag(raw: string): string {
  const f = raw.trim();
  if (!f) throw new Error("Empty flag");
  if (f.length > 64) throw new Error(`Flag too long: ${f.slice(0, 20)}...`);
  // Keywords must not contain whitespace, (){%*"\] or control chars (RFC 3501 atom/flag syntax).
  if (/[\s(){%*"\\\]\x00-\x1f]/.test(f)) throw new Error(`Invalid characters in flag: ${f}`);
  return f;
}

export async function flagMessage(ctx: TokenContext, args: {
  account?: string; folder?: string; uid: number;
  seen?: boolean; flagged?: boolean; deleted?: boolean; answered?: boolean;
  addFlags?: string[]; removeFlags?: string[];
}) {
  checkPermission(ctx.scopes, "mail:modify");
  const client = await getImapClient(resolveAccount(ctx, args.account).id);
  const folder = args.folder || "INBOX";

  const lock = await client.getMailboxLock(folder);
  try {
    const addFlags: string[] = [];
    const removeFlags: string[] = [];

    if (args.seen === true) addFlags.push("\\Seen");
    if (args.seen === false) removeFlags.push("\\Seen");
    if (args.flagged === true) addFlags.push("\\Flagged");
    if (args.flagged === false) removeFlags.push("\\Flagged");
    if (args.deleted === true) addFlags.push("\\Deleted");
    if (args.deleted === false) removeFlags.push("\\Deleted");
    if (args.answered === true) addFlags.push("\\Answered");
    if (args.answered === false) removeFlags.push("\\Answered");

    // Arbitrary custom flags/keywords (e.g. "$Label1", "Important")
    for (const f of args.addFlags || []) addFlags.push(normalizeFlag(f));
    for (const f of args.removeFlags || []) removeFlags.push(normalizeFlag(f));

    if (addFlags.length === 0 && removeFlags.length === 0) {
      throw new Error("No flags to change. Set seen/flagged/deleted/answered, or addFlags/removeFlags.");
    }

    if (addFlags.length > 0) {
      await client.messageFlagsAdd(String(args.uid), addFlags, { uid: true });
    }
    if (removeFlags.length > 0) {
      await client.messageFlagsRemove(String(args.uid), removeFlags, { uid: true });
    }

    return { success: true, added: addFlags, removed: removeFlags };
  } finally {
    lock.release();
  }
}
