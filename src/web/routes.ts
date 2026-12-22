import { Router } from "express";
import type { Request, Response, NextFunction } from "express";
import {
  verifyUser, getUserById, createUser, changePassword, validateNewUser,
  listUsers, deleteUser, setAdmin, countAdmins,
} from "../auth/users.js";
import {
  createInvite, listInvites, revokeInvite, createUserWithInvite, INVITE_DAYS,
} from "../auth/invites.js";
import { destroyUserSessions } from "../auth/sessionStore.js";
import {
  getAccountsByUser, getAccount, getAccountPassword, createAccount, deleteAccount,
  parseAccountGrant, serializeAccountGrant, grantFromForm,
} from "../imap/accounts.js";
import { testConnection, type ConnectionTestResult } from "../imap/testConnection.js";
import { accountCheckboxes } from "../oauth/authorize.js";
import { SCOPES } from "../types.js";
import { closeConnection } from "../imap/client.js";
import { getDb } from "../db/database.js";
import { config } from "../config.js";
import { layout } from "./views/layout.js";
import { escapeHtml } from "./views/escapeHtml.js";
import { csrfField, verifyCsrf } from "./csrf.js";
import { rateLimit } from "./rateLimit.js";

const router = Router();

// No caching of any page that may contain personal data or CSRF tokens
router.use((_req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});

// Brute-force protection: per IP, and per IP+username
const loginLimiterIp = rateLimit({ windowMs: 15 * 60 * 1000, max: 50, message: "Too many login attempts. Try again later." });
const loginLimiterUser = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  key: (req) => `${req.ip}|${String(req.body?.username || "").toLowerCase()}`,
  message: "Too many login attempts for this user. Try again in 15 minutes.",
});
const signupLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 10, message: "Too many sign-ups from this address." });

/** Prevent session fixation: new session ID on every privilege change. */
function loginAs(req: Request, userId: string, done: (err?: any) => void) {
  const returnTo = req.session.returnTo;
  req.session.regenerate((err) => {
    if (err) return done(err);
    req.session.userId = userId;
    req.session.returnTo = returnTo;
    req.session.save(done);
  });
}

function safeReturnTo(returnTo: string | undefined): string {
  // Only same-site relative paths (no //host, no /\host)
  return returnTo && /^\/(?![\/\\])/.test(returnTo) ? returnTo : "/dashboard";
}

function str(v: unknown, max: number): string {
  return typeof v === "string" ? v.trim().slice(0, max) : "";
}

const HOST_RE = /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$|^\[?[0-9a-fA-F:.]+\]?$/;

// -- Login --
router.get("/login", (req, res) => {
  const error = req.query.error as string | undefined;
  res.send(layout("Login", `
    <div class="card">
      <h2>Login</h2>
      ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
      <form method="POST" action="/login">
        ${csrfField(req)}
        <label>Username</label>
        <input type="text" name="username" required autofocus autocomplete="username">
        <label>Password</label>
        <input type="password" name="password" required autocomplete="current-password">
        <button type="submit">Login</button>
      </form>
      <p style="margin-top:12px" class="small">${config.allowSignup ? "No account?" : "Have an invite code?"} <a href="/signup">Create account</a></p>
    </div>
  `));
});

router.post("/login", loginLimiterIp, loginLimiterUser, verifyCsrf, (req, res, next) => {
  const user = verifyUser(req.body.username, req.body.password);
  if (!user) {
    return res.redirect("/login?error=Invalid+credentials");
  }
  loginAs(req, user.id, (err) => {
    if (err) return next(err);
    const returnTo = req.session.returnTo;
    delete req.session.returnTo;
    res.redirect(safeReturnTo(returnTo));
  });
});

// -- Signup (open if ALLOW_SIGNUP is set, otherwise with an invite code) --
router.get("/signup", (req, res) => {
  const error = req.query.error as string | undefined;
  const code = str(req.query.code, 64);
  res.send(layout("Create Account", `
    <div class="card">
      <h2>Create Account</h2>
      ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
      <form method="POST" action="/signup">
        ${csrfField(req)}
        ${config.allowSignup ? "" : `<label>Invite Code</label>
        <input type="text" name="invite" required maxlength="64" autocomplete="off" value="${escapeHtml(code)}">`}
        <label>Username</label>
        <input type="text" name="username" required autofocus autocomplete="username" minlength="3" maxlength="64">
        <label>Password</label>
        <input type="password" name="password" required autocomplete="new-password" minlength="8" maxlength="128">
        <button type="submit">Create Account</button>
      </form>
    </div>
  `));
});

router.post("/signup", signupLimiter, verifyCsrf, (req, res, next) => {
  const { username, password } = req.body;
  const invite = str(req.body.invite, 64);
  const back = (msg: string) => res.redirect(
    "/signup?error=" + encodeURIComponent(msg) + (invite ? "&code=" + encodeURIComponent(invite) : ""),
  );
  const invalid = validateNewUser(username, password);
  if (invalid) return back(invalid);

  let user;
  try {
    user = config.allowSignup
      ? createUser(username, password)
      : createUserWithInvite(invite, username, password);
  } catch (e: any) {
    if (e.message?.includes("UNIQUE")) return back("Username already taken");
    return next(e);
  }
  if (!user) return back("Invite code is invalid or expired");
  loginAs(req, user.id, (err) => (err ? next(err) : res.redirect("/dashboard")));
});

// -- Logout (POST: a link/image on another site cannot log you out) --
router.post("/logout", verifyCsrf, (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});
router.get("/logout", (req, res) => {
  if (!req.session.userId) return res.redirect("/login");
  res.send(layout("Logout", `
    <div class="card"><h2>Logout</h2>
      <form method="POST" action="/logout">${csrfField(req)}<button type="submit">Log out</button></form>
    </div>`, undefined));
});

// -- Dashboard --
router.get("/dashboard", requireLogin, (req, res) => {
  const user = getUserById(req.session.userId!)!;
  const accounts = getAccountsByUser(user.id);
  const csrf = csrfField(req);
  const flash = req.session.flash ?? ""; // pre-rendered, escaped HTML from our own handlers
  delete req.session.flash;

  const tokens = getDb().prepare(`
    SELECT t.id, t.scopes, t.access_token_expires_at, t.refresh_token_expires_at, t.client_id,
           t.account_id, t.account_ids, c.client_name
    FROM oauth_tokens t
    LEFT JOIN oauth_clients c ON c.client_id = t.client_id
    WHERE t.user_id = ? AND t.revoked = 0
      AND COALESCE(t.refresh_token_expires_at, t.access_token_expires_at) > ?
    ORDER BY t.access_token_expires_at DESC
  `).all(user.id, new Date().toISOString()) as any[];

  const accountRows = accounts.map(a => `
    <tr>
      <td><strong>${escapeHtml(a.label)}</strong></td>
      <td>${escapeHtml(a.username)}</td>
      <td>${escapeHtml(a.imap_host)}:${a.imap_port}</td>
      <td style="white-space:nowrap;">
        <form method="POST" action="/accounts/${encodeURIComponent(a.id)}/test" style="display:inline;">
          ${csrf}
          <button style="margin:0;padding:4px 12px;font-size:12px;background:#475569;">Test</button>
        </form>
        <form method="POST" action="/accounts/${encodeURIComponent(a.id)}/delete" style="display:inline;">
          ${csrf}
          <button class="btn-danger" style="margin:0;padding:4px 12px;font-size:12px;">Delete</button>
        </form>
      </td>
    </tr>
  `).join("");

  const tokenRows = tokens.map(t => `
    <tr>
      <td>${escapeHtml(t.client_name || t.client_id.slice(0, 8) + "…")}</td>
      <td>${escapeHtml(grantText(parseAccountGrant(t.account_ids, t.account_id), accounts))}</td>
      <td class="small">${escapeHtml(t.scopes)}</td>
      <td class="small">${escapeHtml(t.refresh_token_expires_at || t.access_token_expires_at)}</td>
      <td style="white-space:nowrap;">
        <a href="/tokens/${encodeURIComponent(t.id)}/edit" class="btn" style="margin:0;padding:4px 12px;font-size:12px;">Edit</a>
        <form method="POST" action="/tokens/${encodeURIComponent(t.id)}/revoke" style="display:inline;">
          ${csrf}
          <button class="btn-danger" style="margin:0;padding:4px 12px;font-size:12px;">Revoke</button>
        </form>
      </td>
    </tr>
  `).join("");

  res.send(layout("Dashboard", `
    <div class="card">
      <h2>Email Accounts</h2>
      ${flash}
      ${accounts.length > 0 ? `
        <table>
          <tr><th>Label</th><th>Username</th><th>Server</th><th></th></tr>
          ${accountRows}
        </table>
      ` : `<p>No email accounts configured yet.</p>`}
      <a href="/accounts/add" class="btn">Add Email Account</a>
      <p class="small" style="margin-top:12px">You can store several email accounts. When connecting an agent you choose which of them it may use — and can change that later via <em>Edit</em>.</p>
    </div>

    <div class="card">
      <h2>Connected Agents</h2>
      ${tokens.length > 0 ? `
        <table>
          <tr><th>Client</th><th>Accounts</th><th>Scopes</th><th>Valid until</th><th></th></tr>
          ${tokenRows}
        </table>
      ` : `<p>No active agent connections.</p>`}
    </div>

    <div class="card">
      <a href="/change-password" class="btn">Change Password</a>
      ${user.is_admin ? `<a href="/admin/users" class="btn" style="margin-left:8px;">Manage Users</a>` : ""}
    </div>
  `, user.username, csrf, !!user.is_admin));
});

// -- Add Account --
type AccountForm = Record<string, string>;

const ACCOUNT_FORM_DEFAULTS: AccountForm = {
  label: "", imap_host: "", imap_port: "993", imap_tls: "1",
  username: "", password: "", smtp_host: "", smtp_port: "587", smtp_tls: "1",
};

function renderAccountForm(req: Request, v: AccountForm, notice = ""): string {
  const val = (k: string) => escapeHtml(v[k] ?? "");
  const sel = (k: string, opt: string) => ((v[k] ?? "1") === opt ? " selected" : "");
  return `
    <div class="card">
      <h2>Add Email Account</h2>
      ${notice}
      <form method="POST" action="/accounts/add">
        ${csrfField(req)}
        <label>Label (e.g. "Work Gmail")</label>
        <input type="text" name="label" maxlength="100" value="${val("label")}">

        <h3 style="margin-top:20px;">IMAP Settings (Incoming)</h3>
        <label>IMAP Host</label>
        <input type="text" name="imap_host" placeholder="imap.gmail.com" required maxlength="253" value="${val("imap_host")}">
        <label>IMAP Port</label>
        <input type="number" name="imap_port" required min="1" max="65535" value="${val("imap_port")}">
        <label>Use TLS</label>
        <select name="imap_tls"><option value="1"${sel("imap_tls", "1")}>Yes</option><option value="0"${sel("imap_tls", "0")}>No (insecure)</option></select>

        <h3 style="margin-top:20px;">Login Credentials</h3>
        <label>Username / Email</label>
        <input type="text" name="username" required maxlength="320" autocomplete="off" value="${val("username")}">
        <label>Password / App Password</label>
        <input type="password" name="password" required maxlength="1024" autocomplete="new-password" value="${val("password")}">

        <h3 style="margin-top:20px;">SMTP Settings (Outgoing, optional)</h3>
        <label>SMTP Host</label>
        <input type="text" name="smtp_host" placeholder="smtp.gmail.com" maxlength="253" value="${val("smtp_host")}">
        <label>SMTP Port</label>
        <input type="number" name="smtp_port" min="1" max="65535" value="${val("smtp_port")}">
        <label>Use TLS</label>
        <select name="smtp_tls"><option value="1"${sel("smtp_tls", "1")}>Yes</option><option value="0"${sel("smtp_tls", "0")}>No (insecure)</option></select>

        <button type="submit" name="action" value="test" style="background:#475569;">Test Connection</button>
        <button type="submit" name="action" value="save">Save Account</button>
      </form>
    </div>`;
}

function renderTestResult(label: string, r: ConnectionTestResult): string {
  const line = (name: string, c: { ok: boolean; message: string } | null) => c === null
    ? `<div class="small">${name}: not configured</div>`
    : `<div>${c.ok ? "✅" : "❌"} <strong>${name}:</strong> ${escapeHtml(c.message)}</div>`;
  const allOk = r.imap.ok && (r.smtp === null || r.smtp.ok);
  return `<div class="${allOk ? "success" : "error"}">
    <div style="margin-bottom:4px;"><strong>Connection test${label ? ` — ${escapeHtml(label)}` : ""}</strong></div>
    ${line("IMAP", r.imap)}
    ${line("SMTP", r.smtp)}
  </div>`;
}

function grantText(grant: ReturnType<typeof parseAccountGrant>, accounts: { id: string; label: string }[]): string {
  if (grant === "*") return "All accounts";
  const labels = new Map(accounts.map((a) => [a.id, a.label]));
  return grant.map((id) => labels.get(id) ?? "(deleted)").join(", ");
}

const testLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, message: "Too many connection tests. Try again later." });

router.get("/accounts/add", requireLogin, (req, res) => {
  const user = getUserById(req.session.userId!)!;
  const error = req.query.error as string | undefined;
  const notice = error ? `<div class="error">${escapeHtml(error)}</div>` : "";
  res.send(layout("Add Email Account", renderAccountForm(req, ACCOUNT_FORM_DEFAULTS, notice), user.username, csrfField(req), !!user.is_admin));
});

router.post("/accounts/add", requireLogin, verifyCsrf, async (req, res, next) => {
  try {
    const user = getUserById(req.session.userId!)!;
    const testOnly = req.body.action === "test";
    const form: AccountForm = { ...ACCOUNT_FORM_DEFAULTS };
    for (const k of Object.keys(ACCOUNT_FORM_DEFAULTS)) {
      if (k !== "password") form[k] = str(req.body[k], k === "username" ? 320 : 253);
    }
    form.label = form.label.slice(0, 100);
    form.password = typeof req.body.password === "string" ? req.body.password.slice(0, 1024) : "";
    const show = (notice: string, status = 400) => res.status(status).send(
      layout("Add Email Account", renderAccountForm(req, form, notice), user.username, csrfField(req), !!user.is_admin),
    );
    const fail = (msg: string) => show(`<div class="error">${escapeHtml(msg)}</div>`);

    const imapPort = parseInt(form.imap_port, 10);
    const smtpPort = form.smtp_port ? parseInt(form.smtp_port, 10) : undefined;

    if (!form.username || !form.password) return fail("Username and password are required");
    if (!testOnly && !form.label) return fail("Label is required");
    if (!HOST_RE.test(form.imap_host)) return fail("Invalid IMAP host");
    if (form.smtp_host && !HOST_RE.test(form.smtp_host)) return fail("Invalid SMTP host");
    if (isNaN(imapPort) || imapPort < 1 || imapPort > 65535) return fail("Invalid IMAP port (must be 1-65535)");
    if (smtpPort !== undefined && (isNaN(smtpPort) || smtpPort < 1 || smtpPort > 65535)) {
      return fail("Invalid SMTP port (must be 1-65535)");
    }

    const settings = {
      imapHost: form.imap_host,
      imapPort,
      imapTls: form.imap_tls === "1",
      username: form.username,
      password: form.password,
      smtpHost: form.smtp_host || undefined,
      smtpPort,
      smtpTls: form.smtp_tls === "1",
    };

    if (testOnly) {
      // rate-limited: the test makes outbound connections to user-chosen hosts
      return testLimiter(req, res, async () => {
        try {
          show(renderTestResult("", await testConnection(settings)), 200);
        } catch (e) { next(e); }
      });
    }

    if (getAccountsByUser(user.id).length >= 20) return fail("Maximum of 20 accounts reached");
    createAccount({ userId: user.id, label: form.label, ...settings });
    res.redirect("/dashboard");
  } catch (e) {
    next(e);
  }
});

// -- Test a saved account --
router.post("/accounts/:id/test", requireLogin, testLimiter, verifyCsrf, async (req, res, next) => {
  try {
    const account = getAccount(String(req.params.id));
    if (!account || account.user_id !== req.session.userId) return res.redirect("/dashboard");
    const result = await testConnection({
      imapHost: account.imap_host,
      imapPort: account.imap_port,
      imapTls: account.imap_tls === 1,
      username: account.username,
      password: getAccountPassword(account),
      smtpHost: account.smtp_host || undefined,
      smtpPort: account.smtp_port,
      smtpTls: account.smtp_tls === 1,
    });
    req.session.flash = renderTestResult(account.label, result);
    res.redirect("/dashboard");
  } catch (e) {
    next(e);
  }
});

router.post("/accounts/:id/delete", requireLogin, verifyCsrf, (req, res, next) => {
  try {
    if (deleteAccount(String(req.params.id), req.session.userId!)) {
      void closeConnection(String(req.params.id)).catch(() => {});
    }
    res.redirect("/dashboard");
  } catch (e) {
    next(e);
  }
});

// -- Revoke Token --
router.post("/tokens/:id/revoke", requireLogin, verifyCsrf, (req, res) => {
  getDb().prepare("UPDATE oauth_tokens SET revoked = 1 WHERE id = ? AND user_id = ?")
    .run(req.params.id, req.session.userId!);
  res.redirect("/dashboard");
});

// -- Edit agent permissions (scopes + accounts) --
function getOwnToken(id: string, userId: string) {
  return getDb().prepare(`
    SELECT t.*, c.client_name FROM oauth_tokens t
    LEFT JOIN oauth_clients c ON c.client_id = t.client_id
    WHERE t.id = ? AND t.user_id = ? AND t.revoked = 0
  `).get(id, userId) as (import("../types.js").OAuthToken & { client_name: string | null }) | undefined;
}

router.get("/tokens/:id/edit", requireLogin, (req, res) => {
  const user = getUserById(req.session.userId!)!;
  const token = getOwnToken(String(req.params.id), user.id);
  if (!token) return res.redirect("/dashboard");
  const accounts = getAccountsByUser(user.id);
  const grant = parseAccountGrant(token.account_ids, token.account_id);
  const scopes = token.scopes.split(" ");
  const error = req.query.error as string | undefined;

  const scopeBoxes = (Object.keys(SCOPES) as (keyof typeof SCOPES)[]).map((s) =>
    `<label style="display:block;margin:8px 0;font-weight:normal;"><input type="checkbox" name="scope_${s}" value="1"${scopes.includes(s) ? " checked" : ""}> <strong>${s}</strong> — ${SCOPES[s]}</label>`,
  ).join("\n");

  res.send(layout("Edit Agent Permissions", `
    <div class="card">
      <h2>Edit Agent Permissions</h2>
      <p><strong>${escapeHtml(token.client_name || token.client_id)}</strong></p>
      ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
      <form method="POST" action="/tokens/${encodeURIComponent(token.id)}/edit">
        ${csrfField(req)}
        <h3 style="margin-top:16px;">Email Accounts</h3>
        ${accountCheckboxes(accounts, grant === "*" ? { mode: "all" } : { mode: "list", ids: grant })}
        <h3 style="margin-top:16px;">Permissions</h3>
        ${scopeBoxes}
        <p class="small" style="margin-top:12px;">Changes apply immediately, also to the agent's current session. Granting permissions it did not ask for is possible, but the agent may not know about them.</p>
        <button type="submit">Save</button>
        <a href="/dashboard" class="btn" style="background:#6b7280;margin-left:8px;">Cancel</a>
      </form>
    </div>
  `, user.username, csrfField(req), !!user.is_admin));
});

router.post("/tokens/:id/edit", requireLogin, verifyCsrf, (req, res) => {
  const userId = req.session.userId!;
  const id = String(req.params.id);
  const token = getOwnToken(id, userId);
  if (!token) return res.redirect("/dashboard");
  const back = (msg: string) => res.redirect(`/tokens/${encodeURIComponent(id)}/edit?error=${encodeURIComponent(msg)}`);

  const scopes = Object.keys(SCOPES).filter((s) => req.body[`scope_${s}`]);
  if (scopes.length === 0) return back("At least one permission must be granted (or revoke the agent instead)");
  const g = grantFromForm(req.body, userId);
  if ("error" in g) return back(g.error);

  // Also update the client's other live tokens (an un-rotated refresh token would otherwise restore the old rights)
  getDb().prepare(`
    UPDATE oauth_tokens SET scopes = ?, account_id = ?, account_ids = ?
    WHERE user_id = ? AND client_id = ? AND revoked = 0
  `).run(scopes.join(" "), g.primary, serializeAccountGrant(g.grant), userId, token.client_id);
  req.session.flash = `<div class="success">Permissions of ${escapeHtml(token.client_name || "agent")} updated.</div>`;
  res.redirect("/dashboard");
});

// -- Admin: user management --
router.get("/admin/users", requireAdmin, (req, res) => {
  const me = getUserById(req.session.userId!)!;
  const csrf = csrfField(req);
  const error = req.query.error as string | undefined;
  const success = req.query.success as string | undefined;
  const users = listUsers();
  const flash = req.session.flash ?? "";
  delete req.session.flash;
  const inviteRows = listInvites().map((i) => `
    <tr>
      <td class="small">${escapeHtml(i.created_at)}</td>
      <td class="small">${escapeHtml(i.expires_at)}</td>
      <td>
        <form method="POST" action="/admin/invites/revoke">
          ${csrf}<input type="hidden" name="code_hash" value="${escapeHtml(i.code_hash)}">
          <button class="btn-danger" style="margin:0;padding:4px 10px;font-size:12px;">Revoke</button>
        </form>
      </td>
    </tr>`).join("");

  const rows = users.map((u) => {
    const isMe = u.id === me.id;
    const uid = encodeURIComponent(u.id);
    return `
    <tr>
      <td><strong>${escapeHtml(u.username)}</strong>${isMe ? ` <span class="small">(you)</span>` : ""}</td>
      <td>${u.is_admin ? "Admin" : "User"}</td>
      <td>${u.account_count}</td>
      <td class="small">${escapeHtml(u.created_at || "")}</td>
      <td style="white-space:nowrap;">${isMe ? "" : `
        <form method="POST" action="/admin/users/${uid}/admin" style="display:inline;">
          ${csrf}<input type="hidden" name="is_admin" value="${u.is_admin ? "0" : "1"}">
          <button style="margin:0;padding:4px 10px;font-size:12px;background:#475569;">${u.is_admin ? "Revoke admin" : "Make admin"}</button>
        </form>
        <form method="POST" action="/admin/users/${uid}/delete" style="display:inline;">
          ${csrf}<button class="btn-danger" style="margin:0;padding:4px 10px;font-size:12px;">Delete</button>
        </form>`}
      </td>
    </tr>`;
  }).join("");

  res.send(layout("Manage Users", `
    <div class="card">
      <h2>Users</h2>
      ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
      ${success ? `<div class="success">${escapeHtml(success)}</div>` : ""}
      <p class="small" style="margin-bottom:12px;">Open self-registration is <strong>${config.allowSignup ? "enabled" : "disabled"}</strong> (env <code>ALLOW_SIGNUP</code>). Deleting a user removes their email accounts and agent connections.</p>
      <table>
        <tr><th>Username</th><th>Role</th><th>Email accts</th><th>Created</th><th></th></tr>
        ${rows}
      </table>
    </div>

    <div class="card">
      <h2>Invite Codes</h2>
      ${flash}
      <p class="small">Each code creates one regular account and expires after ${INVITE_DAYS} days.</p>
      ${inviteRows ? `<table><tr><th>Created</th><th>Expires</th><th></th></tr>${inviteRows}</table>` : ""}
      <form method="POST" action="/admin/invites">
        ${csrf}
        <button type="submit">Create Invite Code</button>
      </form>
    </div>

    <div class="card">
      <h2>Create User</h2>
      <form method="POST" action="/admin/users">
        ${csrf}
        <label>Username</label>
        <input type="text" name="username" required minlength="3" maxlength="64" autocomplete="off">
        <label>Initial Password</label>
        <input type="password" name="password" required minlength="8" maxlength="128" autocomplete="new-password">
        <label style="font-weight:normal;"><input type="checkbox" name="is_admin" value="1"> Administrator</label>
        <button type="submit">Create User</button>
      </form>
    </div>

    <div class="card">
      <h2>Reset Password</h2>
      <form method="POST" action="/admin/users/reset-password">
        ${csrf}
        <label>User</label>
        <select name="user_id">${users.map((u) => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.username)}</option>`).join("")}</select>
        <label>New Password</label>
        <input type="password" name="password" required minlength="8" maxlength="128" autocomplete="new-password">
        <button type="submit">Set Password</button>
      </form>
    </div>
  `, me.username, csrf, true));
});

router.post("/admin/invites", requireAdmin, verifyCsrf, (req, res) => {
  const code = createInvite();
  const link = `${config.baseUrl}/signup?code=${code}`;
  req.session.flash = `<div class="success" style="word-break:break-all;">Invite code (shown only once): <strong>${escapeHtml(code)}</strong><br>${escapeHtml(link)}</div>`;
  res.redirect("/admin/users");
});

router.post("/admin/invites/revoke", requireAdmin, verifyCsrf, (req, res) => {
  revokeInvite(str(req.body.code_hash, 64));
  res.redirect("/admin/users");
});

router.post("/admin/users", requireAdmin, verifyCsrf, (req, res, next) => {
  const { username, password } = req.body;
  const invalid = validateNewUser(username, password);
  if (invalid) return res.redirect("/admin/users?error=" + encodeURIComponent(invalid));
  try {
    createUser(username, password, req.body.is_admin === "1");
  } catch (e: any) {
    if (e.message?.includes("UNIQUE")) return res.redirect("/admin/users?error=Username+already+taken");
    return next(e);
  }
  res.redirect("/admin/users?success=" + encodeURIComponent(`User '${username}' created`));
});

router.post("/admin/users/reset-password", requireAdmin, verifyCsrf, (req, res) => {
  const target = typeof req.body.user_id === "string" ? getUserById(req.body.user_id) : null;
  if (!target) return res.redirect("/admin/users?error=User+not+found");
  const pw = req.body.password;
  if (typeof pw !== "string" || pw.length < 8 || pw.length > 128) {
    return res.redirect("/admin/users?error=Password+must+be+8-128+characters");
  }
  changePassword(target.id, pw);
  destroyUserSessions(target.id, req.sessionID); // log the user out everywhere (keeps the admin's own session)
  res.redirect("/admin/users?success=" + encodeURIComponent(`Password for '${target.username}' updated`));
});

router.post("/admin/users/:id/admin", requireAdmin, verifyCsrf, (req, res) => {
  const target = getUserById(String(req.params.id));
  if (!target) return res.redirect("/admin/users?error=User+not+found");
  if (target.id === req.session.userId) return res.redirect("/admin/users?error=You+cannot+change+your+own+role");
  const makeAdmin = req.body.is_admin === "1";
  if (!makeAdmin && target.is_admin && countAdmins() <= 1) {
    return res.redirect("/admin/users?error=At+least+one+admin+is+required");
  }
  setAdmin(target.id, makeAdmin);
  res.redirect("/admin/users");
});

router.post("/admin/users/:id/delete", requireAdmin, verifyCsrf, (req, res) => {
  const target = getUserById(String(req.params.id));
  if (!target) return res.redirect("/admin/users?error=User+not+found");
  if (target.id === req.session.userId) return res.redirect("/admin/users?error=You+cannot+delete+yourself");
  const accountIds = getAccountsByUser(target.id).map((a) => a.id);
  destroyUserSessions(target.id);
  deleteUser(target.id);
  for (const id of accountIds) void closeConnection(id).catch(() => {});
  res.redirect("/admin/users?success=" + encodeURIComponent(`User '${target.username}' deleted`));
});

// -- Change Password --
router.get("/change-password", requireLogin, (req, res) => {
  const error = req.query.error as string | undefined;
  const success = req.query.success as string | undefined;
  const user = getUserById(req.session.userId!)!;
  res.send(layout("Change Password", `
    <div class="card">
      <h2>Change Password</h2>
      ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
      ${success ? `<div class="success">${escapeHtml(success)}</div>` : ""}
      <form method="POST" action="/change-password">
        ${csrfField(req)}
        <label>Current Password</label>
        <input type="password" name="current_password" required autocomplete="current-password">
        <label>New Password</label>
        <input type="password" name="new_password" required minlength="8" maxlength="128" autocomplete="new-password">
        <label>Confirm New Password</label>
        <input type="password" name="confirm_password" required minlength="8" maxlength="128" autocomplete="new-password">
        <button type="submit">Change Password</button>
      </form>
    </div>
  `, user.username, csrfField(req), !!user.is_admin));
});

router.post("/change-password", requireLogin, loginLimiterIp, verifyCsrf, (req, res) => {
  const { current_password, new_password, confirm_password } = req.body;
  const user = getUserById(req.session.userId!)!;

  if (!verifyUser(user.username, current_password)) {
    return res.redirect("/change-password?error=Current+password+is+incorrect");
  }
  if (typeof new_password !== "string" || new_password.length < 8 || new_password.length > 128) {
    return res.redirect("/change-password?error=New+password+must+be+8-128+characters");
  }
  if (new_password !== confirm_password) {
    return res.redirect("/change-password?error=Passwords+do+not+match");
  }

  changePassword(user.id, new_password);
  destroyUserSessions(user.id, req.sessionID); // log out other browsers
  res.redirect("/change-password?success=Password+changed+successfully");
});

// -- Home redirect --
router.get("/", (req, res) => {
  res.redirect(req.session.userId ? "/dashboard" : "/login");
});

function requireLogin(req: Request, res: Response, next: NextFunction) {
  if (!req.session.userId || !getUserById(req.session.userId)) {
    if (req.method === "GET") req.session.returnTo = req.originalUrl;
    return res.redirect("/login");
  }
  next();
}

function requireAdmin(req: Request, res: Response, next: NextFunction) {
  requireLogin(req, res, () => {
    if (!getUserById(req.session.userId!)?.is_admin) return res.status(403).send("Admins only");
    next();
  });
}

export default router;
