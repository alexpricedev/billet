import { randomInt, randomUUID } from "node:crypto";
import type { SQL } from "bun";
import { computeHMAC, generateSecureToken } from "../utils/crypto";
import { guardPool } from "../utils/sql-guard";
import { db } from "./database";
import { createAuthenticatedSession, deleteSession } from "./sessions";
import type { RequestingBrowser } from "./sign-in-browser";

// The platform operator flag. A separate axis from organization_members.org_role
// — see OrgRole in organizations.ts, and the note there on why they never merge.
export type PlatformRole = "user" | "admin";

export const PLATFORM_ROLES: readonly PlatformRole[] = ["user", "admin"];

export const isPlatformRole = (
  value: string | undefined,
): value is PlatformRole => PLATFORM_ROLES.includes(value as PlatformRole);

export interface User {
  id: string;
  email: string;
  role: PlatformRole;
  created_at: Date;
  // Null until the address is proven: set when a magic link is clicked, or when
  // a password user follows their verification email. Nothing is gated on it —
  // it drives the reminder banner and is there for forks that want to gate.
  email_verified_at: Date | null;
}

export interface UserToken {
  id: string;
  user_id: string;
  token_hash: string;
  type: string;
  expires_at: Date;
  used_at: Date | null;
  created_at: Date;
  browser_hash: string | null;
  requested_from: string | null;
  failed_attempts: number;
}

// The `type` discriminator on user_tokens. Every single-use emailed token in the
// app goes through the same table, hashing, and consume path — only the lifetime
// differs, so a new flow adds a row here rather than a new mechanism.
export type EmailedTokenType =
  | "magic_link"
  | "password_reset"
  | "email_verification"
  | "identity_link";

// The two that sign someone in, and so are tied to the browser that asked.
export type SignInLinkType = "magic_link" | "identity_link";

// The same table again, for the code one of those turns into when it is opened
// in another browser. Shown on a page and never emailed. Which of the two it is
// says what redeeming it finishes: a plain sign-in, or social sign-in's rule D.
export type SignInCodeType = "login_code" | "identity_code";

export type UserTokenType = EmailedTokenType | SignInCodeType;

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;

// No entry for the codes: one lives for as long as the link it replaced had left.
const TOKEN_TTL_MS: Record<EmailedTokenType, number> = {
  // Short: the link both authenticates and signs in, so a leaked mailbox is a
  // live session.
  magic_link: 15 * MINUTE_MS,
  // Short-ish: also grants account takeover, but users often reset from a
  // different device and need time to get to their inbox.
  password_reset: 60 * MINUTE_MS,
  // Long: proves address ownership only. The user already has a session, so an
  // expired link is pure friction with no security upside.
  email_verification: 24 * HOUR_MS,
  // Short, for magic_link's reason: confirming a provider identity signs in.
  identity_link: 15 * MINUTE_MS,
};

// What the emails carrying these tokens tell the recipient. Derived from the
// lifetimes above rather than restated, so the copy can't quietly promise an
// expiry the token doesn't have.
export const MAGIC_LINK_EXPIRY_MINUTES = TOKEN_TTL_MS.magic_link / MINUTE_MS;
export const PASSWORD_RESET_EXPIRY_MINUTES =
  TOKEN_TTL_MS.password_reset / MINUTE_MS;
export const EMAIL_VERIFICATION_EXPIRY_HOURS =
  TOKEN_TTL_MS.email_verification / HOUR_MS;
export const IDENTITY_LINK_EXPIRY_MINUTES =
  TOKEN_TTL_MS.identity_link / MINUTE_MS;

// How many wrong codes one code survives.
export const MAX_CODE_ATTEMPTS = 5;

export type AuthResult =
  | { success: true; user: User; sessionId: string }
  | { success: false; error: string; email?: string };

/** What the page in the other browser shows. */
export interface SignInCode {
  code: string;
  // When the link was asked for and from what, so whoever is looking at the
  // code can tell whether that was them.
  requestedAt: Date;
  requestedFrom: string | null;
}

export type MagicLinkResult = AuthResult | { success: false; code: SignInCode };

// Every query that selects a user goes through this, so a row from the driver
// can never reach a template with a timestamp still typed as a string.
export const toUser = (row: {
  id: string;
  email: string;
  role: PlatformRole;
  created_at: string | Date;
  email_verified_at: string | Date | null;
}): User => ({
  id: row.id,
  email: row.email,
  role: row.role,
  created_at: new Date(row.created_at),
  email_verified_at: row.email_verified_at
    ? new Date(row.email_verified_at)
    : null,
});

/**
 * Look up a user by email without creating one.
 *
 * Password sign-in needs this rather than findOrCreateUser: creating an account
 * because someone mistyped their address would leave a passwordless row behind
 * and turn a typo into a permanent orphan.
 */
export const findUserByEmail = async (email: string): Promise<User | null> => {
  const normalizedEmail = email.toLowerCase().trim();

  const results = await db`
    SELECT id, email, role, created_at, email_verified_at
    FROM users
    WHERE email = ${normalizedEmail}
  `;

  return results.length > 0 ? toUser(results[0]) : null;
};

/**
 * Create or get existing user by email
 * Normalizes email to lowercase for consistent lookups
 */
export const findOrCreateUser = async (email: string): Promise<User> => {
  const normalizedEmail = email.toLowerCase().trim();

  // First try to find existing user
  const existing = await findUserByEmail(normalizedEmail);

  if (existing) {
    return existing;
  }

  // Create new user if not found
  const userId = randomUUID();
  const newUser = await db`
    INSERT INTO users (id, email)
    VALUES (${userId}, ${normalizedEmail})
    RETURNING id, email, role, created_at, email_verified_at
  `;

  return toUser(newUser[0]);
};

const mintToken = async (
  userId: string,
  type: EmailedTokenType,
  browser: RequestingBrowser | null,
  sql: SQL,
): Promise<string> => {
  const rawToken = generateSecureToken(32);
  const expiresAt = new Date(Date.now() + TOKEN_TTL_MS[type]);

  await sql`
    INSERT INTO user_tokens
      (id, user_id, token_hash, type, expires_at, browser_hash, requested_from)
    VALUES (
      ${randomUUID()},
      ${userId},
      ${computeHMAC(rawToken)},
      ${type},
      ${expiresAt.toISOString()},
      ${browser?.hash ?? null},
      ${browser?.requestedFrom ?? null}
    )
  `;

  return rawToken;
};

/**
 * Mint a single-use token for a user and return the raw value.
 *
 * Only the HMAC of the token is stored, so a database dump can't be replayed as
 * a login — the raw value exists only in the email that carries it.
 *
 * Not for the two that sign in: createSignInLink is this plus the browser that
 * asked, and the types keep a caller from leaving it out.
 */
export const createUserToken = (
  userId: string,
  type: Exclude<EmailedTokenType, SignInLinkType>,
): Promise<string> => mintToken(userId, type, null, db);

/**
 * Mint a link that signs in the browser that asked for it, and no other.
 *
 * `sql` is for a caller already inside a transaction (`identities.ts`), so the
 * token is minted or not along with the rows it belongs to. Everyone else
 * leaves it off.
 */
export const createSignInLink = (
  userId: string,
  type: SignInLinkType,
  browser: RequestingBrowser,
  sql: SQL = db,
): Promise<string> => mintToken(userId, type, browser, sql);

/**
 * Consume a token of a given type, returning the user it belongs to.
 *
 * The single UPDATE ... RETURNING is what makes this race-safe: two concurrent
 * requests with the same token both try to claim the row, and only the one that
 * flips used_at from NULL gets a row back. Type is part of the WHERE clause, so
 * a verification token can never be spent as a password reset.
 *
 * Not for the two that sign in: spendSignInLink is this plus the question of
 * which browser is asking, and the types keep a caller from skipping it.
 */
export const consumeUserToken = async (
  rawToken: string,
  type: Exclude<EmailedTokenType, SignInLinkType>,
): Promise<string | null> => {
  const results = await db`
    UPDATE user_tokens
    SET used_at = CURRENT_TIMESTAMP
    WHERE type = ${type}
      AND token_hash = ${computeHMAC(rawToken)}
      AND used_at IS NULL
      AND expires_at > CURRENT_TIMESTAMP
    RETURNING user_id
  `;

  return results.length > 0 ? (results[0].user_id as string) : null;
};

export interface SpentLink {
  id: string;
  userId: string;
  // Null only for a magic link from before links were tied to a browser.
  browserHash: string | null;
  // Whether the browser spending it is the one that asked for it. When it
  // isn't, the link is worth a code (createSignInCode) and never a session.
  sameBrowser: boolean;
  requestedAt: Date;
  requestedFrom: string | null;
}

/**
 * Spend an emailed link that signs in, and say whether this browser is the one
 * that asked for it.
 *
 * The link is spent either way, so there is nothing to look up first: the
 * browser it belongs to comes back from the same UPDATE that claims it. Pass a
 * transaction, so what the link turned into commits with the spend.
 *
 * A link with no `browser_hash` predates the column. A magic link then works
 * anywhere, as it did when it was sent, and none can be minted that way now. An
 * `identity_link` never worked anywhere, so one with no browser is refused.
 */
export const spendSignInLink = async (
  rawToken: string,
  type: SignInLinkType,
  browserHash: string | null,
  sql: SQL,
): Promise<SpentLink | null> => {
  const results = await sql`
    UPDATE user_tokens
    SET used_at = CURRENT_TIMESTAMP
    WHERE type = ${type}
      AND token_hash = ${computeHMAC(rawToken)}
      AND used_at IS NULL
      AND expires_at > CURRENT_TIMESTAMP
    RETURNING id, user_id, browser_hash, requested_from, created_at
  `;

  if (results.length === 0) return null;

  const link = results[0];
  if (link.browser_hash === null && type === "identity_link") return null;

  return {
    id: link.id,
    userId: link.user_id,
    browserHash: link.browser_hash,
    sameBrowser:
      link.browser_hash === null || link.browser_hash === browserHash,
    requestedAt: new Date(link.created_at),
    requestedFrom: link.requested_from,
  };
};

// The browser is part of what is hashed, so a code typed into any other browser
// matches no row, whatever it is.
const codeHash = (browserHash: string, code: string): string =>
  computeHMAC(`login-code:${browserHash}:${code}`);

/**
 * Turn a link spent in the wrong browser into a code for the right one.
 *
 * The expiry and the browser are copied from the link's row in SQL, so opening
 * a link can't buy more time than it had. `requested_from` isn't copied: it has
 * done its job once the code is on screen.
 *
 * `token_hash` is unique, and a million codes is few enough for one browser to
 * draw the same one twice before the sweep. Hence the second draw.
 */
export const createSignInCode = async (
  link: SpentLink,
  type: SignInCodeType,
  sql: SQL,
): Promise<SignInCode> => {
  if (!link.browserHash) {
    throw new Error("createSignInCode: the link has no browser to bind to");
  }

  for (let draw = 0; draw < 5; draw++) {
    const code = randomInt(1_000_000).toString().padStart(6, "0");

    const minted = await sql`
      INSERT INTO user_tokens (user_id, token_hash, type, expires_at, browser_hash)
      SELECT user_id, ${codeHash(link.browserHash, code)}, ${type}, expires_at, browser_hash
      FROM user_tokens
      WHERE id = ${link.id}
      ON CONFLICT (token_hash) DO NOTHING
      RETURNING id
    `;

    if (minted.length > 0) {
      return {
        code,
        requestedAt: link.requestedAt,
        requestedFrom: link.requestedFrom,
      };
    }
  }

  throw new Error("createSignInCode: could not draw an unused code");
};

export type SpendCodeResult =
  | { kind: "spent"; userId: string; type: SignInCodeType }
  | { kind: "wrong" }
  | { kind: "used-up" };

/**
 * Spend a code, or count the wrong guess against every code this browser has.
 *
 * The browser's live codes are locked before the guess is compared. Without
 * that, guesses sent at once would all be compared before any of them was
 * counted, and the cap would hold only for someone guessing one at a time.
 * `ORDER BY id` fixes the lock order so two guesses can't deadlock.
 */
export const spendSignInCode = async (
  code: string,
  browserHash: string,
  sql: SQL,
): Promise<SpendCodeResult> => {
  await sql`
    SELECT id FROM user_tokens
    WHERE type IN ('login_code', 'identity_code')
      AND browser_hash = ${browserHash}
      AND used_at IS NULL
      AND expires_at > CURRENT_TIMESTAMP
    ORDER BY id
    FOR UPDATE
  `;

  const spent = await sql`
    UPDATE user_tokens
    SET used_at = CURRENT_TIMESTAMP
    WHERE type IN ('login_code', 'identity_code')
      AND token_hash = ${codeHash(browserHash, code)}
      AND used_at IS NULL
      AND expires_at > CURRENT_TIMESTAMP
    RETURNING user_id, type
  `;

  if (spent.length > 0) {
    return { kind: "spent", userId: spent[0].user_id, type: spent[0].type };
  }

  const missed = await sql`
    UPDATE user_tokens
    SET failed_attempts = failed_attempts + 1,
        used_at = CASE
          WHEN failed_attempts + 1 >= ${MAX_CODE_ATTEMPTS} THEN CURRENT_TIMESTAMP
        END
    WHERE type IN ('login_code', 'identity_code')
      AND browser_hash = ${browserHash}
      AND used_at IS NULL
      AND expires_at > CURRENT_TIMESTAMP
    RETURNING used_at
  `;

  // A browser with two codes can lose one and still have the other to enter.
  return missed.length > 0 &&
    missed.every((row: { used_at: unknown }) => row.used_at !== null)
    ? { kind: "used-up" }
    : { kind: "wrong" };
};

/**
 * Issue a fresh authenticated session, discarding whatever the request arrived
 * with.
 *
 * Every sign-in path calls this instead of createAuthenticatedSession directly:
 * reusing the id an anonymous visitor arrived with would let an attacker who
 * planted that cookie ride the session once it gains privileges.
 *
 * `previousSessionId` is the raw cookie value, not a session the caller has
 * already looked up — resolving it first would mean creating a guest session
 * for a cookieless visitor purely to delete it a line later. The type isn't
 * checked either: a guest session must go, and an authenticated one belongs to
 * a sign-in that is being replaced, so it would only linger as an orphan.
 * Deleting an id that no longer exists is a no-op.
 */
export const regenerateSession = async (
  userId: string,
  previousSessionId?: string | null,
): Promise<string> => {
  if (previousSessionId) {
    await deleteSession(previousSessionId);
  }

  return createAuthenticatedSession(userId);
};

/**
 * Create a magic link token for a user
 * Generates cryptographically secure token, hashes with HMAC-SHA256, stores in database
 * Token expires in 15 minutes for security, and signs in only the browser that
 * asked for it
 */
export const createMagicLink = async (
  email: string,
  browser: RequestingBrowser,
): Promise<{ user: User; rawToken: string }> => {
  const user = await findOrCreateUser(email);
  const rawToken = await createSignInLink(user.id, "magic_link", browser);

  return { user, rawToken };
};

/**
 * The address a magic link was sent to, whether or not it can still be spent.
 *
 * Only for a link that has just failed to redeem, so the login page can
 * pre-fill the address. An unknown token matches no row and returns nothing —
 * never call it ahead of `spendSignInLink`, or a guess becomes an oracle.
 */
const findMagicLinkEmail = async (
  rawToken: string,
): Promise<string | undefined> => {
  const results = await db`
    SELECT u.email
    FROM user_tokens t
    JOIN users u ON u.id = t.user_id
    WHERE t.type = 'magic_link'
      AND t.token_hash = ${computeHMAC(rawToken)}
  `;

  return results.length > 0 ? (results[0].email as string) : undefined;
};

/**
 * Stamp an address as proven and return its user.
 *
 * Clicking a link sent to the address proves the user owns it, so signing in by
 * link doubles as email verification — and so does the code a link turned into,
 * because the link had to be opened to see it. COALESCE keeps the original
 * timestamp on every subsequent sign-in.
 */
export const proveAddress = async (
  userId: string,
  sql: SQL = db,
): Promise<User | null> => {
  const results = await sql`
    UPDATE users
    SET email_verified_at = COALESCE(email_verified_at, CURRENT_TIMESTAMP)
    WHERE id = ${userId}
    RETURNING id, email, role, created_at, email_verified_at
  `;

  return results.length > 0 ? toUser(results[0]) : null;
};

/**
 * Verify a magic link token and consume it
 * Uses atomic UPDATE to prevent race conditions - only unused, valid tokens are consumed
 * Returns user data and creates new session on success, when `browserHash` is
 * the browser that asked for the link. In any other browser it returns a code
 * to enter in that one, and no session
 */
export const verifyMagicLink = async (
  rawToken: string,
  browserHash: string | null,
  previousSessionId?: string | null,
): Promise<MagicLinkResult> => {
  const spent = await db.begin(
    async (tx): Promise<{ userId: string } | { code: SignInCode } | null> => {
      const sql = guardPool(tx);

      const link = await spendSignInLink(
        rawToken,
        "magic_link",
        browserHash,
        sql,
      );
      if (!link) return null;

      return link.sameBrowser
        ? { userId: link.userId }
        : { code: await createSignInCode(link, "login_code", sql) };
    },
  );

  // No row claimed means the token was invalid, expired, or already used
  if (!spent) {
    return {
      success: false,
      error:
        "This link has already been used or has expired. Enter your email and we'll send a new one.",
      email: await findMagicLinkEmail(rawToken),
    };
  }

  if ("code" in spent) return { success: false, code: spent.code };

  const user = await proveAddress(spent.userId);

  if (!user) {
    return { success: false, error: "User not found" };
  }

  const sessionId = await regenerateSession(user.id, previousSessionId);

  return { success: true, user, sessionId };
};

/**
 * Delete expired rows from the three auth tables.
 *
 * Not a correctness measure — every read in this file, `sessions.ts` and
 * `csrf.ts` already filters `expires_at > CURRENT_TIMESTAMP`, so an expired row
 * is inert whether or not it is still here. What it buys is bloat (guest
 * sessions churn faster than anything else in the schema) and retention: a
 * spent `user_tokens` row keeps a live-looking `token_hash` indefinitely.
 *
 * `user_identities` has no `expires_at`. A pending row (`confirmed_at IS NULL`)
 * is only ever confirmed by an `identity_link` token, or by the code one turned
 * into, which expires when the link would have. So once that token's lifetime
 * has passed since the row was written nothing can confirm it, and it
 * is inert in the same way: every lookup in `identities.ts` matches confirmed
 * rows only. It still holds a provider subject and an address for someone who
 * never finished signing in, which is the retention half. A confirmed row is
 * a credential and is never swept, however old.
 *
 * Scoped to auth's own tables on purpose. `organization_invites` expires too,
 * but auth must not import the team surface — `cleanup.ts` composes the two.
 *
 * Called hourly by the cleanup sweep in `services/jobs.ts`; safe to run concurrently with
 * anything, and safe to run twice.
 */
export const cleanupExpired = async (): Promise<void> => {
  await db`
    DELETE FROM user_tokens
    WHERE expires_at < CURRENT_TIMESTAMP
  `;

  await db`
    DELETE FROM sessions
    WHERE expires_at < CURRENT_TIMESTAMP
  `;

  const pendingCutoff = new Date(Date.now() - TOKEN_TTL_MS.identity_link);

  await db`
    DELETE FROM user_identities
    WHERE confirmed_at IS NULL
      AND created_at < ${pendingCutoff.toISOString()}
  `;
};
