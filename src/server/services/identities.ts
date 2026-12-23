import { randomUUID } from "node:crypto";
import type { SQL } from "bun";
import { inList } from "../utils/sql";
import { guardPool } from "../utils/sql-guard";
import {
  createSignInCode,
  createSignInLink,
  type SignInCode,
  spendSignInLink,
} from "./auth";
import type { AuthMode } from "./auth-mode";
import { db } from "./database";
import type { ProviderKey, ProviderProfile } from "./oauth/types";
import type { RequestingBrowser } from "./sign-in-browser";

// Deciding when a provider's identity may join an account is the whole
// security question in social sign-in, and it is answered here and nowhere
// else. The provider clients say who someone is at the provider
// (`ProviderProfile`); this file says which account, if any, that is.
//
// Four rules, checked in order on every provider callback:
//
//   A. A confirmed identity with this (issuer, subject) exists: that is the
//      account.
//   B. Connecting from /account: attach to the signed-in user.
//   C. Signing in, and the provider vouches for the email: attach to the
//      account with that address, creating it if there is none.
//   D. Signing in, and the provider does not vouch for the email: prove the
//      address by email first. Nothing is attached until the link is followed.
//
// An identity is found by (issuer, subject) and never by email. The email only
// ever chooses which account a *new* identity is offered to.
//
// This service sends no email and issues no session. It returns what happened;
// the controller sends the mail the result calls for and calls
// regenerateSession.

export type IdentityIntent = "sign-in" | "connect";

export type ResolveIdentityResult =
  // Sign in as this user. The controller regenerates the session. `linked` is
  // set when rule C has just given an account that already existed a new way
  // in, and carries the address its owner is told at.
  | { kind: "signed-in"; userId: string; linked?: { email: string } }
  // Rule B attached the identity to the signed-in user.
  | { kind: "connected" }
  // Connect, refused: the signed-in account's address has never been proven.
  | { kind: "unproven-account" }
  // Connect, and the identity is already on the signed-in user's account.
  | { kind: "already-connected" }
  // Connect, and the identity is on someone else's account. It stays there.
  | { kind: "belongs-to-other" }
  // The account already has a different identity from this provider, and holds
  // one per provider.
  | { kind: "provider-conflict" }
  // Rule D. `email` is the account's address. `rawToken` is null when no email
  // should be sent — the page shown must be the same either way.
  | { kind: "confirm-email-sent"; email: string; rawToken: string | null }
  // Sign-in, and the provider reported no email to find or create an account by.
  | { kind: "no-email" };

// Rule D's limit: how many confirmation emails one address can be sent inside
// the identity_link lifetime. Someone holding a Microsoft tenant can put any
// address in the `email` claim, so without it the confirmation email is a way
// to send mail to a stranger on demand. Counted in user_tokens rather than the
// in-memory IP limiter so it survives a restart and doesn't care what address
// the request came from.
export const MAX_CONFIRMATION_EMAILS = 3;

// `users.email` is VARCHAR(255). A longer address from a provider can't be an
// account's address, so it is treated as no address at all rather than
// reaching the INSERT and failing it with a 500.
const MAX_EMAIL_LENGTH = 255;

// One bare address, `local@domain`, and nothing a mail header could read as
// more: no whitespace, angle brackets, quotes, commas or semicolons, and one
// `@`. A generic issuer can put anything in the claim, and a display-name form
// such as `x <victim@corp.com>` would reach a mailbox the account isn't named
// for.
const BARE_ADDRESS = /^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]+$/;

const normalizeEmail = (email: string | null): string | null => {
  const normalized = email?.toLowerCase().trim();
  return normalized &&
    normalized.length <= MAX_EMAIL_LENGTH &&
    BARE_ADDRESS.test(normalized)
    ? normalized
    : null;
};

/**
 * Rule A: the account a confirmed identity already belongs to.
 *
 * `confirmed_at IS NOT NULL` is the line that keeps a pending row from signing
 * anyone in. For a sign-in the lookup is the UPDATE that stamps `last_used_at`,
 * so an identity disconnected a moment earlier matches nothing rather than
 * signing in from a stale read.
 */
const matchConfirmed = async (
  sql: SQL,
  profile: ProviderProfile,
  intent: IdentityIntent,
  currentUserId?: string,
): Promise<ResolveIdentityResult | null> => {
  if (intent === "connect") {
    const rows = await sql`
      SELECT user_id FROM user_identities
      WHERE issuer = ${profile.issuer}
        AND subject = ${profile.subject}
        AND confirmed_at IS NOT NULL
    `;

    if (rows.length === 0) return null;

    // Never moved between accounts, whoever is asking.
    return rows[0].user_id === currentUserId
      ? { kind: "already-connected" }
      : { kind: "belongs-to-other" };
  }

  const rows = await sql`
    UPDATE user_identities
    SET last_used_at = CURRENT_TIMESTAMP
    WHERE issuer = ${profile.issuer}
      AND subject = ${profile.subject}
      AND confirmed_at IS NOT NULL
    RETURNING user_id
  `;

  return rows.length > 0
    ? { kind: "signed-in", userId: rows[0].user_id as string }
    : null;
};

/**
 * Attach a confirmed identity to a user. False when the insert met a row.
 *
 * Pending rows are cleared out of the way first: one is a claim nobody has
 * proven, and it must not block an attach that needs no proof. The DELETE
 * cannot reach a confirmed row.
 *
 * ON CONFLICT names no constraint because there are two to meet — (issuer,
 * subject) when a simultaneous callback attached the same identity first, and
 * (user_id, provider) when the account already has one from this provider.
 * Naming one would turn the other into a unique violation and a 500. The
 * caller re-reads to tell them apart.
 */
const attachConfirmed = async (
  sql: SQL,
  userId: string,
  profile: ProviderProfile,
  intent: IdentityIntent,
): Promise<boolean> => {
  await sql`
    DELETE FROM user_identities
    WHERE confirmed_at IS NULL
      AND (
        (issuer = ${profile.issuer} AND subject = ${profile.subject})
        OR (user_id = ${userId} AND provider = ${profile.provider})
      )
  `;

  // Connecting isn't a use: `last_used_at` stays null until the identity signs
  // someone in.
  const usedAt = intent === "sign-in" ? new Date().toISOString() : null;

  const attached = await sql`
    INSERT INTO user_identities
      (user_id, provider, issuer, subject, email, confirmed_at, last_used_at)
    VALUES (
      ${userId}, ${profile.provider}, ${profile.issuer}, ${profile.subject},
      ${profile.email}, CURRENT_TIMESTAMP, ${usedAt}
    )
    ON CONFLICT DO NOTHING
    RETURNING id
  `;

  return attached.length > 0;
};

/**
 * What an attach that met a row should answer.
 *
 * Either the identity is now confirmed somewhere — a simultaneous callback won
 * the insert — and rule A applies after all, or the conflict was the account's
 * own identity from the same provider.
 */
const afterConflict = async (
  sql: SQL,
  profile: ProviderProfile,
  intent: IdentityIntent,
  currentUserId?: string,
): Promise<ResolveIdentityResult> =>
  (await matchConfirmed(sql, profile, intent, currentUserId)) ?? {
    kind: "provider-conflict",
  };

/**
 * The account for an address, created if there is none, with its row locked
 * until the transaction ends.
 *
 * findOrCreateUser's job, done on the transaction and in one statement: two
 * simultaneous callbacks for a new address both insert, and the loser waits
 * for the winner and gets its row rather than a unique violation. The DO
 * UPDATE writes the email over itself — it changes nothing, and is there
 * because DO NOTHING returns no row and takes no lock. Rule D counts tokens
 * under that lock.
 *
 * `verified` only applies to a row this creates. An existing account's
 * `email_verified_at` is claimUnprovenAccount's to set. `created` says which
 * it was: `xmax` is zero on a freshly inserted row and set on one the
 * conflict branch updated.
 */
const findOrCreateUserLocked = async (
  sql: SQL,
  email: string,
  verified: boolean,
): Promise<{ id: string; created: boolean }> => {
  const rows = await sql`
    INSERT INTO users (id, email, email_verified_at)
    VALUES (
      ${randomUUID()}, ${email}, ${verified ? new Date().toISOString() : null}
    )
    ON CONFLICT (email) DO UPDATE SET email = users.email
    RETURNING id, (xmax = 0) AS created
  `;

  return { id: rows[0].id as string, created: rows[0].created === true };
};

/**
 * Mark an account's address proven and, if it never had been, throw out every
 * way in that predates the proof.
 *
 * This is the pre-account-takeover defence. An account whose
 * `email_verified_at` is null was created by someone who never showed they own
 * the address — in password mode, anyone who typed it into /signup. If that
 * wasn't the owner, they are waiting for the owner to arrive and sign in to an
 * account they already hold a key to. So when the owner does prove the
 * address, every key cut before that moment goes: the password, the sessions,
 * and any provider identity already connected. The identities matter as much
 * as the password — connecting one from a planted account's session (rule B)
 * is how a planted password would be made to outlive this.
 *
 * The owner loses nothing they can't put back: /account sets a password again
 * through setInitialPassword, and reconnects a provider.
 *
 * `AND email_verified_at IS NULL` in the UPDATE is the whole condition. An
 * account that was already proven matches nothing and keeps everything.
 */
const claimUnprovenAccount = async (
  sql: SQL,
  userId: string,
): Promise<void> => {
  const claimed = await sql`
    UPDATE users
    SET email_verified_at = CURRENT_TIMESTAMP,
        password_hash = NULL
    WHERE id = ${userId}
      AND email_verified_at IS NULL
    RETURNING id
  `;

  if (claimed.length === 0) return;

  await sql`DELETE FROM sessions WHERE user_id = ${userId}`;

  await sql`
    DELETE FROM user_identities
    WHERE user_id = ${userId}
      AND confirmed_at IS NOT NULL
  `;
};

/**
 * Rule D: record the claim as a pending identity and mint the token that
 * confirms it. Signs nobody in.
 *
 * Three things hold together here, and each is what makes the next one safe:
 *
 * - An account has at most one pending identity. Writing one deletes the rest.
 * - Minting a token spends every earlier identity_link token the account had,
 *   and any identity_code one of them turned into.
 * - At the limit nothing is written at all — no row replaced, no token spent.
 *
 * So a live token or code always belongs to the pending row that was written
 * with it. That matters because confirming can only find the row by its user
 * and provider: without it, someone who makes a provider claim a stranger's
 * address could swap their own subject into the pending row and wait for the
 * stranger to follow a link, or enter a code, the stranger really did ask for.
 *
 * The limit counts unexpired tokens whether or not they are spent, because
 * superseding spends them: counting only unspent ones would never reach three.
 */
const requestConfirmation = async (
  sql: SQL,
  profile: ProviderProfile,
  email: string,
  browser: RequestingBrowser,
): Promise<ResolveIdentityResult> => {
  const { id: userId } = await findOrCreateUserLocked(sql, email, false);

  // What the caller sees whenever no email should go out. Same kind, same
  // address, so the page can't tell a visitor which of the reasons applied —
  // or that an account with this address exists at all.
  const unsent: ResolveIdentityResult = {
    kind: "confirm-email-sent",
    email,
    rawToken: null,
  };

  const recent = await sql`
    SELECT COUNT(*)::int AS count FROM user_tokens
    WHERE user_id = ${userId}
      AND type = 'identity_link'
      AND expires_at > CURRENT_TIMESTAMP
  `;

  if (recent[0].count >= MAX_CONFIRMATION_EMAILS) return unsent;

  await sql`
    DELETE FROM user_identities
    WHERE confirmed_at IS NULL
      AND (
        user_id = ${userId}
        OR (issuer = ${profile.issuer} AND subject = ${profile.subject})
      )
  `;

  // Only pending rows were deleted, so a confirmed one is still in the way if
  // there is one, and DO NOTHING leaves it exactly as it was.
  const pending = await sql`
    INSERT INTO user_identities (user_id, provider, issuer, subject, email)
    VALUES (
      ${userId}, ${profile.provider}, ${profile.issuer}, ${profile.subject},
      ${profile.email}
    )
    ON CONFLICT DO NOTHING
    RETURNING id
  `;

  // Either this identity was confirmed by a simultaneous callback, which is
  // rule A, or the account already has a different one from this provider.
  // The second gets no email and no distinct answer: saying so would tell
  // whoever asked that the address has an account with this provider on it.
  if (pending.length === 0) {
    return (await matchConfirmed(sql, profile, "sign-in")) ?? unsent;
  }

  await sql`
    UPDATE user_tokens
    SET used_at = CURRENT_TIMESTAMP
    WHERE user_id = ${userId}
      AND type IN ('identity_link', 'identity_code')
      AND used_at IS NULL
  `;

  const rawToken = await createSignInLink(
    userId,
    "identity_link",
    browser,
    sql,
  );

  return { kind: "confirm-email-sent", email, rawToken };
};

/**
 * Decide what a provider callback means: rules A to D, in order, in one
 * transaction.
 *
 * `browser` is the one asking. Only rule D uses it, for the link it mints.
 * `currentUserId` is the signed-in user and is required for `connect`. The
 * controller has already checked it against the state cookie.
 *
 * Every step that can race is a single statement that either claims its row or
 * gets nothing back, the way consumeUserToken does it — so two callbacks for
 * the same new identity end with one row and two ordinary answers.
 */
export const resolveIdentity = async (
  profile: ProviderProfile,
  intent: IdentityIntent,
  browser: RequestingBrowser,
  currentUserId?: string,
): Promise<ResolveIdentityResult> => {
  if (intent === "connect" && !currentUserId) {
    throw new Error("resolveIdentity: connect needs the signed-in user's id");
  }

  return db.begin(async (tx): Promise<ResolveIdentityResult> => {
    // A transaction handle is a different object from the pool, so it has to
    // be guarded again or these queries would skip the parameter check.
    const sql = guardPool(tx);

    const existing = await matchConfirmed(sql, profile, intent, currentUserId);
    if (existing) return existing;

    // Rule B. The signed-in user is the person who just authenticated at the
    // provider, so the provider's email neither has to match nor be verified.
    //
    // But only once the account's own address is proven. A password-mode
    // signup signs in before its address is confirmed, so an attacker can
    // register someone else's address; an identity they connected then would
    // outlive every way the real owner later proves it — a reset, the verify
    // link, a magic link — none of which clear identities. Refusing here keeps
    // one invariant instead: an account holding a confirmed identity has a
    // proven address, since rules C and D prove it as they attach one.
    // FOR UPDATE, so a proof can't land between this read and the insert.
    if (intent === "connect" && currentUserId) {
      const [account] = await sql`
        SELECT email_verified_at FROM users
        WHERE id = ${currentUserId}
        FOR UPDATE
      `;
      if (!account?.email_verified_at) return { kind: "unproven-account" };

      return (await attachConfirmed(sql, currentUserId, profile, intent))
        ? { kind: "connected" }
        : afterConflict(sql, profile, intent, currentUserId);
    }

    const email = normalizeEmail(profile.email);
    if (!email) return { kind: "no-email" };

    if (!profile.emailVerified) {
      return requestConfirmation(sql, profile, email, browser);
    }

    // Rule C. The provider vouches for the address, which is what a followed
    // magic link proves — so it is enough to create the account verified, or
    // to join the one that already has this address.
    const { id: userId, created } = await findOrCreateUserLocked(
      sql,
      email,
      true,
    );
    await claimUnprovenAccount(sql, userId);

    return (await attachConfirmed(sql, userId, profile, intent))
      ? { kind: "signed-in", userId, ...(created ? {} : { linked: { email } }) }
      : afterConflict(sql, profile, intent);
  });
};

/**
 * The account's pending identity, locked, or null. There is at most one: see
 * requestConfirmation.
 */
const lockPendingIdentity = async (
  sql: SQL,
  userId: string,
): Promise<{ id: string; provider: ProviderKey } | null> => {
  const pending = await sql`
    SELECT id, provider FROM user_identities
    WHERE user_id = ${userId}
      AND confirmed_at IS NULL
    FOR UPDATE
  `;

  return pending.length > 0
    ? { id: pending[0].id, provider: pending[0].provider }
    : null;
};

/**
 * Confirm a pending identity whose owner has proven the address, which is also
 * where an account nobody had proven is claimed — see claimUnprovenAccount.
 */
const confirmPending = async (
  sql: SQL,
  userId: string,
  identityId: string,
): Promise<void> => {
  // Before the confirm, so the identities it throws out can't include the one
  // about to be confirmed.
  await claimUnprovenAccount(sql, userId);

  await sql`
    UPDATE user_identities
    SET confirmed_at = CURRENT_TIMESTAMP,
        last_used_at = CURRENT_TIMESTAMP
    WHERE id = ${identityId}
  `;
};

export type ConfirmIdentityResult =
  // Sign in as this user. The controller regenerates the session.
  | { kind: "confirmed"; userId: string }
  // Opened in another browser: nothing is confirmed until the code is entered
  // in the one that started the sign-in.
  | { kind: "code"; code: SignInCode };

/**
 * Spend rule D's emailed token, and confirm the identity it was minted for if
 * this is the browser that started the sign-in. Null when there was nothing to
 * spend or nothing to confirm.
 *
 * The browser matters more here than for a magic link. Someone whose provider
 * will claim any address they like can have a genuine confirmation email sent to
 * a stranger, and if the stranger's click confirmed it, the attacker's identity
 * would be on the stranger's account. So in any other browser the link is worth
 * only a code, which works in the browser that asked and nowhere else.
 *
 * The pending row is found from the token's user. Nothing the form says about
 * the identity itself is read: the provider only has to agree with the row the
 * token already points at.
 *
 * The token is spent whenever it was valid, including when there turns out to
 * be nothing to confirm — the wrong provider in the form, or a pending row
 * that a later sign-in already replaced or confirmed. It is single-use like
 * every other token, and the way forward from a null is to sign in with the
 * provider again, which mints a fresh one. What the transaction adds is the
 * other direction: if confirming throws, the spend rolls back with it, so a
 * database blip doesn't burn the link.
 */
export const confirmIdentity = async (
  rawToken: string,
  provider: ProviderKey,
  browserHash: string | null,
): Promise<ConfirmIdentityResult | null> =>
  db.begin(async (tx): Promise<ConfirmIdentityResult | null> => {
    const sql = guardPool(tx);

    const link = await spendSignInLink(
      rawToken,
      "identity_link",
      browserHash,
      sql,
    );
    if (!link) return null;

    const pending = await lockPendingIdentity(sql, link.userId);
    if (pending?.provider !== provider) return null;

    if (!link.sameBrowser) {
      return {
        kind: "code",
        code: await createSignInCode(link, "identity_code", sql),
      };
    }

    await confirmPending(sql, link.userId, pending.id);

    return { kind: "confirmed", userId: link.userId };
  });

/**
 * The other end of a `code` result: the code has been spent in the browser that
 * started the sign-in, so confirm what it was minted for. Returns the user to
 * sign in, or null if the pending identity has gone in the meantime.
 *
 * Runs inside redeemSignInCode's transaction (sign-in-code.ts). No provider is
 * named because none is needed: the account has one pending identity, and a
 * later attempt that replaced it would have spent the code.
 */
export const confirmPendingIdentity = async (
  userId: string,
  sql: SQL,
): Promise<string | null> => {
  const pending = await lockPendingIdentity(sql, userId);
  if (!pending) return null;

  await confirmPending(sql, userId, pending.id);

  return userId;
};

export interface Identity {
  provider: ProviderKey;
  // What the provider reported when the identity was linked. Display only.
  email: string | null;
  confirmedAt: Date;
  lastUsedAt: Date | null;
}

/**
 * The provider identities connected to an account, for /account.
 *
 * Confirmed only. A pending row is an unproven claim, possibly someone else's,
 * and showing it as a sign-in method would be showing a stranger's attempt.
 */
export const listIdentities = async (userId: string): Promise<Identity[]> => {
  const rows = await db`
    SELECT provider, email, confirmed_at, last_used_at
    FROM user_identities
    WHERE user_id = ${userId}
      AND confirmed_at IS NOT NULL
    ORDER BY confirmed_at, provider
  `;

  return rows.map(
    (row: {
      provider: ProviderKey;
      email: string | null;
      confirmed_at: string | Date;
      last_used_at: string | Date | null;
    }) => ({
      provider: row.provider,
      email: row.email,
      confirmedAt: new Date(row.confirmed_at),
      lastUsedAt: row.last_used_at ? new Date(row.last_used_at) : null,
    }),
  );
};

/**
 * Disconnect a provider from an account, if the account keeps a way in.
 * Returns whether a row went.
 *
 * In magic-link mode the email is always a way in, so it is always allowed. In
 * password mode the account needs a password or another confirmed identity, or
 * disconnecting would lock its owner out. The page hides the button in that
 * case, which is cosmetic: the rule is this statement's WHERE.
 *
 * The `FOR UPDATE` CTE is the same one organizations.ts opens its last-owner
 * statements with, for the same reason. Two disconnects of an account's last
 * two identities each see the *other* identity under READ COMMITTED, so a bare
 * EXISTS would let both through. Locking the confirmed rows first makes the
 * second wait, re-check, and find the other one gone. `ORDER BY id` fixes the
 * lock order so the two can't deadlock.
 *
 * Only an identity from a provider this deployment still enables counts as
 * another way in. One whose provider has been switched off signs nobody in,
 * and counting it would let the owner disconnect their last working method.
 *
 * `mode` and `enabled` are arguments rather than calls to authMode() and
 * enabledProviders() so the rule can be tested without touching the
 * environment; no service reads either itself.
 */
export const disconnectIdentity = async (
  userId: string,
  provider: ProviderKey,
  mode: AuthMode,
  enabled: readonly ProviderKey[],
): Promise<boolean> => {
  // The named provider rides along so the list is never empty; the `<>` below
  // drops it again.
  const usable = inList([provider, ...enabled]);

  const removed = await db`
    WITH confirmed AS (
      SELECT id, provider FROM user_identities
      WHERE user_id = ${userId}
        AND confirmed_at IS NOT NULL
      ORDER BY id
      FOR UPDATE
    )
    DELETE FROM user_identities
    WHERE id IN (SELECT id FROM confirmed WHERE provider = ${provider})
      AND (
        ${mode} = 'magic-link'
        OR EXISTS (
          SELECT 1 FROM confirmed
          WHERE provider <> ${provider}
            AND provider IN ${usable}
        )
        OR EXISTS (
          SELECT 1 FROM users
          WHERE id = ${userId}
            AND password_hash IS NOT NULL
        )
      )
    RETURNING id
  `;

  return removed.length > 0;
};
