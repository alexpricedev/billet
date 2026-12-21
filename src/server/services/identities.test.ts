import { afterAll, beforeEach, describe, expect, mock, test } from "bun:test";
import { testDatabase } from "../test-utils/database";
import { cleanupTestData } from "../test-utils/helpers";

const connection = testDatabase();

mock.module("./database", () => ({
  get db() {
    return connection;
  },
}));

import { createUserToken, spendSignInLink } from "./auth";
import { db } from "./database";
import {
  confirmIdentity as confirmIdentityIn,
  disconnectIdentity,
  listIdentities,
  MAX_CONFIRMATION_EMAILS,
  type ResolveIdentityResult,
  resolveIdentity as resolveIdentityFrom,
} from "./identities";
import type { ProviderKey, ProviderProfile } from "./oauth/types";
import { createAuthenticatedSession } from "./sessions";

const GOOGLE = "https://accounts.google.com";
const MICROSOFT = "https://login.microsoftonline.com/tenant-a/v2.0";

// Every sign-in in this file starts and finishes in one browser. What rule D's
// link does in any other is sign-in-code.test.ts.
const BROWSER = { hash: "browser-hash", requestedFrom: "Chrome on macOS" };

const resolveIdentity = (
  profile: ProviderProfile,
  intent: "sign-in" | "connect",
  currentUserId?: string,
) => resolveIdentityFrom(profile, intent, BROWSER, currentUserId);

/** Follow the link where it was asked for: the user it signs in, or null. */
const confirmIdentity = async (
  rawToken: string,
  provider: ProviderKey,
): Promise<string | null> => {
  const result = await confirmIdentityIn(rawToken, provider, BROWSER.hash);
  if (result?.kind === "code") throw new Error("expected no code");
  return result?.userId ?? null;
};

/** A Google profile whose address the provider vouches for. */
const verified = (
  overrides: Partial<ProviderProfile> = {},
): ProviderProfile => ({
  provider: "google",
  issuer: GOOGLE,
  subject: "google-sub-1",
  email: "alex@example.com",
  emailVerified: true,
  name: "Alex",
  ...overrides,
});

/** A Microsoft profile without xms_edov: an address nobody vouches for. */
const unverified = (
  overrides: Partial<ProviderProfile> = {},
): ProviderProfile => ({
  provider: "microsoft",
  issuer: MICROSOFT,
  subject: "ms-oid-1",
  email: "alex@example.com",
  emailVerified: false,
  name: "Alex",
  ...overrides,
});

/** A password-mode account whose address was never proven. */
const seedUnprovenPasswordUser = async (email: string): Promise<string> => {
  const rows = await db`
    INSERT INTO users (email, password_hash)
    VALUES (${email}, ${"planted-hash"})
    RETURNING id
  `;
  return rows[0].id as string;
};

/** An account whose address is proven, with or without a password. */
const seedProvenUser = async (
  email: string,
  passwordHash: string | null = null,
): Promise<string> => {
  const rows = await db`
    INSERT INTO users (email, password_hash, email_verified_at)
    VALUES (${email}, ${passwordHash}, CURRENT_TIMESTAMP)
    RETURNING id
  `;
  return rows[0].id as string;
};

interface IdentityRow {
  user_id: string;
  provider: string;
  issuer: string;
  subject: string;
  email: string | null;
  confirmed_at: Date | null;
  last_used_at: Date | null;
}

const identityRows = async (): Promise<IdentityRow[]> =>
  db`
    SELECT user_id, provider, issuer, subject, email, confirmed_at, last_used_at
    FROM user_identities
    ORDER BY created_at, subject
  `;

const userRow = async (id: string) => {
  const rows = await db`
    SELECT email, password_hash, email_verified_at FROM users WHERE id = ${id}
  `;
  return rows[0];
};

const sessionCount = async (userId: string): Promise<number> => {
  const rows = await db`
    SELECT COUNT(*)::int AS count FROM sessions WHERE user_id = ${userId}
  `;
  return rows[0].count;
};

const userCount = async (): Promise<number> => {
  const rows = await db`SELECT COUNT(*)::int AS count FROM users`;
  return rows[0].count;
};

/** Narrow a result to rule D's, failing the test on anything else. */
const expectConfirmEmail = (result: ResolveIdentityResult) => {
  if (result.kind !== "confirm-email-sent") {
    throw new Error(`expected confirm-email-sent, got ${result.kind}`);
  }
  return result;
};

/** Run rule D and hand back the token it minted. */
const requestConfirmation = async (
  profile: ProviderProfile,
): Promise<string> => {
  const { rawToken } = expectConfirmEmail(
    await resolveIdentity(profile, "sign-in"),
  );
  if (!rawToken) throw new Error("expected a token to be minted");
  return rawToken;
};

describe("Identities service", () => {
  beforeEach(async () => {
    await cleanupTestData(db);
  });

  afterAll(async () => {
    await connection.end();
    mock.restore();
  });

  describe("rule A: a confirmed identity exists", () => {
    test("signs in as the identity's user and stamps last_used_at", async () => {
      const first = await resolveIdentity(verified(), "sign-in");
      await db`UPDATE user_identities SET last_used_at = NULL`;

      const second = await resolveIdentity(verified(), "sign-in");

      expect(second).toEqual(first);
      expect(second.kind).toBe("signed-in");
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].last_used_at).not.toBeNull();
    });

    test("finds the account by subject, not by the address the provider reports now", async () => {
      const first = await resolveIdentity(verified(), "sign-in");
      if (first.kind !== "signed-in") throw new Error("seed failed");

      // The address changed at the provider. Same person, same account — and
      // the account's own address is not rewritten to follow it.
      const second = await resolveIdentity(
        verified({ email: "renamed@example.com" }),
        "sign-in",
      );

      expect(second).toEqual({ kind: "signed-in", userId: first.userId });
      expect(await userCount()).toBe(1);
      expect((await userRow(first.userId)).email).toBe("alex@example.com");
    });

    test("still signs in when the provider no longer vouches for the email", async () => {
      const first = await resolveIdentity(verified(), "sign-in");

      const second = await resolveIdentity(
        verified({ email: null, emailVerified: false }),
        "sign-in",
      );

      expect(second).toEqual(first);
    });

    test("the same subject at a different issuer is a different identity", async () => {
      const first = await resolveIdentity(verified(), "sign-in");

      const other = await resolveIdentity(
        verified({
          provider: "oidc",
          issuer: "https://sso.example.com",
          email: "someone-else@example.com",
        }),
        "sign-in",
      );

      expect(other.kind).toBe("signed-in");
      expect(other).not.toEqual(first);
      expect(await identityRows()).toHaveLength(2);
    });

    test("connect reports already-connected when the identity is the user's own", async () => {
      const signedIn = await resolveIdentity(verified(), "sign-in");
      if (signedIn.kind !== "signed-in") throw new Error("seed failed");

      const result = await resolveIdentity(
        verified(),
        "connect",
        signedIn.userId,
      );

      expect(result).toEqual({ kind: "already-connected" });
      expect(await identityRows()).toHaveLength(1);
    });

    test("connect refuses an identity on another account and leaves it there", async () => {
      const owner = await resolveIdentity(verified(), "sign-in");
      if (owner.kind !== "signed-in") throw new Error("seed failed");
      const intruder = await seedProvenUser("intruder@example.com");

      const result = await resolveIdentity(verified(), "connect", intruder);

      expect(result).toEqual({ kind: "belongs-to-other" });
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].user_id).toBe(owner.userId);
    });
  });

  describe("rule B: connect", () => {
    // A password-mode signup is signed in before its address is proven, and
    // the address may not be theirs. An identity connected then would outlive
    // the real owner's reset or verify link, neither of which clears it.
    test("refuses while the account's address has never been proven", async () => {
      const userId = await seedUnprovenPasswordUser("victim@example.com");

      expect(await resolveIdentity(verified(), "connect", userId)).toEqual({
        kind: "unproven-account",
      });
      expect(await identityRows()).toHaveLength(0);
    });

    test("attaches to the signed-in user even when the emails don't match", async () => {
      const userId = await seedProvenUser("account@example.com");

      const result = await resolveIdentity(
        verified({ email: "personal@example.com" }),
        "connect",
        userId,
      );

      expect(result).toEqual({ kind: "connected" });
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].user_id).toBe(userId);
      expect(rows[0].email).toBe("personal@example.com");
      expect(rows[0].confirmed_at).not.toBeNull();
      // Connecting isn't a sign-in.
      expect(rows[0].last_used_at).toBeNull();
      // The account's address is its own.
      expect((await userRow(userId)).email).toBe("account@example.com");
      expect(await userCount()).toBe(1);
    });

    test("attaches an identity whose email is unverified or missing", async () => {
      const userId = await seedProvenUser("account@example.com");

      expect(
        await resolveIdentity(unverified({ email: null }), "connect", userId),
      ).toEqual({ kind: "connected" });

      // The connected identity now signs in, with no confirmation step.
      expect(
        await resolveIdentity(unverified({ email: null }), "sign-in"),
      ).toEqual({ kind: "signed-in", userId });
    });

    test("does not prove the account's address or touch its password", async () => {
      const userId = await seedUnprovenPasswordUser("account@example.com");
      await createAuthenticatedSession(userId);

      await resolveIdentity(verified(), "connect", userId);

      const user = await userRow(userId);
      expect(user.email_verified_at).toBeNull();
      expect(user.password_hash).toBe("planted-hash");
      expect(await sessionCount(userId)).toBe(1);
    });

    test("replaces a pending claim on the same identity, whoever it was offered to", async () => {
      // Rule D parked this identity, unproven, against a stranger's address.
      await requestConfirmation(unverified({ email: "stranger@example.com" }));
      const userId = await seedProvenUser("account@example.com");

      const result = await resolveIdentity(unverified(), "connect", userId);

      expect(result).toEqual({ kind: "connected" });
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].user_id).toBe(userId);
      expect(rows[0].confirmed_at).not.toBeNull();
    });

    test("refuses a second identity from a provider the account already has", async () => {
      const userId = await seedProvenUser("account@example.com");
      await resolveIdentity(verified(), "connect", userId);

      const result = await resolveIdentity(
        verified({ subject: "google-sub-2" }),
        "connect",
        userId,
      );

      expect(result).toEqual({ kind: "provider-conflict" });
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].subject).toBe("google-sub-1");
    });

    test("throws without the signed-in user's id", async () => {
      await expect(resolveIdentity(verified(), "connect")).rejects.toThrow(
        "connect needs the signed-in user's id",
      );
    });
  });

  describe("rule C: sign-in with a verified email", () => {
    test("creates an account that is verified from the start", async () => {
      const result = await resolveIdentity(verified(), "sign-in");

      if (result.kind !== "signed-in") throw new Error("expected signed-in");
      const user = await userRow(result.userId);
      expect(user.email).toBe("alex@example.com");
      expect(user.email_verified_at).not.toBeNull();
      expect(user.password_hash).toBeNull();

      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].user_id).toBe(result.userId);
      expect(rows[0].provider).toBe("google");
      expect(rows[0].issuer).toBe(GOOGLE);
      expect(rows[0].subject).toBe("google-sub-1");
      expect(rows[0].confirmed_at).not.toBeNull();
      expect(rows[0].last_used_at).not.toBeNull();
    });

    test("normalises the address the way the rest of auth does", async () => {
      const userId = await seedProvenUser("alex@example.com");

      const result = await resolveIdentity(
        verified({ email: "  Alex@Example.COM " }),
        "sign-in",
      );

      expect(result).toEqual({
        kind: "signed-in",
        userId,
        linked: { email: expect.any(String) },
      });
      expect(await userCount()).toBe(1);
    });

    test("links to an existing verified account and leaves its credentials alone", async () => {
      const userId = await seedProvenUser("alex@example.com", "real-hash");
      await createAuthenticatedSession(userId);
      const before = await userRow(userId);

      const result = await resolveIdentity(verified(), "sign-in");

      expect(result).toEqual({
        kind: "signed-in",
        userId,
        linked: { email: expect.any(String) },
      });
      const after = await userRow(userId);
      expect(after.password_hash).toBe("real-hash");
      expect(after.email_verified_at).toEqual(before.email_verified_at);
      expect(await sessionCount(userId)).toBe(1);
      expect(await identityRows()).toHaveLength(1);
    });

    // The pre-account-takeover case: whoever made this account never proved
    // the address, so nothing they left in it can survive the owner arriving.
    test("links to an unverified password account, clearing the password and its sessions", async () => {
      const userId = await seedUnprovenPasswordUser("alex@example.com");
      await createAuthenticatedSession(userId);
      await createAuthenticatedSession(userId);
      const bystander = await seedProvenUser("bystander@example.com", "hash");
      await createAuthenticatedSession(bystander);

      const result = await resolveIdentity(verified(), "sign-in");

      expect(result).toEqual({
        kind: "signed-in",
        userId,
        linked: { email: expect.any(String) },
      });
      const user = await userRow(userId);
      expect(user.email_verified_at).not.toBeNull();
      expect(user.password_hash).toBeNull();
      expect(await sessionCount(userId)).toBe(0);

      // Scoped to the one account.
      expect((await userRow(bystander)).password_hash).toBe("hash");
      expect(await sessionCount(bystander)).toBe(1);
    });

    test("also removes identities connected to the account before it was proven", async () => {
      // Rule B no longer lets an unproven account connect anything, so the
      // row is written directly: this is the defence behind that refusal, for
      // an identity that got there some other way.
      const userId = await seedUnprovenPasswordUser("alex@example.com");
      const planted = verified({
        provider: "github",
        issuer: "https://github.com",
        subject: "attacker-id",
        email: "attacker@example.com",
      });
      await db`
        INSERT INTO user_identities
          (user_id, provider, issuer, subject, email, confirmed_at)
        VALUES (
          ${userId}, 'github', 'https://github.com', 'attacker-id',
          'attacker@example.com', CURRENT_TIMESTAMP
        )
      `;

      const result = await resolveIdentity(verified(), "sign-in");

      expect(result).toEqual({
        kind: "signed-in",
        userId,
        linked: { email: expect.any(String) },
      });
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].subject).toBe("google-sub-1");

      // The planter's GitHub no longer opens this account. It is a stranger
      // again: rule C gives it an account of its own.
      const planter = await resolveIdentity(planted, "sign-in");
      if (planter.kind !== "signed-in") throw new Error("expected signed-in");
      expect(planter.userId).not.toBe(userId);
    });

    test("says nothing new was linked when it creates the account", async () => {
      expect(await resolveIdentity(verified(), "sign-in")).toEqual({
        kind: "signed-in",
        userId: expect.any(String),
      });
    });

    test("treats an address that isn't one bare address as no email", async () => {
      for (const email of [
        "x <victim@example.com>",
        "victim@example.com, other@example.com",
        "two@at@example.com",
        "no-domain@localhost",
        "has space@example.com",
      ]) {
        expect(await resolveIdentity(verified({ email }), "sign-in")).toEqual({
          kind: "no-email",
        });
      }
      expect(await userCount()).toBe(0);
    });

    test("refuses when the account already has a different identity from the provider", async () => {
      const first = await resolveIdentity(verified(), "sign-in");
      if (first.kind !== "signed-in") throw new Error("seed failed");

      const result = await resolveIdentity(
        verified({ subject: "google-sub-2" }),
        "sign-in",
      );

      expect(result).toEqual({ kind: "provider-conflict" });
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].subject).toBe("google-sub-1");
    });

    test("ignores a pending claim on the account's address", async () => {
      // Someone made Microsoft claim this address and never proved it.
      await requestConfirmation(
        unverified({ provider: "google", issuer: GOOGLE, subject: "claimed" }),
      );

      const result = await resolveIdentity(verified(), "sign-in");

      expect(result.kind).toBe("signed-in");
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].subject).toBe("google-sub-1");
      expect(rows[0].confirmed_at).not.toBeNull();
    });
  });

  describe("rule D: sign-in with an unverified email", () => {
    test("refuses when the provider shared no email, and writes nothing", async () => {
      const result = await resolveIdentity(
        unverified({ email: null }),
        "sign-in",
      );

      expect(result).toEqual({ kind: "no-email" });
      expect(await identityRows()).toHaveLength(0);
      expect(await userCount()).toBe(0);
    });

    test("treats a blank email as no email, even one flagged verified", async () => {
      expect(
        await resolveIdentity(verified({ email: "   " }), "sign-in"),
      ).toEqual({ kind: "no-email" });
      expect(
        await resolveIdentity(verified({ email: null }), "sign-in"),
      ).toEqual({ kind: "no-email" });
      expect(await userCount()).toBe(0);
    });

    test("treats an address too long for users.email as no email", async () => {
      const long = `${"a".repeat(250)}@example.com`;

      expect(
        await resolveIdentity(verified({ email: long }), "sign-in"),
      ).toEqual({ kind: "no-email" });
      expect(
        await resolveIdentity(unverified({ email: long }), "sign-in"),
      ).toEqual({ kind: "no-email" });
      expect(await userCount()).toBe(0);
    });

    test("parks a pending identity and mints a token, signing nobody in", async () => {
      const result = expectConfirmEmail(
        await resolveIdentity(
          unverified({ email: "Alex@Example.com" }),
          "sign-in",
        ),
      );

      expect(result.email).toBe("alex@example.com");
      expect(result.rawToken).toBeString();

      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].confirmed_at).toBeNull();
      expect(rows[0].last_used_at).toBeNull();

      // The account exists but is exactly as unproven as one made by asking
      // for a magic link.
      const users = await db`SELECT id, email_verified_at FROM users`;
      expect(users).toHaveLength(1);
      expect(users[0].email_verified_at).toBeNull();
      expect(rows[0].user_id).toBe(users[0].id);

      const tokens = await db`SELECT type, user_id, used_at FROM user_tokens`;
      expect(tokens).toHaveLength(1);
      expect(tokens[0].type).toBe("identity_link");
      expect(tokens[0].user_id).toBe(users[0].id);
      expect(tokens[0].used_at).toBeNull();
      expect(await sessionCount(users[0].id)).toBe(0);
    });

    test("uses the existing account for the address without changing it", async () => {
      const userId = await seedProvenUser("alex@example.com", "real-hash");
      await createAuthenticatedSession(userId);

      expectConfirmEmail(await resolveIdentity(unverified(), "sign-in"));

      expect(await userCount()).toBe(1);
      expect((await userRow(userId)).password_hash).toBe("real-hash");
      expect(await sessionCount(userId)).toBe(1);
      expect((await identityRows())[0].user_id).toBe(userId);
    });

    test("a pending identity never matches a lookup", async () => {
      await requestConfirmation(unverified());

      // Signing in again is rule D again, not rule A.
      const again = await resolveIdentity(unverified(), "sign-in");
      expect(again.kind).toBe("confirm-email-sent");

      // Nor does connect see it as anyone's.
      const other = await seedProvenUser("other@example.com");
      expect(await resolveIdentity(unverified(), "connect", other)).toEqual({
        kind: "connected",
      });
    });

    test("a pending identity is not listed as a sign-in method", async () => {
      await requestConfirmation(unverified());
      const users = await db`SELECT id FROM users`;

      expect(await listIdentities(users[0].id)).toEqual([]);
    });

    test("a repeat attempt replaces the pending row rather than adding one", async () => {
      await requestConfirmation(unverified());
      await db`
        UPDATE user_identities SET created_at = CURRENT_TIMESTAMP - INTERVAL '10 minutes'
      `;

      await requestConfirmation(unverified());

      const rows = await db`
        SELECT created_at > CURRENT_TIMESTAMP - INTERVAL '1 minute' AS fresh
        FROM user_identities
      `;
      expect(rows).toHaveLength(1);
      // The sweep's clock restarts with the new token's.
      expect(rows[0].fresh).toBe(true);
    });

    test("follows the address when the same identity later claims a different one", async () => {
      await requestConfirmation(unverified({ email: "first@example.com" }));
      await requestConfirmation(unverified({ email: "second@example.com" }));

      const rows = await identityRows();
      const second = await db`
        SELECT id FROM users WHERE email = ${"second@example.com"}
      `;
      expect(rows).toHaveLength(1);
      expect(rows[0].user_id).toBe(second[0].id);
      expect(rows[0].confirmed_at).toBeNull();
    });

    test("never overwrites a confirmed identity", async () => {
      // The account has a confirmed Microsoft identity. A second Microsoft
      // subject now claims the account's address, unverified.
      const userId = await seedProvenUser("alex@example.com");
      await resolveIdentity(unverified(), "connect", userId);
      const before = await identityRows();

      const result = expectConfirmEmail(
        await resolveIdentity(
          unverified({ subject: "ms-oid-attacker" }),
          "sign-in",
        ),
      );

      // Same answer as any other attempt, and nothing to follow.
      expect(result.email).toBe("alex@example.com");
      expect(result.rawToken).toBeNull();
      expect(await identityRows()).toEqual(before);
      expect(await db`SELECT id FROM user_tokens`).toHaveLength(0);
    });

    describe("the per-address limit", () => {
      test("the 4th confirmation inside the lifetime mints nothing and answers the same", async () => {
        const results: ResolveIdentityResult[] = [];
        for (let i = 0; i < MAX_CONFIRMATION_EMAILS + 1; i++) {
          results.push(await resolveIdentity(unverified(), "sign-in"));
        }

        const sent = results.map((r) => expectConfirmEmail(r));
        for (const result of sent.slice(0, MAX_CONFIRMATION_EMAILS)) {
          expect(result.rawToken).toBeString();
        }

        const limited = sent[MAX_CONFIRMATION_EMAILS];
        expect(limited.rawToken).toBeNull();
        // Indistinguishable apart from the token the controller never shows.
        expect({ ...limited, rawToken: "x" }).toEqual({
          ...sent[0],
          rawToken: "x",
        });

        const tokens = await db`SELECT id FROM user_tokens`;
        expect(tokens).toHaveLength(MAX_CONFIRMATION_EMAILS);
      });

      test("is per address, not per identity or provider", async () => {
        for (let i = 0; i < MAX_CONFIRMATION_EMAILS; i++) {
          await requestConfirmation(unverified({ subject: `ms-oid-${i}` }));
        }

        const sameAddress = expectConfirmEmail(
          await resolveIdentity(
            unverified({
              provider: "oidc",
              issuer: "https://sso.example.com",
              subject: "another",
            }),
            "sign-in",
          ),
        );
        expect(sameAddress.rawToken).toBeNull();

        const otherAddress = expectConfirmEmail(
          await resolveIdentity(
            unverified({ subject: "elsewhere", email: "other@example.com" }),
            "sign-in",
          ),
        );
        expect(otherAddress.rawToken).toBeString();
      });

      test("cannot be reset by following or superseding the links", async () => {
        // Spent tokens still count: each new attempt spends the one before.
        for (let i = 0; i < MAX_CONFIRMATION_EMAILS; i++) {
          await requestConfirmation(unverified({ subject: `ms-oid-${i}` }));
        }
        const unspent = await db`
          SELECT id FROM user_tokens WHERE used_at IS NULL
        `;
        expect(unspent).toHaveLength(1);

        const next = expectConfirmEmail(
          await resolveIdentity(unverified(), "sign-in"),
        );
        expect(next.rawToken).toBeNull();
      });

      test("frees up once the earlier tokens expire", async () => {
        for (let i = 0; i < MAX_CONFIRMATION_EMAILS; i++) {
          await requestConfirmation(unverified());
        }
        await db`
          UPDATE user_tokens SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 minute'
        `;

        const next = expectConfirmEmail(
          await resolveIdentity(unverified(), "sign-in"),
        );
        expect(next.rawToken).toBeString();
      });

      test("at the limit the pending row is left exactly as it was", async () => {
        for (let i = 0; i < MAX_CONFIRMATION_EMAILS - 1; i++) {
          await requestConfirmation(unverified());
        }
        const lastToken = await requestConfirmation(unverified());
        const before = await identityRows();

        // Someone else's subject claims the same address, over the limit.
        await resolveIdentity(
          unverified({ subject: "ms-oid-attacker" }),
          "sign-in",
        );

        expect(await identityRows()).toEqual(before);
        // And the link already in the owner's inbox still works, for the
        // identity it was sent about.
        expect(await confirmIdentity(lastToken, "microsoft")).not.toBeNull();
        expect((await identityRows())[0].subject).toBe("ms-oid-1");
      });
    });
  });

  describe("confirmIdentity", () => {
    test("confirms the pending identity, proves the address, and returns the user", async () => {
      const rawToken = await requestConfirmation(unverified());

      const userId = await confirmIdentity(rawToken, "microsoft");

      if (!userId) throw new Error("expected a user id");
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].user_id).toBe(userId);
      expect(rows[0].confirmed_at).not.toBeNull();
      expect(rows[0].last_used_at).not.toBeNull();
      expect((await userRow(userId)).email_verified_at).not.toBeNull();

      // From now on the identity is rule A.
      expect(await resolveIdentity(unverified(), "sign-in")).toEqual({
        kind: "signed-in",
        userId,
      });
      expect((await listIdentities(userId)).map((i) => i.provider)).toEqual([
        "microsoft",
      ]);
    });

    test("fails on a reused token", async () => {
      const rawToken = await requestConfirmation(unverified());

      expect(await confirmIdentity(rawToken, "microsoft")).not.toBeNull();
      expect(await confirmIdentity(rawToken, "microsoft")).toBeNull();
    });

    test("fails on an expired token and confirms nothing", async () => {
      const rawToken = await requestConfirmation(unverified());
      await db`
        UPDATE user_tokens SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 minute'
      `;

      expect(await confirmIdentity(rawToken, "microsoft")).toBeNull();
      expect((await identityRows())[0].confirmed_at).toBeNull();
    });

    test("fails on an unknown token", async () => {
      await requestConfirmation(unverified());

      expect(await confirmIdentity("not-a-token", "microsoft")).toBeNull();
      expect((await identityRows())[0].confirmed_at).toBeNull();
    });

    test("will not accept another type of token", async () => {
      await requestConfirmation(unverified());
      const users = await db`SELECT id FROM users`;
      const magicLink = await createUserToken(
        users[0].id,
        "magic_link",
        db,
        BROWSER,
      );

      expect(await confirmIdentity(magicLink, "microsoft")).toBeNull();
      expect((await identityRows())[0].confirmed_at).toBeNull();
      // And the magic link wasn't burnt by the attempt.
      const spent = await spendSignInLink(
        magicLink,
        "magic_link",
        BROWSER.hash,
        db,
      );
      expect(spent?.userId).toBe(users[0].id);
    });

    test("an identity_link token is not a magic link", async () => {
      const rawToken = await requestConfirmation(unverified());

      expect(
        await spendSignInLink(rawToken, "magic_link", BROWSER.hash, db),
      ).toBeNull();
    });

    // The form carries a provider and nothing else about the identity. The
    // token decides whose pending row it is.
    test("the token's user wins over the provider the form names", async () => {
      const mine = await requestConfirmation(
        unverified({ email: "mine@example.com" }),
      );
      await requestConfirmation(
        unverified({
          provider: "oidc",
          issuer: "https://sso.example.com",
          subject: "theirs",
          email: "theirs@example.com",
        }),
      );

      // My token, naming the provider of someone else's pending row.
      expect(await confirmIdentity(mine, "oidc")).toBeNull();

      const rows = await identityRows();
      expect(rows).toHaveLength(2);
      expect(rows.every((row) => row.confirmed_at === null)).toBe(true);
    });

    test("a token that confirms nothing is still spent", async () => {
      const rawToken = await requestConfirmation(unverified());

      expect(await confirmIdentity(rawToken, "google")).toBeNull();
      expect(await confirmIdentity(rawToken, "microsoft")).toBeNull();
      expect((await identityRows())[0].confirmed_at).toBeNull();
    });

    test("returns null when the pending row is gone", async () => {
      const rawToken = await requestConfirmation(unverified());
      await db`DELETE FROM user_identities`;

      expect(await confirmIdentity(rawToken, "microsoft")).toBeNull();
      const users = await db`SELECT email_verified_at FROM users`;
      expect(users[0].email_verified_at).toBeNull();
    });

    // Without this, anyone who can make a provider claim a stranger's address
    // could swap their subject into the pending row and let the stranger's own
    // link confirm it.
    test("an earlier link cannot confirm a different identity that replaced it", async () => {
      const ownersLink = await requestConfirmation(unverified());

      // A different Microsoft subject claims the same address.
      await requestConfirmation(unverified({ subject: "ms-oid-attacker" }));

      expect(await confirmIdentity(ownersLink, "microsoft")).toBeNull();
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].confirmed_at).toBeNull();
    });

    test("only the newest link works when the same identity asks twice", async () => {
      const first = await requestConfirmation(unverified());
      const second = await requestConfirmation(unverified());

      expect(await confirmIdentity(first, "microsoft")).toBeNull();
      expect(await confirmIdentity(second, "microsoft")).not.toBeNull();
    });

    test("an account holds one pending identity at a time", async () => {
      await requestConfirmation(unverified());
      await requestConfirmation(
        unverified({
          provider: "oidc",
          issuer: "https://sso.example.com",
          subject: "oidc-sub",
        }),
      );

      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].provider).toBe("oidc");
    });

    test("leaves a proven account's password and sessions alone", async () => {
      const userId = await seedProvenUser("alex@example.com", "real-hash");
      await createAuthenticatedSession(userId);
      const before = await userRow(userId);
      const rawToken = await requestConfirmation(unverified());

      expect(await confirmIdentity(rawToken, "microsoft")).toBe(userId);

      const after = await userRow(userId);
      expect(after.password_hash).toBe("real-hash");
      expect(after.email_verified_at).toEqual(before.email_verified_at);
      expect(await sessionCount(userId)).toBe(1);
    });

    // The same pre-account-takeover defence as rule C: following the link is
    // the first proof of the address this account has had.
    test("claims an unproven password account: password, sessions and earlier identities go", async () => {
      const userId = await seedUnprovenPasswordUser("alex@example.com");
      await createAuthenticatedSession(userId);
      await resolveIdentity(
        verified({
          provider: "github",
          issuer: "https://github.com",
          subject: "attacker-id",
          email: "attacker@example.com",
        }),
        "connect",
        userId,
      );
      const rawToken = await requestConfirmation(unverified());

      expect(await confirmIdentity(rawToken, "microsoft")).toBe(userId);

      const user = await userRow(userId);
      expect(user.email_verified_at).not.toBeNull();
      expect(user.password_hash).toBeNull();
      expect(await sessionCount(userId)).toBe(0);
      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].provider).toBe("microsoft");
      expect(rows[0].confirmed_at).not.toBeNull();
    });
  });

  describe("listIdentities", () => {
    test("returns the account's confirmed identities", async () => {
      const userId = await seedProvenUser("alex@example.com");
      await resolveIdentity(
        verified({ email: "personal@example.com" }),
        "connect",
        userId,
      );
      const other = await seedProvenUser("other@example.com");
      await resolveIdentity(
        verified({ subject: "google-sub-2" }),
        "connect",
        other,
      );

      const identities = await listIdentities(userId);

      expect(identities).toHaveLength(1);
      expect(identities[0].provider).toBe("google");
      expect(identities[0].email).toBe("personal@example.com");
      expect(identities[0].confirmedAt).toBeInstanceOf(Date);
      expect(identities[0].lastUsedAt).toBeNull();
    });

    test("returns nothing for an account with none", async () => {
      const userId = await seedProvenUser("alex@example.com");

      expect(await listIdentities(userId)).toEqual([]);
    });
  });

  // Called directly, with no template deciding whether a button exists.
  describe("disconnectIdentity", () => {
    const ALL_PROVIDERS = ["google", "microsoft", "github", "oidc"] as const;

    const github = (overrides: Partial<ProviderProfile> = {}) =>
      verified({
        provider: "github",
        issuer: "https://github.com",
        subject: "gh-1",
        ...overrides,
      });

    test("magic-link mode always allows it, even for the only identity", async () => {
      const signedIn = await resolveIdentity(verified(), "sign-in");
      if (signedIn.kind !== "signed-in") throw new Error("seed failed");

      expect(
        await disconnectIdentity(
          signedIn.userId,
          "google",
          "magic-link",
          ALL_PROVIDERS,
        ),
      ).toBe(true);
      expect(await identityRows()).toHaveLength(0);
    });

    test("password mode refuses the last way in", async () => {
      // Provider-created, so no password, and one identity.
      const signedIn = await resolveIdentity(verified(), "sign-in");
      if (signedIn.kind !== "signed-in") throw new Error("seed failed");

      expect(
        await disconnectIdentity(
          signedIn.userId,
          "google",
          "password",
          ALL_PROVIDERS,
        ),
      ).toBe(false);
      expect(await identityRows()).toHaveLength(1);
    });

    test("password mode allows it when the account has a password", async () => {
      const userId = await seedProvenUser("alex@example.com", "real-hash");
      await resolveIdentity(verified(), "connect", userId);

      expect(
        await disconnectIdentity(userId, "google", "password", ALL_PROVIDERS),
      ).toBe(true);
      expect(await identityRows()).toHaveLength(0);
    });

    test("password mode allows it when another confirmed identity remains", async () => {
      const signedIn = await resolveIdentity(verified(), "sign-in");
      if (signedIn.kind !== "signed-in") throw new Error("seed failed");
      await resolveIdentity(github(), "connect", signedIn.userId);

      expect(
        await disconnectIdentity(
          signedIn.userId,
          "google",
          "password",
          ALL_PROVIDERS,
        ),
      ).toBe(true);

      const rows = await identityRows();
      expect(rows.map((row) => row.provider)).toEqual(["github"]);
      // Which is now the last way in.
      expect(
        await disconnectIdentity(
          signedIn.userId,
          "github",
          "password",
          ALL_PROVIDERS,
        ),
      ).toBe(false);
    });

    test("an identity from a provider no longer enabled does not count as a way in", async () => {
      const signedIn = await resolveIdentity(verified(), "sign-in");
      if (signedIn.kind !== "signed-in") throw new Error("seed failed");
      await resolveIdentity(github(), "connect", signedIn.userId);

      // GitHub has been switched off, so Google is the only way in left.
      expect(
        await disconnectIdentity(signedIn.userId, "google", "password", [
          "google",
        ]),
      ).toBe(false);
      expect(await identityRows()).toHaveLength(2);
    });

    test("a pending identity does not count as a way in", async () => {
      const signedIn = await resolveIdentity(verified(), "sign-in");
      if (signedIn.kind !== "signed-in") throw new Error("seed failed");
      await requestConfirmation(unverified());

      expect(
        await disconnectIdentity(
          signedIn.userId,
          "google",
          "password",
          ALL_PROVIDERS,
        ),
      ).toBe(false);
    });

    test("another account's identity does not count as a way in", async () => {
      const signedIn = await resolveIdentity(verified(), "sign-in");
      if (signedIn.kind !== "signed-in") throw new Error("seed failed");
      const other = await seedProvenUser("other@example.com", "hash");
      await resolveIdentity(github(), "connect", other);

      expect(
        await disconnectIdentity(
          signedIn.userId,
          "google",
          "password",
          ALL_PROVIDERS,
        ),
      ).toBe(false);
    });

    test("returns false for a provider that isn't connected, and for a pending one", async () => {
      const userId = await seedProvenUser("alex@example.com", "real-hash");
      await requestConfirmation(unverified());

      expect(
        await disconnectIdentity(userId, "google", "magic-link", ALL_PROVIDERS),
      ).toBe(false);
      expect(
        await disconnectIdentity(
          userId,
          "microsoft",
          "magic-link",
          ALL_PROVIDERS,
        ),
      ).toBe(false);
      expect(await identityRows()).toHaveLength(1);
    });

    test("only removes the named user's identity", async () => {
      const mine = await seedProvenUser("mine@example.com");
      const theirs = await seedProvenUser("theirs@example.com");
      await resolveIdentity(verified(), "connect", mine);
      await resolveIdentity(
        verified({ subject: "google-sub-2" }),
        "connect",
        theirs,
      );

      expect(
        await disconnectIdentity(mine, "google", "magic-link", ALL_PROVIDERS),
      ).toBe(true);

      const rows = await identityRows();
      expect(rows).toHaveLength(1);
      expect(rows[0].user_id).toBe(theirs);
    });

    test("the identity can be connected again afterwards", async () => {
      const userId = await seedProvenUser("alex@example.com");
      await resolveIdentity(verified(), "connect", userId);
      await disconnectIdentity(userId, "google", "magic-link", ALL_PROVIDERS);

      expect(await resolveIdentity(verified(), "connect", userId)).toEqual({
        kind: "connected",
      });
    });

    test("concurrent disconnects cannot remove both of the last two ways in", async () => {
      for (let round = 0; round < 10; round++) {
        const signedIn = await resolveIdentity(
          verified({
            subject: `google-${round}`,
            email: `round-${round}@example.com`,
          }),
          "sign-in",
        );
        if (signedIn.kind !== "signed-in") throw new Error("seed failed");
        await resolveIdentity(
          github({ subject: `gh-${round}` }),
          "connect",
          signedIn.userId,
        );

        const [a, b] = await Promise.all([
          disconnectIdentity(
            signedIn.userId,
            "google",
            "password",
            ALL_PROVIDERS,
          ),
          disconnectIdentity(
            signedIn.userId,
            "github",
            "password",
            ALL_PROVIDERS,
          ),
        ]);

        // Whichever order they land in, exactly one identity must survive.
        expect([a, b].filter(Boolean).length).toBe(1);
        expect(await listIdentities(signedIn.userId)).toHaveLength(1);
      }
    });
  });

  describe("races", () => {
    test("two simultaneous callbacks for the same new identity give one account and one row", async () => {
      for (let round = 0; round < 10; round++) {
        const profile = verified({
          subject: `race-${round}`,
          email: `race-${round}@example.com`,
        });

        const [a, b] = await Promise.all([
          resolveIdentity(profile, "sign-in"),
          resolveIdentity(profile, "sign-in"),
        ]);

        expect(a.kind).toBe("signed-in");
        expect(b).toEqual(a);
        const rows = await db`
          SELECT id FROM user_identities WHERE subject = ${profile.subject}
        `;
        expect(rows).toHaveLength(1);
        const users = await db`
          SELECT id FROM users WHERE email = ${profile.email}
        `;
        expect(users).toHaveLength(1);
      }
    });

    test("two simultaneous unverified callbacks give one account and one pending row", async () => {
      for (let round = 0; round < 10; round++) {
        const profile = unverified({
          subject: `pending-race-${round}`,
          email: `pending-race-${round}@example.com`,
        });

        const results = await Promise.all([
          resolveIdentity(profile, "sign-in"),
          resolveIdentity(profile, "sign-in"),
        ]);

        expect(results.map((r) => r.kind)).toEqual([
          "confirm-email-sent",
          "confirm-email-sent",
        ]);
        const rows = await db`
          SELECT id FROM user_identities WHERE subject = ${profile.subject}
        `;
        expect(rows).toHaveLength(1);
        const users = await db`
          SELECT id FROM users WHERE email = ${profile.email}
        `;
        expect(users).toHaveLength(1);
        // Whichever landed second spent the first's token.
        const unspent = await db`
          SELECT id FROM user_tokens
          WHERE user_id = ${users[0].id} AND used_at IS NULL
        `;
        expect(unspent).toHaveLength(1);
      }
    });

    test("two accounts connecting the same identity at once: one gets it, one is refused", async () => {
      for (let round = 0; round < 10; round++) {
        const first = await seedProvenUser(`first-${round}@example.com`);
        const second = await seedProvenUser(`second-${round}@example.com`);
        const profile = verified({ subject: `shared-${round}` });

        const results = await Promise.all([
          resolveIdentity(profile, "connect", first),
          resolveIdentity(profile, "connect", second),
        ]);

        expect(results.map((r) => r.kind).sort()).toEqual([
          "belongs-to-other",
          "connected",
        ]);
        const rows = await db`
          SELECT id FROM user_identities WHERE subject = ${profile.subject}
        `;
        expect(rows).toHaveLength(1);
      }
    });

    test("a link followed twice at once confirms once", async () => {
      const rawToken = await requestConfirmation(unverified());

      const results = await Promise.all([
        confirmIdentity(rawToken, "microsoft"),
        confirmIdentity(rawToken, "microsoft"),
      ]);

      expect(results.filter(Boolean)).toHaveLength(1);
    });
  });
});
