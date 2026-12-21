import { afterAll, beforeEach, describe, expect, mock, test } from "bun:test";
import { testDatabase } from "../test-utils/database";
import { cleanupTestData } from "../test-utils/helpers";

const connection = testDatabase();

mock.module("./database", () => ({
  get db() {
    return connection;
  },
}));

import { computeHMAC } from "../utils/crypto";
import {
  createMagicLink,
  createSignInLink,
  findOrCreateUser,
  MAX_CODE_ATTEMPTS,
  type SignInCode,
  verifyMagicLink,
} from "./auth";
import { db } from "./database";
import { confirmIdentity, resolveIdentity } from "./identities";
import type { ProviderProfile } from "./oauth/types";
import { redeemSignInCode } from "./sign-in-code";

// The browser that asks, and the one that opens the email.
const LAPTOP = { hash: "laptop-hash", requestedFrom: "Chrome on macOS" };
const PHONE = { hash: "phone-hash", requestedFrom: "Safari on iPhone" };

interface TokenRow {
  type: string;
  token_hash: string;
  expires_at: Date;
  used_at: Date | null;
  browser_hash: string | null;
  requested_from: string | null;
  failed_attempts: number;
}

const tokens = async (type: string): Promise<TokenRow[]> => db`
  SELECT type, token_hash, expires_at, used_at, browser_hash, requested_from,
    failed_attempts
  FROM user_tokens
  WHERE type = ${type}
  ORDER BY created_at
`;

const sessionCount = async (): Promise<number> => {
  const rows = await db`
    SELECT COUNT(*)::int AS count FROM sessions WHERE user_id IS NOT NULL
  `;
  return rows[0].count;
};

/** Open a magic link in a browser that didn't ask for it. */
const openElsewhere = async (
  rawToken: string,
  browserHash: string | null = PHONE.hash,
): Promise<SignInCode> => {
  const result = await verifyMagicLink(rawToken, browserHash);
  if (!("code" in result)) throw new Error("expected a code");
  return result.code;
};

/** A link as one sent before links were tied to a browser looks. */
const legacyLink = async (
  userId: string,
  type: "magic_link" | "identity_link",
): Promise<string> => {
  const rawToken = await createSignInLink(userId, type, LAPTOP);
  await db`
    UPDATE user_tokens SET browser_hash = NULL, requested_from = NULL
    WHERE token_hash = ${computeHMAC(rawToken)}
  `;
  return rawToken;
};

/** A code that isn't the given one. */
const wrong = (code: string, by = 1): string =>
  ((Number(code) + by) % 1_000_000).toString().padStart(6, "0");

describe("Sign-in codes", () => {
  beforeEach(async () => {
    await cleanupTestData(db);
  });

  afterAll(async () => {
    await connection.end();
    mock.restore();
  });

  describe("a magic link", () => {
    test("remembers the browser that asked for it", async () => {
      await createMagicLink("ada@example.com", LAPTOP);

      const [link] = await tokens("magic_link");
      expect(link.browser_hash).toBe(LAPTOP.hash);
      expect(link.requested_from).toBe("Chrome on macOS");
    });

    test("signs in the browser that asked", async () => {
      const { user, rawToken } = await createMagicLink(
        "ada@example.com",
        LAPTOP,
      );

      const result = await verifyMagicLink(rawToken, LAPTOP.hash);

      if (!result.success) throw new Error("expected a session");
      expect(result.user.id).toBe(user.id);
      expect(await tokens("login_code")).toHaveLength(0);
    });

    test("is worth a code and no session in any other, with or without a cookie", async () => {
      for (const browserHash of [PHONE.hash, null]) {
        const { rawToken } = await createMagicLink("ada@example.com", LAPTOP);

        const shown = await openElsewhere(rawToken, browserHash);

        expect(shown.code).toMatch(/^\d{6}$/);
        expect(shown.requestedFrom).toBe("Chrome on macOS");
        expect(Date.now() - shown.requestedAt.getTime()).toBeLessThan(60_000);
      }
      expect(await sessionCount()).toBe(0);
    });

    test("opened elsewhere proves nothing until the code is entered", async () => {
      const { user, rawToken } = await createMagicLink(
        "ada@example.com",
        LAPTOP,
      );
      await openElsewhere(rawToken);

      const rows = await db`
        SELECT email_verified_at FROM users WHERE id = ${user.id}
      `;
      expect(rows[0].email_verified_at).toBeNull();
    });

    test("is spent by being opened elsewhere", async () => {
      const { rawToken } = await createMagicLink("ada@example.com", LAPTOP);
      await openElsewhere(rawToken);

      expect((await tokens("magic_link"))[0].used_at).not.toBeNull();
      const again = await verifyMagicLink(rawToken, LAPTOP.hash);
      expect(again).toMatchObject({ success: false });
      expect("code" in again).toBe(false);
      expect(await tokens("login_code")).toHaveLength(1);
    });

    test("opened in both browsers at once buys one of the two, not both", async () => {
      const { rawToken } = await createMagicLink("ada@example.com", LAPTOP);

      const results = await Promise.all([
        verifyMagicLink(rawToken, LAPTOP.hash),
        verifyMagicLink(rawToken, PHONE.hash),
      ]);

      const paid = results.filter((r) => r.success || "code" in r);
      expect(paid).toHaveLength(1);
    });

    // Sent before the migration, and good for at most fifteen minutes after it.
    test("with no browser recorded works anywhere", async () => {
      const user = await findOrCreateUser("ada@example.com");

      for (const browserHash of [PHONE.hash, null]) {
        const rawToken = await legacyLink(user.id, "magic_link");
        const result = await verifyMagicLink(rawToken, browserHash);
        expect(result.success).toBe(true);
      }
    });
  });

  describe("the code", () => {
    const shownCode = async (email = "ada@example.com") => {
      const { user, rawToken } = await createMagicLink(email, LAPTOP);
      const { code } = await openElsewhere(rawToken);
      return { user, code };
    };

    test("is stored as a hash that includes the browser, never in the clear", async () => {
      const { code } = await shownCode();

      const [row] = await tokens("login_code");
      expect(row.browser_hash).toBe(LAPTOP.hash);
      expect(row.token_hash).toBe(
        computeHMAC(`login-code:${LAPTOP.hash}:${code}`),
      );
      expect(row.requested_from).toBeNull();
    });

    test("signs in the browser that asked, and proves the address", async () => {
      const { user, code } = await shownCode();

      expect(await redeemSignInCode(code, LAPTOP.hash)).toEqual({
        kind: "signed-in",
        userId: user.id,
      });

      const rows = await db`
        SELECT email_verified_at FROM users WHERE id = ${user.id}
      `;
      expect(rows[0].email_verified_at).not.toBeNull();
    });

    test("works once", async () => {
      const { code } = await shownCode();

      await redeemSignInCode(code, LAPTOP.hash);

      expect(await redeemSignInCode(code, LAPTOP.hash)).toEqual({
        kind: "wrong",
      });
    });

    test("entered twice at once signs in once", async () => {
      const { code } = await shownCode();

      const results = await Promise.all([
        redeemSignInCode(code, LAPTOP.hash),
        redeemSignInCode(code, LAPTOP.hash),
      ]);

      expect(results.map((r) => r.kind).sort()).toEqual(["signed-in", "wrong"]);
    });

    test("matches nothing in any other browser, and costs the owner no tries", async () => {
      const { user, code } = await shownCode();

      for (let i = 0; i < MAX_CODE_ATTEMPTS; i++) {
        expect(await redeemSignInCode(code, PHONE.hash)).toEqual({
          kind: "wrong",
        });
      }

      expect((await tokens("login_code"))[0].failed_attempts).toBe(0);
      expect(await redeemSignInCode(code, LAPTOP.hash)).toEqual({
        kind: "signed-in",
        userId: user.id,
      });
    });

    test("expires when the link would have", async () => {
      const { user, rawToken } = await createMagicLink(
        "ada@example.com",
        LAPTOP,
      );
      await db`
        UPDATE user_tokens SET expires_at = CURRENT_TIMESTAMP + INTERVAL '2 minutes'
        WHERE user_id = ${user.id}
      `;
      const { code } = await openElsewhere(rawToken);

      const [link] = await tokens("magic_link");
      const [row] = await tokens("login_code");
      expect(row.expires_at).toEqual(link.expires_at);

      await db`
        UPDATE user_tokens SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 second'
        WHERE type = 'login_code'
      `;
      expect(await redeemSignInCode(code, LAPTOP.hash)).toEqual({
        kind: "wrong",
      });
    });

    test("survives four wrong tries", async () => {
      const { code } = await shownCode();

      for (let i = 1; i < MAX_CODE_ATTEMPTS; i++) {
        expect(await redeemSignInCode(wrong(code, i), LAPTOP.hash)).toEqual({
          kind: "wrong",
        });
      }

      expect((await redeemSignInCode(code, LAPTOP.hash)).kind).toBe(
        "signed-in",
      );
    });

    test("dies on the fifth, and the right code no longer works", async () => {
      const { code } = await shownCode();

      const kinds: string[] = [];
      for (let i = 1; i <= MAX_CODE_ATTEMPTS; i++) {
        kinds.push((await redeemSignInCode(wrong(code, i), LAPTOP.hash)).kind);
      }

      expect(kinds).toEqual(["wrong", "wrong", "wrong", "wrong", "used-up"]);
      expect(await redeemSignInCode(code, LAPTOP.hash)).toEqual({
        kind: "wrong",
      });
    });

    // The cap needs a guess to wait for the ones ahead of it before it is
    // compared, not only before it is counted. The code changes under the row's
    // lock here, so a guess that waited matches and one that didn't has missed.
    test("a guess waits its turn before it is compared", async () => {
      const { user, code } = await shownCode();
      const guess = wrong(code);

      let guessing: ReturnType<typeof redeemSignInCode> | undefined;
      await db.begin(async (tx) => {
        await tx`
          UPDATE user_tokens
          SET token_hash = ${computeHMAC(`login-code:${LAPTOP.hash}:${guess}`)}
          WHERE type = 'login_code'
        `;
        guessing = redeemSignInCode(guess, LAPTOP.hash);

        // Hold the row until the guess is seen queueing for it.
        let waiting = 0;
        for (let i = 0; i < 200 && waiting === 0; i++) {
          await Bun.sleep(10);
          const rows = await tx`
            SELECT COUNT(*)::int AS count FROM pg_locks l
            JOIN pg_stat_activity a ON a.pid = l.pid
            WHERE NOT l.granted AND a.datname = current_database()
          `;
          waiting = rows[0].count;
        }
        expect(waiting).toBeGreaterThan(0);
      });

      expect(await guessing).toEqual({ kind: "signed-in", userId: user.id });
    });

    test("a burst of guesses gets no more tries than a queue of them", async () => {
      const { code } = await shownCode();

      const results = await Promise.all(
        Array.from({ length: 12 }, (_, i) =>
          redeemSignInCode(wrong(code, i + 1), LAPTOP.hash),
        ),
      );

      expect(results.filter((r) => r.kind === "used-up")).toHaveLength(1);
      const [row] = await tokens("login_code");
      expect(row.failed_attempts).toBe(MAX_CODE_ATTEMPTS);
      expect(row.used_at).not.toBeNull();
    });

    test("a wrong try counts against every code the browser has", async () => {
      const first = await shownCode("ada@example.com");
      const second = await shownCode("grace@example.com");
      let guess = 1;
      while (wrong(first.code, guess) === second.code) guess++;

      await redeemSignInCode(wrong(first.code, guess), LAPTOP.hash);

      const rows = await tokens("login_code");
      expect(rows.map((row) => row.failed_attempts)).toEqual([1, 1]);
      // Either still works, for its own account.
      expect(await redeemSignInCode(second.code, LAPTOP.hash)).toEqual({
        kind: "signed-in",
        userId: second.user.id,
      });
    });

    test("a browser with no live code is told the same as for a wrong one", async () => {
      expect(await redeemSignInCode("123456", LAPTOP.hash)).toEqual({
        kind: "wrong",
      });
    });
  });

  // Rule D: the provider didn't vouch for the address, so the emailed link has
  // to confirm the identity before it can sign anyone in.
  describe("social sign-in's confirmation link", () => {
    const profile = (
      overrides: Partial<ProviderProfile> = {},
    ): ProviderProfile => ({
      provider: "microsoft",
      issuer: "https://login.microsoftonline.com/tenant-a/v2.0",
      subject: "ms-oid-1",
      email: "ada@example.com",
      emailVerified: false,
      name: "Ada",
      ...overrides,
    });

    const request = async (overrides: Partial<ProviderProfile> = {}) => {
      const result = await resolveIdentity(
        profile(overrides),
        "sign-in",
        LAPTOP,
      );
      if (result.kind !== "confirm-email-sent" || !result.rawToken) {
        throw new Error("expected a confirmation link");
      }
      return result.rawToken;
    };

    const openConfirmElsewhere = async (rawToken: string): Promise<string> => {
      const result = await confirmIdentity(rawToken, "microsoft", PHONE.hash);
      if (result?.kind !== "code") throw new Error("expected a code");
      return result.code.code;
    };

    const identity = async () => {
      const rows = await db`
        SELECT user_id, subject, confirmed_at FROM user_identities
      `;
      expect(rows).toHaveLength(1);
      return rows[0];
    };

    test("confirms nothing in another browser, and its code does", async () => {
      const code = await openConfirmElsewhere(await request());
      expect((await identity()).confirmed_at).toBeNull();

      const result = await redeemSignInCode(code, LAPTOP.hash);

      const confirmed = await identity();
      expect(result).toEqual({
        kind: "signed-in",
        userId: confirmed.user_id,
      });
      expect(confirmed.confirmed_at).not.toBeNull();
    });

    test("the code claims an unproven account, as the link would have", async () => {
      await db`
        INSERT INTO users (email, password_hash)
        VALUES (${"ada@example.com"}, ${"planted-hash"})
      `;
      const code = await openConfirmElsewhere(await request());

      await redeemSignInCode(code, LAPTOP.hash);

      const users = await db`
        SELECT password_hash, email_verified_at FROM users
      `;
      expect(users[0].password_hash).toBeNull();
      expect(users[0].email_verified_at).not.toBeNull();
    });

    // Otherwise someone whose provider claims this address could swap their
    // identity in and let the owner's code confirm it.
    test("a later attempt for the address kills the code", async () => {
      const code = await openConfirmElsewhere(await request());

      await request({ subject: "ms-oid-attacker" });

      expect(await redeemSignInCode(code, LAPTOP.hash)).toEqual({
        kind: "wrong",
      });
      expect((await identity()).confirmed_at).toBeNull();
    });

    test("the code is worth nothing once the pending identity has gone", async () => {
      const code = await openConfirmElsewhere(await request());
      await db`DELETE FROM user_identities`;

      expect(await redeemSignInCode(code, LAPTOP.hash)).toEqual({
        kind: "wrong",
      });
    });

    test("no code for a form that names the wrong provider", async () => {
      const rawToken = await request();

      expect(await confirmIdentity(rawToken, "google", PHONE.hash)).toBeNull();
      expect(await tokens("identity_code")).toHaveLength(0);
    });

    // Unlike a magic link: this one was never good in every browser.
    test("with no browser recorded is refused everywhere", async () => {
      await request();
      const { user_id } = await identity();
      const legacy = await legacyLink(user_id, "identity_link");

      expect(
        await confirmIdentity(legacy, "microsoft", LAPTOP.hash),
      ).toBeNull();
      expect((await identity()).confirmed_at).toBeNull();
    });
  });
});
