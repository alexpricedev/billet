import {
  afterAll,
  afterEach,
  beforeEach,
  describe,
  expect,
  mock,
  test,
} from "bun:test";
import { clearRateLimitLog } from "../../middleware/rate-limit";
import {
  createBunRequest,
  findSetCookie,
  getSetCookieHeaders,
} from "../../test-utils/bun-request";
import { testDatabase } from "../../test-utils/database";
import { cleanupTestData, withIndexingAllowed } from "../../test-utils/helpers";
import {
  disableProviders,
  enableProviders,
  providerForms,
} from "../../test-utils/oauth-providers";

const connection = testDatabase();

mock.module("../../services/database", () => ({
  get db() {
    return connection;
  },
}));

import { findOrCreateUser } from "../../services/auth";
import { createCsrfToken, verifyCsrfToken } from "../../services/csrf";
import { db } from "../../services/database";
import {
  createOrganizationForUser,
  joinOrganization,
} from "../../services/organizations";
import {
  signInWithPassword,
  signUpWithPassword,
} from "../../services/passwords";
import {
  createAuthenticatedSession,
  getSessionContextFromDB,
} from "../../services/sessions";
import { type FlashMessage, setFlashCookie } from "../../utils/flash";
import { account } from "./account";

const PASSWORD = "correct-horse-battery";
const ORIGIN = process.env.APP_URL as string;

const getAccount = (sessionId?: string) =>
  createBunRequest(`${ORIGIN}/account`, {
    method: "GET",
    ...(sessionId ? { headers: { cookie: `session_id=${sessionId}` } } : {}),
  });

const postPassword = async (
  sessionId: string,
  fields: Record<string, string>,
  withCsrf = true,
) => {
  const formData = new FormData();

  if (withCsrf) {
    formData.append(
      "_csrf",
      await createCsrfToken(sessionId, "POST", "/account/password"),
    );
  }
  for (const [key, value] of Object.entries(fields)) {
    formData.append(key, value);
  }

  return createBunRequest(`${ORIGIN}/account/password`, {
    method: "POST",
    headers: { origin: ORIGIN, cookie: `session_id=${sessionId}` },
    body: formData,
  });
};

describe("Account Controller", () => {
  const originalMode = process.env.AUTH_MODE;

  beforeEach(async () => {
    await cleanupTestData(db);
    clearRateLimitLog();
    process.env.AUTH_MODE = "password";
  });

  afterAll(async () => {
    if (originalMode === undefined) delete process.env.AUTH_MODE;
    else process.env.AUTH_MODE = originalMode;
    await connection.end();
    mock.restore();
  });

  describe("GET /account", () => {
    test("redirects an anonymous visitor to sign in", async () => {
      const response = await account.index(getAccount());

      expect(response.status).toBe(303);
      expect(response.headers.get("location")).toBe("/login");
    });

    test("shows the email, a resend form, and the change-password form", async () => {
      const signUp = await signUpWithPassword("me@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const html = await (await account.index(getAccount(sessionId))).text();

      expect(html).toContain("me@example.com");
      expect(html).toContain('action="/auth/verify/resend"');
      expect(html).toContain('action="/account/password"');
      expect(html).toContain("Email and password");
    });

    // Connecting and disconnecting a sign-in provider finish in another
    // controller and leave their line on the cross-page key. Unread here, it
    // would surface on whichever page happened to read that key next.
    test("shows a message left by a flow that ended here, once", async () => {
      const user = await findOrCreateUser("flashed@example.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const request = getAccount(sessionId);
      setFlashCookie<FlashMessage>(request, "message", {
        text: "That Google account is already connected to a different account.",
        type: "error",
      });
      const html = await (await account.index(request)).text();

      expect(html).toContain(
        "That Google account is already connected to a different account.",
      );
      expect(html).toContain('data-tone="danger"');
      expect(getSetCookieHeaders(request)).toContain(
        "flash_message=; Max-Age=0",
      );

      const again = await (await account.index(getAccount(sessionId))).text();
      expect(again).not.toContain("already connected");
    });

    test("hides the resend form once the address is confirmed", async () => {
      const signUp = await signUpWithPassword("done@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      await db`UPDATE users SET email_verified_at = NOW() WHERE id = ${signUp.user.id}`;
      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const html = await (await account.index(getAccount(sessionId))).text();

      expect(html).toContain("Confirmed on");
      expect(html).not.toContain('action="/auth/verify/resend"');
    });

    test("mints a distinct CSRF token per form", async () => {
      const signUp = await signUpWithPassword("tokens@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const html = await (await account.index(getAccount(sessionId))).text();

      const tokens = [...html.matchAll(/name="_csrf" value="([^"]+)"/g)].map(
        (m) => m[1],
      );
      // Logout, resend, and change-password — tokens are path-bound, so reusing
      // one across forms would fail.
      expect(tokens).toHaveLength(3);
      expect(new Set(tokens).size).toBe(3);
    });

    test("omits the password section in magic-link mode", async () => {
      delete process.env.AUTH_MODE;

      const user = await findOrCreateUser("linkonly@example.com");
      const sessionId = await createAuthenticatedSession(user.id);
      const html = await (await account.index(getAccount(sessionId))).text();

      expect(html).toContain("linkonly@example.com");
      expect(html).toContain("Magic link");
      expect(html).not.toContain('action="/account/password"');
      expect(html).not.toContain("Change password");
    });

    // Every account carried over from magic-link mode lands here with no
    // password, so the page has to offer a way to set a first one.
    test("offers a set-password form to an account with no password", async () => {
      const user = await findOrCreateUser("carried@example.com");
      const sessionId = await createAuthenticatedSession(user.id);
      const html = await (await account.index(getAccount(sessionId))).text();

      expect(html).toContain("Set a password");
      expect(html).toContain('action="/account/password"');
      expect(html).toContain("Email and password (not set yet)");
      expect(html).not.toContain('name="current_password"');
    });

    test("is noindex", async () => {
      const signUp = await signUpWithPassword("hidden@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      // Indexing opened so the noindex asserted below is the page's own.
      const html = await withIndexingAllowed(async () =>
        (await account.index(getAccount(sessionId))).text(),
      );

      expect(html).toContain('name="robots" content="noindex, nofollow"');
    });
  });

  // Social sign-in's section. The preload pins every provider unset, so the
  // tests above are the "none enabled" page; these switch providers on.
  describe("GET /account sign-in methods", () => {
    afterEach(() => {
      disableProviders();
    });

    // What a completed connect or sign-in leaves behind. Written directly: the
    // linking rules have their own tests, and this page only reads the rows.
    const connect = async (
      userId: string,
      provider: string,
      email: string | null,
      confirmed = true,
    ) => {
      await db`
        INSERT INTO user_identities
          (user_id, provider, issuer, subject, email, confirmed_at)
        VALUES (
          ${userId}, ${provider}, ${`https://${provider}.example`},
          ${`subject-${userId}`}, ${email},
          ${confirmed ? new Date().toISOString() : null}
        )
      `;
    };

    // Connecting needs a proven address, so the page only offers it to one.
    const provenUser = async (email: string) => {
      const user = await findOrCreateUser(email);
      await db`
        UPDATE users SET email_verified_at = CURRENT_TIMESTAMP
        WHERE id = ${user.id}
      `;
      return user;
    };

    const pageFor = async (sessionId: string) =>
      (await account.index(getAccount(sessionId))).text();

    test("has no section when no provider is configured", async () => {
      const user = await findOrCreateUser("plain@example.com");
      await connect(user.id, "google", "plain@gmail.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);

      expect(html).not.toContain("Sign-in methods");
      expect(html).not.toContain("/auth/oauth/");
    });

    test("offers no Connect while the address is unproven", async () => {
      enableProviders("google", "github");
      process.env.AUTH_MODE = "magic-link";
      const user = await findOrCreateUser("unproven@example.com");
      await connect(user.id, "google", "unproven@gmail.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);

      expect(html).toContain(
        "Confirm your email address above to connect a provider.",
      );
      expect(providerForms(html).map((form) => form.action)).toEqual([
        "/auth/oauth/google/disconnect",
      ]);
    });

    test("offers every enabled provider, in the fixed order, to an account with none", async () => {
      enableProviders("oidc", "github", "google");
      const user = await provenUser("fresh@example.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);
      const forms = providerForms(html);

      expect(html).toContain("<h2>Sign-in methods</h2>");
      expect(forms.map((form) => form.action)).toEqual([
        "/auth/oauth/google",
        "/auth/oauth/github",
        "/auth/oauth/oidc",
      ]);
      for (const { action, fields } of forms) {
        expect(fields.intent).toBe("connect");
        expect(
          await verifyCsrfToken(sessionId, "POST", action, fields._csrf),
        ).toBe(true);
      }
      expect(html).toContain("Acme SSO");
    });

    test("shows a connected provider with its address and a disconnect form of its own", async () => {
      enableProviders("google", "github");
      process.env.AUTH_MODE = "magic-link";
      const user = await provenUser("linked@example.com");
      await connect(user.id, "google", "linked@gmail.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);
      const forms = providerForms(html);

      expect(html).toContain("Connected as linked@gmail.com");
      expect(forms.map((form) => form.action)).toEqual([
        "/auth/oauth/google/disconnect",
        "/auth/oauth/github",
      ]);
      // Bound to the disconnect path, and to nothing else — the start route's
      // token must not disconnect, nor the other way round.
      expect(
        await verifyCsrfToken(
          sessionId,
          "POST",
          "/auth/oauth/google/disconnect",
          forms[0].fields._csrf,
        ),
      ).toBe(true);
      expect(
        await verifyCsrfToken(
          sessionId,
          "POST",
          "/auth/oauth/google",
          forms[0].fields._csrf,
        ),
      ).toBe(false);
    });

    // A pending row is an unproven claim, possibly a stranger's.
    test("does not show an identity that was never confirmed", async () => {
      enableProviders("google");
      const user = await findOrCreateUser("pending@example.com");
      await connect(user.id, "google", "stranger@gmail.com", false);
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);

      expect(html).not.toContain("stranger@gmail.com");
      expect(html).toContain("Not connected");
    });

    test("never shows another account's identity", async () => {
      enableProviders("google");
      const other = await findOrCreateUser("other@example.com");
      await connect(other.id, "google", "other@gmail.com");
      const user = await findOrCreateUser("mine@example.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);

      expect(html).not.toContain("other@gmail.com");
      expect(html).toContain("Not connected");
    });

    test("password mode with no password names the reason instead of Disconnect", async () => {
      enableProviders("google");
      const user = await findOrCreateUser("locked@example.com");
      await connect(user.id, "google", "locked@gmail.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);

      expect(html).toContain("Set a password before disconnecting Google.");
      expect(html).not.toContain("/auth/oauth/google/disconnect");
    });

    test("password mode with a password offers Disconnect", async () => {
      enableProviders("google");
      const signUp = await signUpWithPassword("safe@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;
      await connect(signUp.user.id, "google", "safe@gmail.com");
      const sessionId = await createAuthenticatedSession(signUp.user.id);

      const html = await pageFor(sessionId);

      expect(html).toContain('action="/auth/oauth/google/disconnect"');
      expect(html).not.toContain("Set a password before");
    });

    test("magic-link mode offers Disconnect on the only identity", async () => {
      enableProviders("google");
      process.env.AUTH_MODE = "magic-link";
      const user = await findOrCreateUser("emailed@example.com");
      await connect(user.id, "google", "emailed@gmail.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await pageFor(sessionId);

      expect(html).toContain('action="/auth/oauth/google/disconnect"');
      expect(html).not.toContain("Set a password before");
    });
  });

  describe("POST /account/password", () => {
    test("changes the password and keeps the current session", async () => {
      const signUp = await signUpWithPassword("change@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const request = await postPassword(sessionId, {
        current_password: PASSWORD,
        new_password: "a-brand-new-passphrase",
      });

      const response = await account.updatePassword(request);

      expect(response.status).toBe(303);
      expect(response.headers.get("location")).toBe("/account");
      expect(findSetCookie(request, "flash_state")).toContain(
        "password-changed",
      );

      expect(await getSessionContextFromDB(sessionId)).not.toBeNull();
      expect(
        (
          await signInWithPassword(
            "change@example.com",
            "a-brand-new-passphrase",
          )
        ).success,
      ).toBe(true);
    });

    test("signs the user out of every other device", async () => {
      const signUp = await signUpWithPassword("evict@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const otherSessionId = await createAuthenticatedSession(signUp.user.id);

      await account.updatePassword(
        await postPassword(sessionId, {
          current_password: PASSWORD,
          new_password: "a-brand-new-passphrase",
        }),
      );

      expect(await getSessionContextFromDB(otherSessionId)).toBeNull();
    });

    test("rejects a wrong current password", async () => {
      const signUp = await signUpWithPassword("guard@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const request = await postPassword(sessionId, {
        current_password: "not-the-right-one",
        new_password: "a-brand-new-passphrase",
      });

      await account.updatePassword(request);

      expect(findSetCookie(request, "flash_state")).toContain(
        "isn't your current password",
      );
      expect(
        (await signInWithPassword("guard@example.com", PASSWORD)).success,
      ).toBe(true);
    });

    test("rejects a too-short new password", async () => {
      const signUp = await signUpWithPassword("weak@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const request = await postPassword(sessionId, {
        current_password: PASSWORD,
        new_password: "short",
      });

      await account.updatePassword(request);

      expect(findSetCookie(request, "flash_state")).toContain(
        "between 12 and 128",
      );
    });

    test("never writes a password into the flash cookie", async () => {
      const signUp = await signUpWithPassword("leak@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const request = await postPassword(sessionId, {
        current_password: "wrong-but-memorable",
        new_password: "a-brand-new-passphrase",
      });

      await account.updatePassword(request);

      const flash = findSetCookie(request, "flash_state") as string;
      expect(flash).not.toContain("wrong-but-memorable");
      expect(flash).not.toContain("a-brand-new-passphrase");
    });

    test("sets a first password for an account that has none", async () => {
      const user = await findOrCreateUser("carried@example.com");
      const sessionId = await createAuthenticatedSession(user.id);
      const request = await postPassword(sessionId, {
        new_password: "a-brand-new-passphrase",
      });

      const response = await account.updatePassword(request);

      expect(response.status).toBe(303);
      expect(findSetCookie(request, "flash_state")).toContain("password-set");
      expect(
        (
          await signInWithPassword(
            "carried@example.com",
            "a-brand-new-passphrase",
          )
        ).success,
      ).toBe(true);
    });

    // The whole point of the current-password check: which branch runs is
    // decided by the account's state, so leaving the field out of the form
    // must not be a way past it.
    test("omitting current_password does not bypass it when one is set", async () => {
      const signUp = await signUpWithPassword("bypass@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const request = await postPassword(sessionId, {
        new_password: "attacker-chosen-passphrase",
      });

      await account.updatePassword(request);

      expect(findSetCookie(request, "flash_state")).toContain("password-error");
      expect(
        (await signInWithPassword("bypass@example.com", PASSWORD)).success,
      ).toBe(true);
      expect(
        await signInWithPassword(
          "bypass@example.com",
          "attacker-chosen-passphrase",
        ),
      ).toEqual({ success: false, reason: "invalid-credentials" });
    });

    test("rejects a request with no CSRF token", async () => {
      const signUp = await signUpWithPassword("nocsrf@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const request = await postPassword(
        sessionId,
        { current_password: PASSWORD, new_password: "a-brand-new-passphrase" },
        false,
      );

      expect((await account.updatePassword(request)).status).toBe(403);
      expect(
        (await signInWithPassword("nocsrf@example.com", PASSWORD)).success,
      ).toBe(true);
    });

    test("404s in magic-link mode", async () => {
      const signUp = await signUpWithPassword(
        "wrongmode@example.com",
        PASSWORD,
      );
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);
      const request = await postPassword(sessionId, {
        current_password: PASSWORD,
        new_password: "a-brand-new-passphrase",
      });
      delete process.env.AUTH_MODE;

      expect((await account.updatePassword(request)).status).toBe(404);
    });

    test("throttles attempts per IP", async () => {
      const signUp = await signUpWithPassword("flood@example.com", PASSWORD);
      expect(signUp.success).toBe(true);
      if (!signUp.success) return;

      const sessionId = await createAuthenticatedSession(signUp.user.id);

      for (let i = 0; i < 5; i++) {
        await account.updatePassword(
          await postPassword(sessionId, {
            current_password: "wrong",
            new_password: "a-brand-new-passphrase",
          }),
        );
      }

      const throttled = await account.updatePassword(
        await postPassword(sessionId, {
          current_password: PASSWORD,
          new_password: "a-brand-new-passphrase",
        }),
      );
      expect(throttled.status).toBe(429);
    });
  });

  // /team isn't in the nav, so this section is the only way a member finds it.
  describe("team section", () => {
    const withTeams = async <T>(run: () => Promise<T>): Promise<T> => {
      const original = process.env.TEAMS_ENABLED;
      process.env.TEAMS_ENABLED = "true";
      try {
        return await run();
      } finally {
        if (original === undefined) delete process.env.TEAMS_ENABLED;
        else process.env.TEAMS_ENABLED = original;
      }
    };

    test("is absent when the flag is off, even for someone in a team", async () => {
      const user = await findOrCreateUser("owner@example.com");
      await withTeams(() => createOrganizationForUser(user.id, "Acme"));
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await (await account.index(getAccount(sessionId))).text();

      expect(html).not.toContain("Acme");
      expect(html).not.toContain("/team");
    });

    test("is absent for someone with no team", async () => {
      const user = await findOrCreateUser("nobody@example.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await withTeams(async () =>
        (await account.index(getAccount(sessionId))).text(),
      );

      expect(html).not.toContain("Manage team members");
    });

    test("links an admin through to /team", async () => {
      const user = await findOrCreateUser("owner@example.com");
      const sessionId = await createAuthenticatedSession(user.id);

      const html = await withTeams(async () => {
        await createOrganizationForUser(user.id, "Acme");
        return (await account.index(getAccount(sessionId))).text();
      });

      expect(html).toContain("Acme");
      expect(html).toContain('href="/team"');
    });

    test("names the team for a plain member but offers no management link", async () => {
      const owner = await findOrCreateUser("owner@example.com");
      const member = await findOrCreateUser("member@example.com");
      const sessionId = await createAuthenticatedSession(member.id);

      const html = await withTeams(async () => {
        const created = await createOrganizationForUser(owner.id, "Acme");
        if (!created.success) throw new Error("seed failed");
        await joinOrganization(member.id, created.organization.id, "member");
        return (await account.index(getAccount(sessionId))).text();
      });

      expect(html).toContain("Acme");
      expect(html).not.toContain("Manage team members");
    });
  });
});
