import {
  afterAll,
  afterEach,
  beforeEach,
  describe,
  expect,
  mock,
  spyOn,
  test,
} from "bun:test";
import type { BunRequest } from "bun";
import { clearRateLimitLog } from "../../middleware/rate-limit";
import * as realProviders from "../../services/oauth/providers";
import type { ProviderKey, ProviderProfile } from "../../services/oauth/types";
import {
  createBunRequest,
  getSetCookieHeaders,
} from "../../test-utils/bun-request";
import { testDatabase } from "../../test-utils/database";
import {
  type FakeFetch,
  fakeFetch,
  jsonResponse,
} from "../../test-utils/fake-fetch";
import { cleanupTestData } from "../../test-utils/helpers";

const connection = testDatabase();

mock.module("../../services/database", () => ({
  get db() {
    return connection;
  },
}));

// The provider is the service this controller is tested against a stand-in
// for. Whether one is enabled stays real — it is read from the environment, as
// in production — and only the client that would call it is replaced: with a
// fake that answers a profile the test chose, or, for the one test that checks
// the wiring end to end, with the real client over a fake `fetch`.
const providers = { ...realProviders };

const AUTHORIZE_URL = "https://provider.test/authorize";

let profile: ProviderProfile;
let authorizeError: Error | null = null;
let exchangeError: Error | null = null;
let wire: FakeFetch | null = null;

const authorizationUrl = mock(
  async (state: string, _nonce: string, _codeChallenge: string) => {
    if (authorizeError) throw authorizeError;
    return `${AUTHORIZE_URL}?state=${state}`;
  },
);

const exchange = mock(
  async (_code: string, _codeVerifier: string, _nonce: string) => {
    if (exchangeError) throw exchangeError;
    return profile;
  },
);

mock.module("../../services/oauth/providers", () => ({
  ...providers,
  getProvider: (key: ProviderKey) => {
    if (wire) return providers.getProvider(key, wire.fetch);
    return providers.getProvider(key) ? { authorizationUrl, exchange } : null;
  },
}));

import { findOrCreateUser } from "../../services/auth";
import { createCsrfToken } from "../../services/csrf";
import { db } from "../../services/database";
import {
  type EmailMessage,
  type EmailProvider,
  EmailService,
  setEmailService,
} from "../../services/email";
import { resolveIdentity } from "../../services/identities";
import { log } from "../../services/logger";
import { OAuthError } from "../../services/oauth/http";
import { clearDiscoveryCacheForTest } from "../../services/oauth/oidc";
import { pkceChallenge } from "../../services/oauth/state";
import { signUpWithPassword } from "../../services/passwords";
import {
  createAuthenticatedSession,
  createGuestSession,
  getSessionContextFromDB,
} from "../../services/sessions";
import {
  identifySignInBrowser,
  SIGN_IN_BROWSER_COOKIE_NAME,
} from "../../services/sign-in-browser";
import { staleCsrfToken } from "../../test-utils/auth-form";
import { computeHMAC } from "../../utils/crypto";
import type { FlashMessage } from "../../utils/flash";
import { account } from "./account";
import { login } from "./login";
import { loginCode } from "./login-code";
import { oauth } from "./oauth";

// An account whose address is proven, which connecting needs: rule B refuses
// an account that never showed it owns its address.
const provenUser = async (email: string) => {
  const user = await findOrCreateUser(email);
  await db`
    UPDATE users SET email_verified_at = CURRENT_TIMESTAMP
    WHERE id = ${user.id}
  `;
  return user;
};

const ORIGIN = process.env.APP_URL as string;
const CONFIRM_PATH = "/auth/oauth/confirm";
const STATE_COOKIE = "session_id_oauth";

const CONFIGURED: Record<ProviderKey, Record<string, string>> = {
  google: {
    GOOGLE_CLIENT_ID: "google-id",
    GOOGLE_CLIENT_SECRET: "google-secret",
  },
  microsoft: {
    MICROSOFT_CLIENT_ID: "microsoft-id",
    MICROSOFT_CLIENT_SECRET: "microsoft-secret",
  },
  github: {
    GITHUB_CLIENT_ID: "github-id",
    GITHUB_CLIENT_SECRET: "github-secret",
  },
  oidc: {
    OIDC_ISSUER: "https://id.example.com",
    OIDC_CLIENT_ID: "oidc-id",
    OIDC_CLIENT_SECRET: "oidc-secret",
    OIDC_NAME: "Acme SSO",
  },
};

const PROVIDER_VARIABLES = providers.PROVIDER_KEYS.flatMap((key) => [
  ...providers.PROVIDER_ENV[key].required,
  ...providers.PROVIDER_ENV[key].optional,
]);

// The preload pins every provider unset, so each test turns on the ones it
// is about.
const enable = (...keys: ProviderKey[]): void => {
  for (const key of keys) Object.assign(process.env, CONFIGURED[key]);
};

const profileFor = (
  provider: ProviderKey,
  overrides: Partial<ProviderProfile> = {},
): ProviderProfile => ({
  provider,
  issuer: `https://issuer.test/${provider}`,
  subject: "subject-1",
  email: "ada@example.com",
  emailVerified: true,
  name: "Ada Lovelace",
  ...overrides,
});

class RecordingProvider implements EmailProvider {
  sent: EmailMessage[] = [];
  failing = false;

  async send(message: EmailMessage): Promise<void> {
    if (this.failing) throw new Error("mail is down");
    this.sent.push(message);
  }
}

let mail: RecordingProvider;

/**
 * One browser's cookies, carried from response to request the way a browser
 * would. What rule D's link is worth depends on *which* browser opens it, so
 * the tests need more than one of these.
 */
class Browser {
  jar = new Map<string, string>();

  private cookieHeader(): Record<string, string> {
    return this.jar.size > 0
      ? {
          cookie: [...this.jar]
            .map(([name, value]) => `${name}=${value}`)
            .join("; "),
        }
      : {};
  }

  private absorb(req: BunRequest): void {
    for (const header of getSetCookieHeaders(req)) {
      const pair = header.split(";")[0];
      const name = pair.slice(0, pair.indexOf("="));
      const value = pair.slice(pair.indexOf("=") + 1);

      if (value === "") this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }

  /** Land on a signed-out page, which is what hands out a guest session. */
  async visit(): Promise<this> {
    this.jar.set("session_id", await createGuestSession());
    return this;
  }

  async signInAs(userId: string): Promise<this> {
    this.jar.set("session_id", await createAuthenticatedSession(userId));
    return this;
  }

  get sessionId(): string {
    return this.jar.get("session_id") as string;
  }

  async get(
    path: string,
    handler: (req: BunRequest) => Promise<Response>,
    params: Record<string, string> = {},
  ) {
    const req = createBunRequest(
      `${ORIGIN}${path}`,
      { method: "GET", headers: this.cookieHeader() },
      params,
    );
    const res = await handler(req);
    this.absorb(req);

    return { req, res, setCookies: getSetCookieHeaders(req) };
  }

  async post(
    path: string,
    handler: (req: BunRequest) => Promise<Response>,
    fields: Record<string, string> = {},
    options: {
      params?: Record<string, string>;
      // `false` omits the field; a string is sent verbatim.
      csrf?: string | false;
      origin?: string;
    } = {},
  ) {
    const body = new URLSearchParams(fields);

    if (options.csrf !== false) {
      body.set(
        "_csrf",
        options.csrf ??
          (await createCsrfToken(this.sessionId, "POST", path.split("?")[0])),
      );
    }

    const req = createBunRequest(
      `${ORIGIN}${path}`,
      {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          Origin: options.origin ?? ORIGIN,
          ...this.cookieHeader(),
        },
        body: body.toString(),
      },
      options.params,
    );
    const res = await handler(req);
    this.absorb(req);

    return { req, res, setCookies: getSetCookieHeaders(req) };
  }

  /** The cross-page message the last response left, read the way a page would. */
  flash(): FlashMessage | undefined {
    const signed = this.jar.get("flash_message");
    if (!signed) return undefined;

    this.jar.delete("flash_message");
    return JSON.parse(signed.slice(signed.indexOf(".") + 1)) as FlashMessage;
  }

  /** Press a provider's button. */
  start(
    provider: string,
    fields: Record<string, string> = {},
    options: { csrf?: string | false; origin?: string } = {},
  ) {
    return this.post(`/auth/oauth/${provider}`, oauth.start, fields, {
      ...options,
      params: { provider },
    });
  }

  /** Arrive back from the provider. */
  comeBack(provider: string, query: Record<string, string>) {
    return this.get(
      `/auth/oauth/${provider}/callback?${new URLSearchParams(query)}`,
      oauth.callback,
      { provider },
    );
  }

  /**
   * The whole round trip: start, then return with the `state` the provider
   * was handed and a code.
   */
  async signInWith(provider: ProviderKey, fields: Record<string, string> = {}) {
    if (!this.jar.has("session_id")) await this.visit();

    const started = await this.start(provider, fields);
    const state = new URL(
      started.res.headers.get("location") as string,
    ).searchParams.get("state") as string;

    return this.comeBack(provider, { code: "the-code", state });
  }

  openConfirm(query: Record<string, string>) {
    return this.get(
      `${CONFIRM_PATH}?${new URLSearchParams(query)}`,
      oauth.confirm.index,
    );
  }

  submitConfirm(
    fields: Record<string, string>,
    options: { csrf?: string | false; origin?: string } = {},
  ) {
    return this.post(CONFIRM_PATH, oauth.confirm.create, fields, options);
  }

  enterCode(fields: Record<string, string>) {
    return this.post("/login/code", loginCode.create, fields);
  }

  disconnect(provider: string, options: { csrf?: string | false } = {}) {
    return this.post(
      `/auth/oauth/${provider}/disconnect`,
      oauth.disconnect,
      {},
      { ...options, params: { provider } },
    );
  }
}

/** The code a page is showing. */
const codeOn = (html: string): string => {
  const code = html.match(/class="sign-in-code">(\d{6})</)?.[1];
  if (!code) throw new Error("no code on the page");
  return code;
};

/** The link in the last confirmation email, as its query parameters. */
const emailedLink = (): Record<string, string> => {
  const text = mail.sent.at(-1)?.text ?? "";
  const url = text.match(/http\S+\/auth\/oauth\/confirm\S+/)?.[0];
  if (!url) throw new Error("no confirmation link was emailed");

  return Object.fromEntries(new URL(url).searchParams);
};

/**
 * Rule D up to the inbox: a provider that won't vouch for the address, so the
 * browser is told to check its email and a link goes out.
 */
const requestConfirmation = async (
  browser: Browser,
  provider: ProviderKey = "microsoft",
  email = "claimed@example.com",
  fields: Record<string, string> = {},
) => {
  profile = profileFor(provider, { email, emailVerified: false });
  const response = await browser.signInWith(provider, fields);

  return { ...response, link: emailedLink() };
};

const identityLinkTokens = (email: string) => db`
  SELECT t.used_at FROM user_tokens t
  JOIN users u ON u.id = t.user_id
  WHERE u.email = ${email} AND t.type = 'identity_link'
  ORDER BY t.created_at
`;

const identitiesOf = (userId: string) => db`
  SELECT provider, subject, confirmed_at FROM user_identities
  WHERE user_id = ${userId}
`;

const userByEmail = async (email: string) => {
  const rows = await db`SELECT id FROM users WHERE email = ${email}`;
  return rows[0] as { id: string } | undefined;
};

const sessionUser = async (sessionId: string | undefined) =>
  sessionId ? ((await getSessionContextFromDB(sessionId))?.user ?? null) : null;

describe("OAuth Controller", () => {
  beforeEach(async () => {
    await cleanupTestData(db);
    clearRateLimitLog();
    clearDiscoveryCacheForTest();

    for (const key of PROVIDER_VARIABLES) delete process.env[key];

    profile = profileFor("google");
    authorizeError = null;
    exchangeError = null;
    wire = null;
    authorizationUrl.mockClear();
    exchange.mockClear();

    mail = new RecordingProvider();
    setEmailService(new EmailService(mail));
  });

  afterEach(() => {
    for (const key of PROVIDER_VARIABLES) delete process.env[key];
    process.env.AUTH_MODE = "magic-link";
    mock.restore();
  });

  afterAll(async () => {
    await connection.end();
    mock.restore();
  });

  // A provider exists when its variables do. With none set there is nothing
  // to see at any of these addresses.
  describe("when the provider isn't configured", () => {
    const everyRoute = async (browser: Browser, provider: string) => [
      await browser.start(provider),
      await browser.comeBack(provider, { code: "c", state: "s" }),
      await browser.openConfirm({ token: "t", provider }),
      await browser.submitConfirm({ token: "t", provider }),
      await browser.disconnect(provider),
    ];

    test("every route 404s with no provider configured", async () => {
      const browser = await new Browser().visit();

      for (const { res } of await everyRoute(browser, "google")) {
        expect(res.status).toBe(404);
      }
      expect(authorizationUrl).not.toHaveBeenCalled();
      expect(exchange).not.toHaveBeenCalled();
    });

    test("every route 404s for a provider that is known but not the one configured", async () => {
      enable("google");
      const browser = await new Browser().visit();

      for (const { res } of await everyRoute(browser, "github")) {
        expect(res.status).toBe(404);
      }
    });

    test("every route 404s for a name that is no provider at all", async () => {
      enable("google");
      const browser = await new Browser().visit();

      for (const { res } of await everyRoute(browser, "myspace")) {
        expect(res.status).toBe(404);
      }
    });
  });

  describe("POST /auth/oauth/:provider", () => {
    beforeEach(() => enable("google"));

    test("sends the browser to the provider and remembers the flow in a cookie", async () => {
      const browser = await new Browser().visit();

      const { res, setCookies } = await browser.start("google");

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toStartWith(`${AUTHORIZE_URL}?`);

      const stateCookie = setCookies.find((c) => c.startsWith(STATE_COOKIE));
      expect(stateCookie).toContain("HttpOnly");
      expect(stateCookie).toContain("SameSite=Lax");
      expect(stateCookie).toContain("Path=/");
      expect(stateCookie).toContain("Max-Age=600");
    });

    // The three values the provider is given have to be the ones the callback
    // later presents: the nonce as issued, and the verifier whose challenge
    // went out here.
    test("hands the callback the verifier and nonce this flow started with", async () => {
      const browser = new Browser();

      await browser.signInWith("google");

      const [state, nonce, codeChallenge] = authorizationUrl.mock.calls[0];
      const [code, codeVerifier, exchangedNonce] = exchange.mock.calls[0];

      expect(state).toBeTruthy();
      expect(code).toBe("the-code");
      expect(exchangedNonce).toBe(nonce);
      expect(pkceChallenge(codeVerifier)).toBe(codeChallenge);
    });

    // A cross-site page that could start a flow could sign a visitor in to an
    // account of its choosing: login CSRF, before the provider is involved.
    test("refuses a submission with no CSRF token", async () => {
      const browser = await new Browser().visit();

      const { res, setCookies } = await browser.start(
        "google",
        {},
        { csrf: false },
      );

      expect(res.status).toBe(403);
      expect(setCookies).toHaveLength(0);
      expect(authorizationUrl).not.toHaveBeenCalled();
    });

    test("refuses a submission from another origin", async () => {
      const browser = await new Browser().visit();

      const { res } = await browser.start(
        "google",
        {},
        { origin: "https://evil.example" },
      );

      expect(res.status).toBe(403);
      expect(authorizationUrl).not.toHaveBeenCalled();
    });

    test("sends a stale tab back to /login without starting anything", async () => {
      const browser = await new Browser().visit();
      const csrf = await staleCsrfToken(
        browser.sessionId,
        "/auth/oauth/google",
      );

      const { res } = await browser.start(
        "google",
        { next: "/todos" },
        { csrf },
      );

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/login?next=%2Ftodos");
      expect(browser.flash()).toEqual({
        type: "error",
        text: "This page expired while it was open. Please try again.",
      });
      expect(browser.jar.has(STATE_COOKIE)).toBe(false);
      expect(authorizationUrl).not.toHaveBeenCalled();
    });

    test("connect without a signed-in user goes to /login and starts nothing", async () => {
      const browser = await new Browser().visit();

      const { res } = await browser.start("google", { intent: "connect" });

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/login");
      expect(browser.jar.has(STATE_COOKIE)).toBe(false);
      expect(authorizationUrl).not.toHaveBeenCalled();
    });

    test("says the provider couldn't be reached when its discovery fails", async () => {
      const logged = spyOn(log, "error").mockImplementation(() => {});
      authorizeError = new OAuthError(
        "discovery-failed",
        "discovery document could not be reached",
      );
      const browser = await new Browser().visit();

      const { res } = await browser.start("google", { next: "/todos" });

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/login?next=%2Ftodos");
      expect(browser.flash()).toEqual({
        type: "error",
        text: "We couldn't reach Google. Try again in a moment.",
      });
      // Nothing is coming back to claim the state, so it doesn't stay.
      expect(browser.jar.has(STATE_COOKIE)).toBe(false);
      expect(logged.mock.calls[0][1]).toContain("discovery-failed");
    });

    test("puts a failed connect back on /account", async () => {
      spyOn(log, "error").mockImplementation(() => {});
      authorizeError = new OAuthError("discovery-failed", "unreachable");
      const user = await findOrCreateUser("owner@example.com");
      const browser = await new Browser().signInAs(user.id);

      const { res } = await browser.start("google", { intent: "connect" });

      expect(res.headers.get("location")).toBe("/account");
      expect(browser.flash()?.text).toBe(
        "We couldn't reach Google. Try again in a moment.",
      );
    });

    test("is rate limited", async () => {
      const browser = await new Browser().visit();

      for (let i = 0; i < 10; i++) {
        expect((await browser.start("google")).res.status).toBe(303);
      }

      expect((await browser.start("google")).res.status).toBe(429);
    });
  });

  describe("GET /auth/oauth/:provider/callback", () => {
    beforeEach(() => enable("google"));

    const EXPIRED = {
      type: "error",
      text: "That sign-in attempt expired. Try again.",
    } as const;

    describe("state", () => {
      beforeEach(() => {
        spyOn(log, "warn").mockImplementation(() => {});
      });

      test("refuses a callback this browser never started", async () => {
        const browser = await new Browser().visit();

        const { res } = await browser.comeBack("google", {
          code: "the-code",
          state: "made-up",
        });

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual(EXPIRED);
        expect(exchange).not.toHaveBeenCalled();
      });

      test("refuses a state that isn't the one in the cookie, and the cookie is gone either way", async () => {
        const browser = await new Browser().visit();
        await browser.start("google");

        const { res } = await browser.comeBack("google", {
          code: "the-code",
          state: "someone-elses",
        });

        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual(EXPIRED);
        expect(browser.jar.has(STATE_COOKIE)).toBe(false);
        expect(exchange).not.toHaveBeenCalled();
      });

      // A flow started with one provider can't be finished at another's
      // callback, where a different client would be handed its code.
      test("refuses a state that was issued for a different provider", async () => {
        enable("github");
        const browser = await new Browser().visit();
        const started = await browser.start("google");
        const state = new URL(
          started.res.headers.get("location") as string,
        ).searchParams.get("state") as string;

        const { res } = await browser.comeBack("github", {
          code: "the-code",
          state,
        });

        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual(EXPIRED);
        expect(browser.jar.has(STATE_COOKIE)).toBe(false);
        expect(exchange).not.toHaveBeenCalled();
      });

      test("a state is good for one callback", async () => {
        const browser = await new Browser().visit();
        const started = await browser.start("google");
        const state = new URL(
          started.res.headers.get("location") as string,
        ).searchParams.get("state") as string;

        await browser.comeBack("google", { code: "the-code", state });
        const again = await browser.comeBack("google", {
          code: "the-code",
          state,
        });

        expect(again.res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual(EXPIRED);
        expect(exchange).toHaveBeenCalledTimes(1);
      });

      test("treats a callback with no code as expired", async () => {
        const browser = await new Browser().visit();
        const started = await browser.start("google");
        const state = new URL(
          started.res.headers.get("location") as string,
        ).searchParams.get("state") as string;

        const { res } = await browser.comeBack("google", { state });

        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual(EXPIRED);
        expect(exchange).not.toHaveBeenCalled();
      });

      // The connect was started by one user. Whoever is signed in when the
      // provider answers has to be that same user, or the identity would land
      // on an account that never asked for it.
      test("refuses a connect that comes back to a different signed-in user", async () => {
        const owner = await findOrCreateUser("owner@example.com");
        const other = await findOrCreateUser("other@example.com");
        const browser = await new Browser().signInAs(owner.id);
        const started = await browser.start("google", { intent: "connect" });
        const state = new URL(
          started.res.headers.get("location") as string,
        ).searchParams.get("state") as string;

        await browser.signInAs(other.id);
        const { res } = await browser.comeBack("google", {
          code: "the-code",
          state,
        });

        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual(EXPIRED);
        expect(exchange).not.toHaveBeenCalled();
        expect(await identitiesOf(other.id)).toHaveLength(0);
        expect(await identitiesOf(owner.id)).toHaveLength(0);
      });
    });

    describe("when the provider reports an error", () => {
      beforeEach(() => {
        spyOn(log, "warn").mockImplementation(() => {});
      });

      const cancel = async (browser: Browser, fields = {}) => {
        const started = await browser.start("google", fields);
        const state = new URL(
          started.res.headers.get("location") as string,
        ).searchParams.get("state") as string;

        return browser.comeBack("google", {
          error: "access_denied",
          error_description: "<b>The user said no</b>",
          state,
        });
      };

      test("says the sign-in was cancelled, in its own words", async () => {
        const browser = await new Browser().visit();

        const { res } = await cancel(browser, { next: "/todos" });

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/login?next=%2Ftodos");
        expect(browser.flash()).toEqual({
          type: "warning",
          text: "Sign-in with Google was cancelled.",
        });
        expect(exchange).not.toHaveBeenCalled();
      });

      test("puts a cancelled connect back on /account", async () => {
        const user = await findOrCreateUser("owner@example.com");
        const browser = await new Browser().signInAs(user.id);

        const { res } = await cancel(browser, { intent: "connect" });

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()?.text).toBe(
          "Sign-in with Google was cancelled.",
        );
      });

      test("doesn't call any other error a cancellation", async () => {
        const browser = await new Browser().visit();
        const started = await browser.start("google", { next: "/todos" });
        const state = new URL(
          started.res.headers.get("location") as string,
        ).searchParams.get("state") as string;

        const { res } = await browser.comeBack("google", {
          error: "invalid_scope",
          error_description: "<b>Scope not allowed</b>",
          state,
        });

        expect(res.headers.get("location")).toBe("/login?next=%2Ftodos");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Google couldn't sign you in. Try again, or sign in another way.",
        });
        expect(exchange).not.toHaveBeenCalled();
      });

      // An error is only believed from a callback that passes the state
      // check. Otherwise any link could put this line on the login page.
      test("checks the state before it believes the error", async () => {
        const browser = await new Browser().visit();

        const { res } = await browser.comeBack("google", {
          error: "access_denied",
          state: "made-up",
        });

        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual(EXPIRED);
      });
    });

    describe("when the provider can't be reached", () => {
      test("logs the reason and tells the visitor only that it couldn't be reached", async () => {
        const logged = spyOn(log, "error").mockImplementation(() => {});
        exchangeError = new OAuthError(
          "token-request-failed",
          "token request answered HTTP 400 (invalid_grant)",
        );
        const browser = new Browser();

        const { res } = await browser.signInWith("google", { next: "/todos" });

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/login?next=%2Ftodos");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "We couldn't reach Google. Try again in a moment.",
        });

        const line = logged.mock.calls[0][1];
        expect(line).toContain("google");
        expect(line).toContain("token-request-failed");
        expect(line).toContain("invalid_grant");
        expect(line).not.toContain("the-code");

        expect(browser.jar.has(STATE_COOKIE)).toBe(false);
        expect(await db`SELECT id FROM users`).toHaveLength(0);
      });

      test("puts a failed connect back on /account", async () => {
        spyOn(log, "error").mockImplementation(() => {});
        exchangeError = new OAuthError("profile-request-failed", "unreachable");
        const user = await findOrCreateUser("owner@example.com");
        const browser = await new Browser().signInAs(user.id);

        const { res } = await browser.signInWith("google", {
          intent: "connect",
        });

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()?.type).toBe("error");
        expect(await identitiesOf(user.id)).toHaveLength(0);
      });
    });

    describe("signing in", () => {
      test("creates the account, signs in and lands on the homepage", async () => {
        const browser = new Browser();

        const { res, setCookies } = await browser.signInWith("google");

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/");

        const sessionCookie = setCookies.find((c) =>
          c.startsWith("session_id="),
        );
        expect(sessionCookie).toContain("HttpOnly");
        expect(sessionCookie).toContain("SameSite=Lax");

        const user = await sessionUser(browser.sessionId);
        expect(user?.email).toBe("ada@example.com");
        expect(user?.email_verified_at).not.toBeNull();
      });

      test("signs in to the account an identity already belongs to", async () => {
        await new Browser().signInWith("google");
        const first = await userByEmail("ada@example.com");

        // The address at the provider has changed since. The identity is what
        // is matched, so it is still the same account.
        profile = profileFor("google", { email: "ada@new.example.com" });
        const browser = new Browser();
        await browser.signInWith("google");

        expect((await sessionUser(browser.sessionId))?.id).toBe(first?.id);
        expect(await db`SELECT id FROM users`).toHaveLength(1);
      });

      // Session fixation: whatever id the browser arrived with must not be
      // the one that ends up signed in, and must stop working.
      test("the session the browser arrived with is gone afterwards", async () => {
        const browser = await new Browser().visit();
        const before = browser.sessionId;

        await browser.signInWith("google");

        expect(browser.sessionId).not.toBe(before);
        expect(await getSessionContextFromDB(before)).toBeNull();
      });

      test("tells an existing account's address when a sign-in links to it", async () => {
        await provenUser("ada@example.com");
        const browser = new Browser();

        const { res } = await browser.signInWith("google");

        expect(res.status).toBe(303);
        expect(mail.sent).toHaveLength(1);
        expect(mail.sent[0].to.email).toBe("ada@example.com");
        expect(mail.sent[0].subject).toBe(
          "Google was connected to your account",
        );
      });

      test("sends no notice when a sign-in creates the account", async () => {
        await new Browser().signInWith("google");

        expect(mail.sent).toHaveLength(0);
      });

      test("replaces a session that was signed in as someone else", async () => {
        const other = await findOrCreateUser("other@example.com");
        const browser = await new Browser().signInAs(other.id);
        const before = browser.sessionId;

        await browser.signInWith("google");

        expect(await getSessionContextFromDB(before)).toBeNull();
        expect((await sessionUser(browser.sessionId))?.email).toBe(
          "ada@example.com",
        );
      });

      test("lands on the destination the flow started with", async () => {
        const browser = new Browser();

        const { res } = await browser.signInWith("google", {
          next: "/cms/sign-in",
        });

        expect(res.headers.get("location")).toBe("/cms/sign-in");
      });

      test("drops a destination on another origin", async () => {
        const browser = new Browser();

        const { res } = await browser.signInWith("google", {
          next: "//evil.example/cms",
        });

        expect(res.headers.get("location")).toBe("/");
      });

      test("sends a user with no team to /team when teams are on", async () => {
        process.env.TEAMS_ENABLED = "true";
        try {
          const { res } = await new Browser().signInWith("google");

          expect(res.headers.get("location")).toBe("/team");
        } finally {
          process.env.TEAMS_ENABLED = "false";
        }
      });

      test("refuses when the provider gave no verified address", async () => {
        profile = profileFor("google", { email: null, emailVerified: false });
        const browser = new Browser();

        const { res } = await browser.signInWith("google", { next: "/todos" });

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/login?next=%2Ftodos");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Google didn't share a verified email address with us. Sign in another way.",
        });
        expect(await sessionUser(browser.sessionId)).toBeNull();
      });

      test("tells a GitHub user how to fix a missing address", async () => {
        enable("github");
        profile = profileFor("github", { email: null, emailVerified: false });
        const browser = new Browser();

        await browser.signInWith("github");

        expect(browser.flash()?.text).toBe(
          "GitHub didn't share a verified email address with us. Add a verified primary email on GitHub, or sign in another way.",
        );
      });

      // One identity per provider per account. The provider has vouched for
      // the address, so saying this tells the owner about their own account.
      test("refuses a second account from the same provider on one address", async () => {
        await new Browser().signInWith("google");

        profile = profileFor("google", { subject: "subject-2" });
        const browser = new Browser();
        const { res } = await browser.signInWith("google");

        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Your account already signs in with a different Google account.",
        });
        expect(await sessionUser(browser.sessionId)).toBeNull();
      });

      // Past the provider, a failure is ours. It is logged and answered like
      // any other, rather than left to become a 500 on a URL holding a code.
      test("answers a failure in the linking rules with a plain message", async () => {
        const logged = spyOn(log, "error").mockImplementation(() => {});
        // Longer than user_identities.provider can hold, so the insert throws.
        profile = profileFor("google", {
          provider: "g".repeat(40) as ProviderKey,
        });
        const browser = new Browser();

        const { res } = await browser.signInWith("google", { next: "/todos" });

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/login?next=%2Ftodos");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Something went wrong. Please try again.",
        });
        expect(await sessionUser(browser.sessionId)).toBeNull();
        expect(logged).toHaveBeenCalledTimes(1);
      });

      test("shows the message on the login page it lands on", async () => {
        profile = profileFor("google", { email: null, emailVerified: false });
        const browser = new Browser();
        await browser.signInWith("google");

        const { res } = await browser.get("/login", login.index);
        const html = await res.text();

        expect(html).toContain("Google didn't share a verified email");
        expect(html).toContain('data-tone="danger"');
      });

      test("is rate limited", async () => {
        spyOn(log, "warn").mockImplementation(() => {});
        const browser = await new Browser().visit();
        const attempt = () =>
          browser.comeBack("google", { code: "c", state: "s" });

        for (let i = 0; i < 10; i++) {
          expect((await attempt()).res.status).toBe(303);
        }

        expect((await attempt()).res.status).toBe(429);
      });
    });

    describe("connecting from /account", () => {
      const signedIn = async (email = "owner@example.com") => {
        const user = await provenUser(email);
        return { user, browser: await new Browser().signInAs(user.id) };
      };

      test("refuses while the account's address is unproven", async () => {
        const user = await findOrCreateUser("owner@example.com");
        const browser = await new Browser().signInAs(user.id);

        const { res } = await browser.signInWith("google", {
          intent: "connect",
        });

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Confirm your email address before connecting Google.",
        });
        expect(await identitiesOf(user.id)).toHaveLength(0);
        expect(mail.sent).toHaveLength(0);
      });

      test("attaches the identity, tells the account's address and returns to /account", async () => {
        const { user, browser } = await signedIn();
        // The provider's address is someone else's entirely. It neither has
        // to match nor is where the notice goes.
        profile = profileFor("google", { email: "elsewhere@example.net" });

        const { res, setCookies } = await browser.signInWith("google", {
          intent: "connect",
        });

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()).toEqual({
          type: "success",
          text: "Google is now connected to your account.",
        });

        const identities = await identitiesOf(user.id);
        expect(identities).toHaveLength(1);
        expect(identities[0].confirmed_at).not.toBeNull();

        expect(mail.sent).toHaveLength(1);
        expect(mail.sent[0].to.email).toBe("owner@example.com");
        expect(mail.sent[0].subject).toBe(
          "Google was connected to your account",
        );
        expect(mail.sent[0].text).toContain(`${ORIGIN}/account`);

        // Connecting is not a sign-in: the session is the one they had.
        expect(setCookies.some((c) => c.startsWith("session_id="))).toBe(false);
        expect((await sessionUser(browser.sessionId))?.id).toBe(user.id);
      });

      test("ignores a destination: a connect always ends on /account", async () => {
        const { browser } = await signedIn();

        const { res } = await browser.signInWith("google", {
          intent: "connect",
          next: "/todos",
        });

        expect(res.headers.get("location")).toBe("/account");
      });

      test("still connects when the notice can't be sent", async () => {
        const logged = spyOn(log, "error").mockImplementation(() => {});
        const { user, browser } = await signedIn();
        mail.failing = true;

        const { res } = await browser.signInWith("google", {
          intent: "connect",
        });

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()?.type).toBe("success");
        expect(await identitiesOf(user.id)).toHaveLength(1);
        expect(logged).toHaveBeenCalledTimes(1);
      });

      test("says so when the identity is already on this account", async () => {
        const { user, browser } = await signedIn();
        await browser.signInWith("google", { intent: "connect" });
        browser.flash();
        mail.sent = [];

        const { res } = await browser.signInWith("google", {
          intent: "connect",
        });

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()).toEqual({
          type: "success",
          text: "Google is already connected.",
        });
        expect(await identitiesOf(user.id)).toHaveLength(1);
        expect(mail.sent).toHaveLength(0);
      });

      test("refuses an identity that belongs to another account, and leaves it there", async () => {
        await new Browser().signInWith("google");
        const holder = await userByEmail("ada@example.com");
        const { user, browser } = await signedIn();

        const { res } = await browser.signInWith("google", {
          intent: "connect",
        });

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "That Google account is already connected to a different account.",
        });
        expect(await identitiesOf(user.id)).toHaveLength(0);
        expect(await identitiesOf(holder?.id as string)).toHaveLength(1);
        expect(mail.sent).toHaveLength(0);
      });

      test("refuses a second identity from the same provider", async () => {
        const { user, browser } = await signedIn();
        await browser.signInWith("google", { intent: "connect" });
        browser.flash();
        mail.sent = [];

        profile = profileFor("google", { subject: "subject-2" });
        const { res } = await browser.signInWith("google", {
          intent: "connect",
        });

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Your account already has a different Google account connected. Disconnect it first.",
        });
        expect(await identitiesOf(user.id)).toHaveLength(1);
        expect(mail.sent).toHaveLength(0);
      });

      test("shows the message on the account page it lands on", async () => {
        const { browser } = await signedIn();
        await browser.signInWith("google", { intent: "connect" });

        const { res } = await browser.get("/account", account.index);
        const html = await res.text();

        expect(html).toContain("Google is now connected to your account.");
        expect(html).toContain('data-tone="success"');
      });
    });

    // Rule D: the provider won't vouch for the address, so the address has to
    // be proven by email before anything is attached or anyone signed in.
    describe("when the address has to be confirmed by email", () => {
      beforeEach(() => enable("microsoft"));

      test("signs nobody in, emails the link and ties it to this browser", async () => {
        const browser = new Browser();

        const { res, setCookies, link } = await requestConfirmation(
          browser,
          "microsoft",
          "claimed@example.com",
          { next: "/todos" },
        );

        expect(res.status).toBe(200);
        expect(await res.text()).toContain(
          "Check your email to finish signing in with Microsoft.",
        );
        expect(await sessionUser(browser.sessionId)).toBeNull();
        expect(setCookies.some((c) => c.startsWith("session_id="))).toBe(false);

        expect(mail.sent).toHaveLength(1);
        expect(mail.sent[0].to.email).toBe("claimed@example.com");
        // The provider and the destination ride the link: it is the only
        // thing that comes back from the inbox.
        expect(link.provider).toBe("microsoft");
        expect(link.next).toBe("/todos");
        expect(link.token).toBeTruthy();

        const remembered = setCookies.find((c) =>
          c.startsWith(`${SIGN_IN_BROWSER_COOKIE_NAME}=`),
        );
        expect(remembered).toContain("HttpOnly");
        expect(remembered).toContain("SameSite=Lax");
        expect(remembered).toContain("Path=/");
        expect(remembered).toContain("Max-Age=900");

        // The row keeps a hash of what the browser holds, never the value.
        const held = browser.jar.get(SIGN_IN_BROWSER_COOKIE_NAME) as string;
        const tokens = await db`
          SELECT browser_hash FROM user_tokens WHERE type = 'identity_link'
        `;
        expect(tokens[0].browser_hash).toBe(
          computeHMAC(`signin-browser:${held}`),
        );
      });

      test("offers the code form on the page that says to check your email", async () => {
        const { res } = await requestConfirmation(
          new Browser(),
          "microsoft",
          "claimed@example.com",
          { next: "/todos" },
        );
        const html = await res.text();

        expect(html).toContain('action="/login/code"');
        expect(html).toContain('name="next" value="/todos"');
        expect(html).toMatch(/name="_csrf" value="[^"]+"/);
      });

      // At the limit no token is minted and no email goes out. The page can't
      // be what says so: it would tell whoever asked that this address has
      // been here before.
      test("answers the same page whether or not an email went out", async () => {
        const browser = new Browser();

        const first = await requestConfirmation(browser);
        // The form's CSRF token is fresh on every render and says nothing.
        const body = async (res: Response) =>
          (await res.text()).replace(/name="_csrf" value="[^"]+"/, "");
        const firstBody = await body(first.res);
        await requestConfirmation(browser);
        await requestConfirmation(browser);
        expect(mail.sent).toHaveLength(3);

        const heldBefore = browser.jar.get(SIGN_IN_BROWSER_COOKIE_NAME);
        const fourth = await browser.signInWith("microsoft");

        expect(mail.sent).toHaveLength(3);
        expect(fourth.res.status).toBe(first.res.status);
        expect(await body(fourth.res)).toBe(firstBody);
        expect(fourth.res.headers.get("content-type")).toBe(
          first.res.headers.get("content-type"),
        );

        // No token, but the cookie is refreshed all the same, or its absence
        // would say no email went out. It is the value the browser had, so the
        // last real email still works here.
        expect(
          fourth.setCookies.some((c) =>
            c.startsWith(`${SIGN_IN_BROWSER_COOKIE_NAME}=`),
          ),
        ).toBe(true);
        expect(browser.jar.get(SIGN_IN_BROWSER_COOKIE_NAME)).toBe(heldBefore);
      });

      test("fails plainly, and leaves no cookie, when the email can't be sent", async () => {
        spyOn(log, "error").mockImplementation(() => {});
        mail.failing = true;
        profile = profileFor("microsoft", { emailVerified: false });
        const browser = new Browser();

        const { res } = await browser.signInWith("microsoft");

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/login");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Something went wrong. Please try again.",
        });
        expect(browser.jar.has(SIGN_IN_BROWSER_COOKIE_NAME)).toBe(false);
      });
    });

    // Everything above drives a stand-in client. This one goes through the
    // real OIDC client to a fake issuer, to show the controller and the
    // client agree about what they pass each other.
    test("signs in through the real client against a fake issuer", async () => {
      enable("oidc");
      const issuer = CONFIGURED.oidc.OIDC_ISSUER;
      const base64url = (value: unknown): string =>
        Buffer.from(JSON.stringify(value)).toString("base64url");
      let nonce = "";

      wire = fakeFetch({
        [`${issuer}/.well-known/openid-configuration`]: () =>
          jsonResponse({
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
          }),
        [`${issuer}/token`]: () =>
          jsonResponse({
            access_token: "access-token",
            token_type: "Bearer",
            id_token: `${base64url({ alg: "RS256" })}.${base64url({
              iss: issuer,
              aud: CONFIGURED.oidc.OIDC_CLIENT_ID,
              exp: Math.floor(Date.now() / 1000) + 300,
              nonce,
              sub: "oidc-subject",
              email: "grace@example.com",
              email_verified: true,
            })}.sig`,
          }),
      });

      const browser = await new Browser().visit();
      const started = await browser.start("oidc");
      const authorize = new URL(started.res.headers.get("location") as string);
      nonce = authorize.searchParams.get("nonce") as string;

      expect(authorize.origin + authorize.pathname).toBe(`${issuer}/authorize`);
      expect(authorize.searchParams.get("redirect_uri")).toBe(
        `${ORIGIN}/auth/oauth/oidc/callback`,
      );

      const { res } = await browser.comeBack("oidc", {
        code: "real-code",
        state: authorize.searchParams.get("state") as string,
      });

      expect(res.headers.get("location")).toBe("/");
      expect((await sessionUser(browser.sessionId))?.email).toBe(
        "grace@example.com",
      );

      const sent = new URLSearchParams(wire.to(`${issuer}/token`)[0].body);
      expect(sent.get("code")).toBe("real-code");
      expect(pkceChallenge(sent.get("code_verifier") as string)).toBe(
        authorize.searchParams.get("code_challenge") as string,
      );
    });
  });

  describe("GET /auth/oauth/confirm", () => {
    beforeEach(() => enable("microsoft"));

    // Mail filters fetch every link they deliver. A fetch must not be what
    // redeems this one.
    test("does not spend the token, however often it is fetched", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      const scanner = new Browser();
      await scanner.openConfirm(link);
      await scanner.openConfirm(link);
      const { res } = await browser.openConfirm(link);

      expect(res.status).toBe(200);
      const tokens = await identityLinkTokens("claimed@example.com");
      expect(tokens).toHaveLength(1);
      expect(tokens[0].used_at).toBeNull();

      const user = await userByEmail("claimed@example.com");
      const identities = await identitiesOf(user?.id as string);
      expect(identities[0].confirmed_at).toBeNull();
    });

    test("carries the token, provider, destination and a CSRF field into the form", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(
        browser,
        "microsoft",
        "claimed@example.com",
        { next: "/todos" },
      );

      const { res } = await browser.openConfirm(link);
      const html = await res.text();

      expect(html).toContain("Finish signing in");
      expect(html).toContain(`action="${CONFIRM_PATH}"`);
      expect(html).toContain(`name="token" value="${link.token}"`);
      expect(html).toContain('name="provider" value="microsoft"');
      expect(html).toContain('name="next" value="/todos"');
      expect(html).toMatch(/name="_csrf" value="[^"]+"/);
    });

    test("hands a browser with no session one, so the form's token can verify", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      const fresh = new Browser();
      const { setCookies } = await fresh.openConfirm(link);

      expect(setCookies.some((c) => c.startsWith("session_id="))).toBe(true);
    });

    // Which browser this is comes out of the POST. Saying so here would mean
    // looking the token up on a GET.
    test("renders the same form in a browser that didn't start the sign-in", async () => {
      const { link } = await requestConfirmation(new Browser());

      const { res } = await new Browser().openConfirm(link);
      const html = await res.text();

      expect(res.status).toBe(200);
      expect(html).toContain(`action="${CONFIRM_PATH}"`);
      expect(html).toContain(`name="token" value="${link.token}"`);
    });

    test("renders the form for an unknown token without judging it", async () => {
      const { res } = await new Browser().openConfirm({
        token: "not-a-real-token",
        provider: "microsoft",
      });

      expect(res.status).toBe(200);
      expect(await res.text()).toContain('name="token"');
    });

    test("404s for a provider that isn't one", async () => {
      const { res } = await new Browser().openConfirm({
        token: "t",
        provider: "myspace",
      });

      expect(res.status).toBe(404);
    });

    test("404s with no provider named", async () => {
      const { res } = await new Browser().openConfirm({ token: "t" });

      expect(res.status).toBe(404);
    });

    test("sends a link with no token to /login", async () => {
      const browser = new Browser();

      const { res } = await browser.openConfirm({ provider: "microsoft" });

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/login");
      expect(browser.flash()?.type).toBe("error");
    });
  });

  describe("POST /auth/oauth/confirm", () => {
    beforeEach(() => enable("microsoft"));

    const SPENT = {
      type: "error",
      text: "This link has already been used or has expired. Sign in again.",
    } as const;

    const unspent = async (email = "claimed@example.com") => {
      const tokens = await identityLinkTokens(email);
      return (
        tokens.length > 0 &&
        tokens.every((t: { used_at: unknown }) => t.used_at === null)
      );
    };

    test("confirms the identity and signs in, in the browser that started", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);
      const before = browser.sessionId;

      const { res } = await browser.submitConfirm(link);

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/");

      const user = await sessionUser(browser.sessionId);
      expect(user?.email).toBe("claimed@example.com");
      expect(user?.email_verified_at).not.toBeNull();

      const identities = await identitiesOf(user?.id as string);
      expect(identities).toHaveLength(1);
      expect(identities[0].provider).toBe("microsoft");
      expect(identities[0].confirmed_at).not.toBeNull();

      // The session it arrived with is gone.
      expect(browser.sessionId).not.toBe(before);
      expect(await getSessionContextFromDB(before)).toBeNull();
    });

    test("lands on the destination the link carried", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(
        browser,
        "microsoft",
        "claimed@example.com",
        { next: "/cms/sign-in" },
      );

      const { res } = await browser.submitConfirm(link);

      expect(res.headers.get("location")).toBe("/cms/sign-in");
    });

    test("drops a destination on another origin", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      const { res } = await browser.submitConfirm({
        ...link,
        next: "//evil.example/cms",
      });

      expect(res.headers.get("location")).toBe("/");
    });

    // The attack the browser check exists for. An attacker's provider claims
    // the victim's address, so the victim is sent a genuine email. If the
    // victim's click could confirm it, the attacker's identity would be on the
    // victim's account.
    describe("in a browser that didn't start the sign-in", () => {
      test("shows a code, confirms nothing and signs nobody in", async () => {
        const { link } = await requestConfirmation(
          new Browser(),
          "microsoft",
          "victim@example.com",
        );

        const victim = await new Browser().visit();
        const { res } = await victim.submitConfirm(link);
        const html = await res.text();

        expect(res.status).toBe(200);
        expect(codeOn(html)).toMatch(/^\d{6}$/);
        expect(html).toContain("Never give this code to anyone");
        expect(html).not.toContain("<form");
        expect(await sessionUser(victim.sessionId)).toBeNull();

        const account = await userByEmail("victim@example.com");
        const identities = await identitiesOf(account?.id as string);
        expect(identities[0].confirmed_at).toBeNull();
      });

      test("the code confirms the identity in the browser that started", async () => {
        const laptop = new Browser();
        const { link } = await requestConfirmation(laptop);

        const phone = await new Browser().visit();
        const shown = await phone.submitConfirm(link);
        const code = codeOn(await shown.res.text());

        const { res } = await laptop.enterCode({ code, next: "/todos" });

        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/todos");
        const user = await sessionUser(laptop.sessionId);
        expect(user?.email).toBe("claimed@example.com");
        const identities = await identitiesOf(user?.id as string);
        expect(identities).toHaveLength(1);
        expect(identities[0].confirmed_at).not.toBeNull();
        // The phone only ever saw the code.
        expect(await sessionUser(phone.sessionId)).toBeNull();
      });

      test("the code is worth nothing in the browser that was shown it", async () => {
        const { link } = await requestConfirmation(new Browser());

        // With a cookie of its own, as if it had a sign-in under way.
        const other = await new Browser().visit();
        other.jar.set(
          SIGN_IN_BROWSER_COOKIE_NAME,
          identifySignInBrowser(createBunRequest(`${ORIGIN}/login`)).value,
        );
        const shown = await other.submitConfirm(link);
        const code = codeOn(await shown.res.text());

        await other.enterCode({ code });

        expect(await sessionUser(other.sessionId)).toBeNull();
        const account = await userByEmail("claimed@example.com");
        const identities = await identitiesOf(account?.id as string);
        expect(identities[0].confirmed_at).toBeNull();
      });

      test("a cookie the visitor made up is no better than none", async () => {
        for (const forged of ["x", "0".repeat(64), "A".repeat(43)]) {
          const { link } = await requestConfirmation(
            new Browser(),
            "microsoft",
            `victim-${forged.length}@example.com`,
          );
          const victim = await new Browser().visit();
          victim.jar.set(SIGN_IN_BROWSER_COOKIE_NAME, forged);

          const { res } = await victim.submitConfirm(link);

          expect(res.status).toBe(200);
          expect(await sessionUser(victim.sessionId)).toBeNull();
        }
      });
    });

    // Login CSRF: a cross-site auto-submit must not be able to drop a visitor
    // into a session.
    test("rejects a submission with no CSRF token, and spends nothing", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      const { res } = await browser.submitConfirm(link, { csrf: false });

      expect(res.status).toBe(403);
      expect(await unspent()).toBe(true);
    });

    test("rejects a submission from another origin, and spends nothing", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      const { res } = await browser.submitConfirm(link, {
        origin: "https://evil.example",
      });

      expect(res.status).toBe(403);
      expect(await unspent()).toBe(true);
    });

    test("a link works once", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      await browser.submitConfirm(link);

      // Signed out, in the same browser: it still has the cookie.
      const again = await new Browser().visit();
      again.jar.set(
        SIGN_IN_BROWSER_COOKIE_NAME,
        browser.jar.get(SIGN_IN_BROWSER_COOKIE_NAME) as string,
      );
      const { res } = await again.submitConfirm(link);

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/login");
      expect(again.flash()).toEqual(SPENT);
      expect(await sessionUser(again.sessionId)).toBeNull();
    });

    test("refuses an expired link", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);
      await db`
        UPDATE user_tokens
        SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 minute'
        WHERE type = 'identity_link'
      `;

      const { res } = await browser.submitConfirm(link);

      expect(res.headers.get("location")).toBe("/login");
      expect(browser.flash()).toEqual(SPENT);
      expect(await sessionUser(browser.sessionId)).toBeNull();
    });

    // The form says which provider, and nothing else about the identity. A
    // form that names the wrong one confirms nothing.
    test("confirms nothing when the form names a different provider", async () => {
      enable("google");
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      const { res } = await browser.submitConfirm({
        ...link,
        provider: "google",
      });

      expect(res.headers.get("location")).toBe("/login");
      expect(browser.flash()).toEqual(SPENT);
      expect(await sessionUser(browser.sessionId)).toBeNull();

      const user = await userByEmail("claimed@example.com");
      const identities = await identitiesOf(user?.id as string);
      expect(identities[0].confirmed_at).toBeNull();
    });

    test("404s for a provider that isn't one, and spends nothing", async () => {
      const browser = new Browser();
      const { link } = await requestConfirmation(browser);

      const { res } = await browser.submitConfirm({
        ...link,
        provider: "myspace",
      });

      expect(res.status).toBe(404);
      expect(await unspent()).toBe(true);
    });

    test("sends a submission with no token to /login", async () => {
      const browser = await new Browser().visit();

      const { res } = await browser.submitConfirm({ provider: "microsoft" });

      expect(res.headers.get("location")).toBe("/login");
      expect(browser.flash()).toEqual(SPENT);
    });
  });

  describe("POST /auth/oauth/:provider/disconnect", () => {
    beforeEach(() => enable("google", "github"));

    const withIdentity = async (email = "owner@example.com") => {
      const user = await provenUser(email);
      await resolveIdentity(
        profileFor("google"),
        "connect",
        identifySignInBrowser(createBunRequest(`${ORIGIN}/account`)),
        user.id,
      );

      return { user, browser: await new Browser().signInAs(user.id) };
    };

    test("removes the identity, tells the account's address and returns to /account", async () => {
      const { user, browser } = await withIdentity();

      const { res } = await browser.disconnect("google");

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/account");
      expect(browser.flash()).toEqual({
        type: "success",
        text: "Google was disconnected.",
      });
      expect(await identitiesOf(user.id)).toHaveLength(0);

      expect(mail.sent).toHaveLength(1);
      expect(mail.sent[0].to.email).toBe("owner@example.com");
      expect(mail.sent[0].subject).toBe(
        "Google was disconnected from your account",
      );
    });

    test("still disconnects when the notice can't be sent", async () => {
      spyOn(log, "error").mockImplementation(() => {});
      const { user, browser } = await withIdentity();
      mail.failing = true;

      await browser.disconnect("google");

      expect(browser.flash()?.type).toBe("success");
      expect(await identitiesOf(user.id)).toHaveLength(0);
    });

    test("refuses a submission with no CSRF token", async () => {
      const { user, browser } = await withIdentity();

      const { res } = await browser.disconnect("google", { csrf: false });

      expect(res.status).toBe(403);
      expect(await identitiesOf(user.id)).toHaveLength(1);
    });

    test("sends a signed-out visitor to /login", async () => {
      const { user } = await withIdentity();
      const guest = await new Browser().visit();

      const { res } = await guest.disconnect("google");

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/login");
      expect(await identitiesOf(user.id)).toHaveLength(1);
    });

    test("only ever touches the signed-in user's own identity", async () => {
      const { user } = await withIdentity();
      const other = await findOrCreateUser("other@example.com");
      const browser = await new Browser().signInAs(other.id);

      await browser.disconnect("google");

      expect(browser.flash()).toEqual({
        type: "error",
        text: "Google wasn't connected.",
      });
      expect(await identitiesOf(user.id)).toHaveLength(1);
      expect(mail.sent).toHaveLength(0);
    });

    test("says so when the provider wasn't connected", async () => {
      const { user, browser } = await withIdentity();

      const { res } = await browser.disconnect("github");

      expect(res.headers.get("location")).toBe("/account");
      expect(browser.flash()).toEqual({
        type: "error",
        text: "GitHub wasn't connected.",
      });
      expect(await identitiesOf(user.id)).toHaveLength(1);
      expect(mail.sent).toHaveLength(0);
    });

    describe("in password mode", () => {
      beforeEach(() => {
        process.env.AUTH_MODE = "password";
      });

      // The page hides the button in this case. That is cosmetic: a hand-made
      // POST gets here anyway, and has to be turned away.
      test("refuses to remove the account's only way in", async () => {
        const { user, browser } = await withIdentity();

        const { res } = await browser.disconnect("google");

        expect(res.headers.get("location")).toBe("/account");
        expect(browser.flash()).toEqual({
          type: "error",
          text: "Set a password before disconnecting Google.",
        });
        expect(await identitiesOf(user.id)).toHaveLength(1);
        expect(mail.sent).toHaveLength(0);
      });

      test("allows it once the account has a password", async () => {
        const signedUp = await signUpWithPassword(
          "owner@example.com",
          "correct-horse-battery",
        );
        if (!signedUp.success) throw new Error("seed failed");
        // Connecting needs a proven address.
        await db`
          UPDATE users SET email_verified_at = CURRENT_TIMESTAMP
          WHERE id = ${signedUp.user.id}
        `;
        await resolveIdentity(
          profileFor("google"),
          "connect",
          identifySignInBrowser(createBunRequest(`${ORIGIN}/account`)),
          signedUp.user.id,
        );
        const browser = await new Browser().signInAs(signedUp.user.id);

        await browser.disconnect("google");

        expect(browser.flash()?.type).toBe("success");
        expect(await identitiesOf(signedUp.user.id)).toHaveLength(0);
      });

      test("doesn't blame a missing password when there was nothing to disconnect", async () => {
        const { browser } = await withIdentity();

        await browser.disconnect("github");

        expect(browser.flash()?.text).toBe("GitHub wasn't connected.");
      });
    });
  });

  // The route table is static, so these go through a real server: which
  // pattern Bun picks, and which methods each one answers, can't be seen by
  // calling a controller.
  describe("routes", () => {
    const serve = async () => {
      const { appRoutes } = await import("../../routes/app");
      const server = Bun.serve({ port: 0, routes: appRoutes });
      const request = (path: string, method = "GET") =>
        Bun.fetch(`http://localhost:${server.port}${path}`, {
          method,
          redirect: "manual",
        });

      return { server, request };
    };

    // "/auth/oauth/confirm" also fits "/auth/oauth/:provider", which answers
    // POST only. Had that pattern won, this GET would be a 405.
    test("the confirm page is not taken for a provider called confirm", async () => {
      enable("microsoft");
      const { server, request } = await serve();

      try {
        const res = await request(
          `${CONFIRM_PATH}?token=abc&provider=microsoft`,
        );

        expect(res.status).toBe(200);
        expect(await res.text()).toContain("Finish signing in");
      } finally {
        await server.stop(true);
      }
    });

    test("each route answers only its own methods", async () => {
      enable("google");
      const { server, request } = await serve();

      try {
        const start = await request("/auth/oauth/google");
        expect(start.status).toBe(405);
        expect(start.headers.get("allow")).toBe("POST");

        const callback = await request("/auth/oauth/google/callback", "POST");
        expect(callback.status).toBe(405);
        expect(callback.headers.get("allow")).toBe("GET, HEAD");

        const disconnect = await request("/auth/oauth/google/disconnect");
        expect(disconnect.status).toBe(405);
        expect(disconnect.headers.get("allow")).toBe("POST");

        const confirm = await request(CONFIRM_PATH, "PUT");
        expect(confirm.status).toBe(405);
        expect(confirm.headers.get("allow")).toBe("GET, HEAD, POST");
      } finally {
        await server.stop(true);
      }
    });

    // "confirm" in the provider position of the longer patterns is just a
    // name that isn't a provider.
    test("a callback for a provider called confirm is a 404", async () => {
      enable("google");
      const { server, request } = await serve();

      try {
        const res = await request("/auth/oauth/confirm/callback");

        expect(res.status).toBe(404);
      } finally {
        await server.stop(true);
      }
    });
  });
});
