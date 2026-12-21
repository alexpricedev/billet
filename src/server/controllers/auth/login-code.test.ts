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
import {
  createBunRequest,
  findSetCookie,
  getSetCookieHeaders,
} from "../../test-utils/bun-request";
import { testDatabase } from "../../test-utils/database";
import { cleanupTestData } from "../../test-utils/helpers";

const connection = testDatabase();

// Transactions fail while this is set. Redeeming a code is the only one here,
// so everything the request does before it still works.
let transactionsFail = false;

const database = new Proxy(connection, {
  get: (target, key) =>
    key === "begin" && transactionsFail
      ? () => Promise.reject(new Error("down"))
      : Reflect.get(target, key),
});

mock.module("../../services/database", () => ({
  get db() {
    return database;
  },
}));

import { createMagicLink, verifyMagicLink } from "../../services/auth";
import { createCsrfToken } from "../../services/csrf";
import { db } from "../../services/database";
import { log } from "../../services/logger";
import {
  createAuthenticatedSession,
  createGuestSession,
  getSessionContextFromDB,
} from "../../services/sessions";
import {
  identifySignInBrowser,
  SIGN_IN_BROWSER_COOKIE_NAME,
} from "../../services/sign-in-browser";
import { authFormPost, staleCsrfToken } from "../../test-utils/auth-form";
import { login } from "./login";
import { loginCode } from "./login-code";

const ORIGIN = process.env.APP_URL as string;
const PATH = "/login/code";
const NOT_STARTED_HERE =
  "This browser didn't start a sign-in. Request a new link.";
const WRONG =
  "That code is wrong or has expired. Check it, or request a new link.";

const browser = identifySignInBrowser(createBunRequest(`${ORIGIN}/login`));

/** A code waiting for `browser`, and the account it signs in to. */
const shownCode = async (email = "ada@example.com") => {
  const { user, rawToken } = await createMagicLink(email, browser);
  const result = await verifyMagicLink(rawToken, null);
  if (!("code" in result)) throw new Error("expected a code");
  return { user, code: result.code.code };
};

const cookieHeader = (cookies: Record<string, string | null>) =>
  Object.entries(cookies)
    .filter(([, value]) => value !== null)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");

const post = async (
  fields: Record<string, string>,
  options: {
    sessionId?: string;
    browser?: string | null;
    csrf?: string | false;
    origin?: string;
  } = {},
) => {
  const sessionId = options.sessionId ?? (await createGuestSession());
  const body = new URLSearchParams(fields);
  if (options.csrf !== false) {
    body.set(
      "_csrf",
      options.csrf ?? (await createCsrfToken(sessionId, "POST", PATH)),
    );
  }

  const req = createBunRequest(`${ORIGIN}${PATH}`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      Origin: options.origin ?? ORIGIN,
      cookie: cookieHeader({
        session_id: sessionId,
        [SIGN_IN_BROWSER_COOKIE_NAME]:
          options.browser === undefined ? browser.value : options.browser,
      }),
    },
    body: body.toString(),
  });

  return { req, res: await loginCode.create(req), sessionId };
};

const get = async (
  query = "",
  cookies: Record<string, string | null> = {
    [SIGN_IN_BROWSER_COOKIE_NAME]: browser.value,
  },
) => {
  const req = createBunRequest(`${ORIGIN}${PATH}${query}`, {
    headers: { cookie: cookieHeader(cookies) },
  });
  const res = await loginCode.index(req);
  return { req, res, html: res.status === 200 ? await res.text() : "" };
};

const setCookieValue = (req: BunRequest, name: string): string | undefined =>
  findSetCookie(req, name)?.match(new RegExp(`${name}=([^;]+)`))?.[1];

/** What the form says after the redirect a failed try leaves. */
const errorShown = async (req: BunRequest): Promise<string> => {
  const flash = setCookieValue(req, "flash_state");
  if (!flash) throw new Error("no flash was left");
  const { html } = await get("", {
    flash_state: flash,
    [SIGN_IN_BROWSER_COOKIE_NAME]: browser.value,
  });
  return html;
};

const failedAttempts = async (): Promise<number> => {
  const rows = await db`
    SELECT failed_attempts FROM user_tokens WHERE type = 'login_code'
  `;
  return rows[0].failed_attempts;
};

describe("Login Code Controller", () => {
  beforeEach(async () => {
    await cleanupTestData(db);
    clearRateLimitLog();
  });

  afterEach(() => {
    transactionsFail = false;
    process.env.AUTH_MODE = "magic-link";
    process.env.TEAMS_ENABLED = "false";
    delete process.env.GITHUB_CLIENT_ID;
    delete process.env.GITHUB_CLIENT_SECRET;
    mock.restore();
  });

  afterAll(async () => {
    await connection.end();
    mock.restore();
  });

  describe("GET /login/code", () => {
    test("shows the form in the browser that asked, with a session to back it", async () => {
      const { req, res, html } = await get("?next=/todos");

      expect(res.status).toBe(200);
      expect(html).toContain(`action="${PATH}"`);
      expect(html).toContain('name="code"');
      expect(html).toContain('name="next" value="/todos"');
      expect(html).toMatch(/name="_csrf" value="[^"]+"/);
      expect(html).toContain('href="/login?next=%2Ftodos"');
      expect(findSetCookie(req, "session_id")).toBeDefined();
    });

    test("a browser that never asked is told so, and given no form", async () => {
      const { res, html } = await get("", {});

      expect(res.status).toBe(200);
      expect(html).toContain(NOT_STARTED_HERE);
      expect(html).not.toContain('name="code"');
      expect(html).toContain('href="/login"');
    });

    // The same page before and after the link has been opened, or it would say
    // when the owner had opened their email.
    test("doesn't say whether there is a code to enter", async () => {
      const strip = (html: string) =>
        html.replace(/name="_csrf" value="[^"]+"/, "");

      const before = await get();
      await shownCode();
      const after = await get();

      expect(strip(after.html)).toBe(strip(before.html));
    });

    test("drops a destination on another origin", async () => {
      const { html } = await get("?next=//evil.example");

      expect(html).not.toContain("evil.example");
    });

    test("sends a signed-in visitor on", async () => {
      const { user } = await createMagicLink("in@example.com", browser);
      const { res } = await get("", {
        session_id: await createAuthenticatedSession(user.id),
      });

      expect(res.status).toBe(303);
    });
  });

  describe("POST /login/code", () => {
    test("signs in the browser that asked and replaces its session", async () => {
      const { user, code } = await shownCode();

      const { req, res, sessionId } = await post({ code });

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/");
      const issued = setCookieValue(req, "session_id") as string;
      expect(issued).not.toBe(sessionId);
      expect((await getSessionContextFromDB(issued))?.user?.id).toBe(user.id);
      expect(await getSessionContextFromDB(sessionId)).toBeNull();
    });

    test("takes the code with a gap or a dash in it", async () => {
      for (const separator of [" ", "-"]) {
        const { code } = await shownCode();

        const { res } = await post({
          code: ` ${code.slice(0, 3)}${separator}${code.slice(3)} `,
        });

        expect(res.headers.get("location")).toBe("/");
      }
    });

    test("lands on the destination", async () => {
      const { code } = await shownCode();

      const { res } = await post({ code, next: "/cms/sign-in" });

      expect(res.headers.get("location")).toBe("/cms/sign-in");
    });

    test("drops a destination on another origin", async () => {
      const { code } = await shownCode();

      const { res } = await post({ code, next: "//evil.example" });

      expect(res.headers.get("location")).toBe("/");
    });

    test("sends someone with no team to /team, as a link does", async () => {
      process.env.TEAMS_ENABLED = "true";
      const { code } = await shownCode();

      const { res } = await post({ code });

      expect(res.headers.get("location")).toBe("/team");
    });

    test("a wrong code goes back to the form and keeps the destination", async () => {
      const { code } = await shownCode();
      const wrong = code === "000000" ? "000001" : "000000";

      const { req, res } = await post({ code: wrong, next: "/todos" });

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/login/code?next=%2Ftodos");
      expect(await errorShown(req)).toContain(WRONG);
      expect(findSetCookie(req, "session_id")).toBeUndefined();
    });

    test("the fifth wrong code kills it, and says to ask for a new link", async () => {
      const { code } = await shownCode();
      const wrong = code === "000000" ? "000001" : "000000";

      for (let i = 0; i < 4; i++) {
        const { req } = await post({ code: wrong });
        expect(await errorShown(req)).toContain(WRONG);
      }
      const fifth = await post({ code: wrong });
      expect(await errorShown(fifth.req)).toContain(
        "That was too many wrong tries, so the code no longer works. Request a new link.",
      );

      const { req, res } = await post({ code });
      expect(res.headers.get("location")).toBe(PATH);
      expect(findSetCookie(req, "session_id")).toBeUndefined();
    });

    test("something that isn't six digits costs no try", async () => {
      await shownCode();

      for (const code of ["", "12345", "1234567", "abcdef"]) {
        const { req } = await post({ code });
        expect(await errorShown(req)).toContain("Enter the 6-digit code.");
      }

      expect(await failedAttempts()).toBe(0);
    });

    test("with no cookie, goes to the page that says why", async () => {
      const { code } = await shownCode();

      const { req, res } = await post({ code }, { browser: null });

      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe(PATH);
      expect(getSetCookieHeaders(req)).toHaveLength(0);
      expect(await failedAttempts()).toBe(0);
    });

    // Without the check, a stranger's page could sign a visitor in to an
    // account that isn't theirs, which is half of what the code is for.
    test("refuses a missing token and another origin, counting nothing", async () => {
      const { code } = await shownCode();

      const missing = await post({ code }, { csrf: false });
      const elsewhere = await post(
        { code },
        { origin: "https://evil.example" },
      );

      expect(missing.res.status).toBe(403);
      expect(elsewhere.res.status).toBe(403);
      expect(await failedAttempts()).toBe(0);
    });

    test("recovers from a page left open too long", async () => {
      const { code } = await shownCode();
      const sessionId = await createGuestSession();

      const { req, res } = await post(
        { code, next: "/todos" },
        { sessionId, csrf: await staleCsrfToken(sessionId, PATH) },
      );

      expect(res.headers.get("location")).toBe("/login/code?next=%2Ftodos");
      expect(await errorShown(req)).toContain("This page expired");
    });

    test("is rate limited per address", async () => {
      for (let i = 0; i < 10; i++) {
        expect((await post({ code: "000000" })).res.status).toBe(303);
      }

      expect((await post({ code: "000000" })).res.status).toBe(429);
    });

    // The page has just told them to.
    test("leaves room to ask for a new link after the last try", async () => {
      const ask = async () => {
        const formData = new FormData();
        formData.append("email", "ada@example.com");
        return login.create(await authFormPost("/login", formData));
      };
      await ask();
      for (let i = 0; i < 5; i++) await post({ code: "000000" });

      expect((await ask()).status).toBe(303);
    });

    test("says something went wrong when it did", async () => {
      spyOn(log, "error").mockImplementation(() => {});
      const { code } = await shownCode();
      transactionsFail = true;

      const { req } = await post({ code });

      expect(await errorShown(req)).toContain("Something went wrong.");
    });
  });

  // Password mode sends no magic link. Social sign-in can be on beside it, and
  // its confirmation email turns into a code the same way.
  describe("in password mode", () => {
    beforeEach(() => {
      process.env.AUTH_MODE = "password";
    });

    test("404s with no provider enabled", async () => {
      expect((await get()).res.status).toBe(404);
      expect((await post({ code: "123456" })).res.status).toBe(404);
    });

    test("answers with one enabled", async () => {
      process.env.GITHUB_CLIENT_ID = "id";
      process.env.GITHUB_CLIENT_SECRET = "secret";

      expect((await get()).res.status).toBe(200);
      expect((await post({ code: "123456" })).res.status).toBe(303);
    });
  });
});
