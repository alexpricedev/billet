import { describe, expect, test } from "bun:test";
import { createBunRequest, findSetCookie } from "../test-utils/bun-request";
import {
  describeUserAgent,
  identifySignInBrowser,
  rememberSignInBrowser,
  SIGN_IN_BROWSER_COOKIE_NAME,
  signInBrowserHash,
} from "./sign-in-browser";

const URL_BASE = "http://localhost:3000/login";

const requestWith = (cookie?: string, userAgent?: string) =>
  createBunRequest(URL_BASE, {
    headers: {
      ...(cookie ? { cookie: `${SIGN_IN_BROWSER_COOKIE_NAME}=${cookie}` } : {}),
      ...(userAgent ? { "user-agent": userAgent } : {}),
    },
  });

describe("sign-in browser cookie", () => {
  test("is named after the session cookie", () => {
    expect(SIGN_IN_BROWSER_COOKIE_NAME).toBe("session_id_signin");
  });

  test("a browser with none gets one, httpOnly and as long-lived as a link", () => {
    const req = requestWith();

    const browser = rememberSignInBrowser(req);

    const header = findSetCookie(req, SIGN_IN_BROWSER_COOKIE_NAME);
    expect(header).toContain(`=${browser.value};`);
    expect(header).toContain("HttpOnly");
    expect(header).toContain("SameSite=Lax");
    expect(header).toContain("Path=/");
    expect(header).toContain("Max-Age=900");
  });

  // Several links asked for from one browser all have to work in it.
  test("a browser that has one keeps it, with its lifetime refreshed", () => {
    const { value, hash } = identifySignInBrowser(requestWith());
    const req = requestWith(value);

    expect(rememberSignInBrowser(req).hash).toBe(hash);

    const header = findSetCookie(req, SIGN_IN_BROWSER_COOKIE_NAME);
    expect(header).toContain(`=${value};`);
    expect(header).toContain("Max-Age=900");
  });

  // A double-clicked button sends two requests before either answer sets the
  // cookie. The browser keeps one, and both links have to belong to it.
  test("requests sent at once from one session agree on a new value", () => {
    const from = (sessionId: string) =>
      identifySignInBrowser(
        createBunRequest(URL_BASE, {
          headers: { cookie: `session_id=${sessionId}` },
        }),
      ).value;

    expect(from("one")).toBe(from("one"));
    expect(from("one")).not.toBe(from("two"));
    // And it is a value the next request will be believed about.
    expect(signInBrowserHash(requestWith(from("one")))).not.toBeNull();
  });

  test("a value we never issued is replaced, and counts as no cookie", () => {
    for (const forged of ["x", "a".repeat(42), "a".repeat(44), "a.b"]) {
      const req = requestWith(forged);

      expect(signInBrowserHash(req)).toBeNull();
      expect(identifySignInBrowser(req).value).not.toBe(forged);
    }
  });

  test("identifying a browser sets nothing", () => {
    const req = requestWith();

    identifySignInBrowser(req);

    expect(findSetCookie(req, SIGN_IN_BROWSER_COOKIE_NAME)).toBeUndefined();
  });

  test("the hash is stable, differs per browser and is not the value", () => {
    const one = identifySignInBrowser(requestWith());
    const two = identifySignInBrowser(requestWith());

    expect(signInBrowserHash(requestWith(one.value))).toBe(one.hash);
    expect(one.hash).not.toBe(two.hash);
    expect(one.hash).not.toContain(one.value);
  });

  test("no cookie, no hash", () => {
    expect(signInBrowserHash(requestWith())).toBeNull();
  });
});

describe("describeUserAgent", () => {
  const MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)";
  const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
  const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X)";
  const ANDROID = "Mozilla/5.0 (Linux; Android 10; K)";
  const KIT = "AppleWebKit/537.36 (KHTML, like Gecko)";

  const cases: [string, string][] = [
    [`${MAC} ${KIT} Chrome/143.0.0.0 Safari/537.36`, "Chrome on macOS"],
    [
      `${WINDOWS} ${KIT} Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0`,
      "Edge on Windows",
    ],
    [
      `${WINDOWS} ${KIT} Chrome/142.0.0.0 Safari/537.36 OPR/125.0.0.0`,
      "Opera on Windows",
    ],
    [
      `${MAC} AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15`,
      "Safari on macOS",
    ],
    [
      `${IPHONE} AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1`,
      "Safari on iPhone",
    ],
    [
      `${IPHONE} AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.0.0 Mobile/15E148 Safari/604.1`,
      "Chrome on iPhone",
    ],
    [
      `${ANDROID} ${KIT} Chrome/143.0.0.0 Mobile Safari/537.36`,
      "Chrome on Android",
    ],
    [
      `${ANDROID} ${KIT} SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36`,
      "Samsung Internet on Android",
    ],
    [
      "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
      "Firefox on Linux",
    ],
    // An in-app browser names the system and no browser anyone would know.
    [
      `${IPHONE} AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148`,
      "a browser on iPhone",
    ],
  ];

  for (const [userAgent, label] of cases) {
    test(label, () => {
      expect(describeUserAgent(userAgent)).toBe(label);
    });
  }

  test("says nothing about a client it doesn't recognise", () => {
    expect(describeUserAgent(null)).toBeNull();
    expect(describeUserAgent("")).toBeNull();
    expect(describeUserAgent("curl/8.7.1")).toBeNull();
  });

  // It is shown to a stranger next to a code, so the client can't choose it.
  test("never repeats what the client wrote", () => {
    expect(
      describeUserAgent("Billet Support <b>call us</b> Chrome/1 Windows"),
    ).toBe("Chrome on Windows");
  });
});
