import { afterEach, describe, expect, setSystemTime, test } from "bun:test";
import type { BunRequest } from "bun";
import { createBunRequest, findSetCookie } from "../../test-utils/bun-request";
import { computeHMAC } from "../../utils/crypto";
import {
  OAUTH_STATE_COOKIE_NAME,
  type OAuthStateInput,
  pkceChallenge,
  takeOAuthState,
  writeOAuthState,
} from "./state";

const START_URL = "http://localhost:3000/auth/oauth/google";
const CALLBACK_URL = "http://localhost:3000/auth/oauth/google/callback";

const USER_ID = "7f0c1c4e-3b1a-4b0e-9c57-2f5f0d0a9b11";
const OTHER_USER_ID = "0b9f2a6d-8f43-4d0c-b6a1-9d0c2e7f5a22";

const SIGN_IN: OAuthStateInput = { provider: "google", intent: "sign-in" };

// The start half of a flow: what the browser would be holding, and what the
// provider would be sent.
const start = (input: OAuthStateInput = SIGN_IN) => {
  const req = createBunRequest(START_URL, { method: "POST" });
  const challenge = writeOAuthState(req, input);
  const cookie = req.cookies.get(OAUTH_STATE_COOKIE_NAME) as string;
  return { req, challenge, cookie };
};

// The callback half: the provider's redirect, carrying the cookie.
const callback = (cookie: string | null, state: string | null): BunRequest => {
  const url = state
    ? `${CALLBACK_URL}?code=abc&state=${encodeURIComponent(state)}`
    : `${CALLBACK_URL}?code=abc`;
  return createBunRequest(
    url,
    cookie
      ? { headers: { cookie: `${OAUTH_STATE_COOKIE_NAME}=${cookie}` } }
      : {},
  );
};

const expectDeleted = (req: BunRequest): void => {
  expect(findSetCookie(req, OAUTH_STATE_COOKIE_NAME)).toBe(
    `${OAUTH_STATE_COOKIE_NAME}=; Max-Age=0`,
  );
};

const payloadOf = (cookie: string): Record<string, unknown> =>
  JSON.parse(cookie.slice(cookie.indexOf(".") + 1));

// Re-sign a payload the way state.ts does, to build cookies the server could
// have written but didn't.
const sign = (payload: Record<string, unknown>): string => {
  const json = JSON.stringify(payload);
  return `${computeHMAC(`oauth-state:${json}`)}.${json}`;
};

const NODE_ENV = process.env.NODE_ENV;

afterEach(() => {
  setSystemTime();
  process.env.NODE_ENV = NODE_ENV;
});

describe("writeOAuthState", () => {
  test("names the cookie after the session cookie", () => {
    expect(OAUTH_STATE_COOKIE_NAME).toBe("session_id_oauth");
  });

  test("sets a ten-minute httpOnly, SameSite=Lax cookie on path /", () => {
    const { req } = start();
    const header = findSetCookie(req, OAUTH_STATE_COOKIE_NAME) as string;

    expect(header).toContain("; HttpOnly");
    expect(header).toContain("; SameSite=Lax");
    expect(header).toContain("; Path=/");
    expect(header).toContain("; Max-Age=600");
    expect(header).not.toContain("; Secure");
  });

  test("marks the cookie Secure in production", () => {
    process.env.NODE_ENV = "production";

    const { req } = start();

    expect(findSetCookie(req, OAUTH_STATE_COOKIE_NAME)).toContain("; Secure");
  });

  test("returns the state, the nonce and the S256 challenge of the stored verifier", () => {
    const { challenge, cookie } = start();
    const stored = payloadOf(cookie);

    expect(challenge.state).toBe(stored.state as string);
    expect(challenge.nonce).toBe(stored.nonce as string);
    expect(challenge.codeChallenge).toBe(
      pkceChallenge(stored.codeVerifier as string),
    );
    expect(challenge).not.toHaveProperty("codeVerifier");
  });

  test("the verifier is 32 random bytes, base64url", () => {
    const { cookie } = start();
    const verifier = payloadOf(cookie).codeVerifier as string;

    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(verifier, "base64url")).toHaveLength(32);
  });

  test("every flow gets its own state, nonce and verifier", () => {
    const first = payloadOf(start().cookie);
    const second = payloadOf(start().cookie);

    expect(first.state).not.toBe(second.state);
    expect(first.nonce).not.toBe(second.nonce);
    expect(first.codeVerifier).not.toBe(second.codeVerifier);
    expect(first.state).not.toBe(first.nonce);
  });

  test("sanitises next before it is stored", () => {
    expect(
      payloadOf(start({ ...SIGN_IN, next: "/a/../team" }).cookie).next,
    ).toBe("/team");
    expect(
      payloadOf(start({ ...SIGN_IN, next: "https://evil.example" }).cookie)
        .next,
    ).toBeNull();
    expect(
      payloadOf(start({ ...SIGN_IN, next: "//evil.example" }).cookie).next,
    ).toBeNull();
    expect(payloadOf(start(SIGN_IN).cookie).next).toBeNull();
  });
});

describe("pkceChallenge", () => {
  // The worked example in RFC 7636 Appendix B.
  test("matches the RFC 7636 test vector", () => {
    expect(pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    );
  });
});

describe("takeOAuthState", () => {
  test("returns what the callback needs when everything matches", () => {
    const { challenge, cookie } = start({ ...SIGN_IN, next: "/team" });
    const req = callback(cookie, challenge.state);

    const result = takeOAuthState(req, "google");

    expect(result).toEqual({
      ok: true,
      state: {
        provider: "google",
        intent: "sign-in",
        userId: null,
        nonce: challenge.nonce,
        codeVerifier: payloadOf(cookie).codeVerifier as string,
        next: "/team",
      },
    });
    expectDeleted(req);
  });

  test("missing: no cookie", () => {
    const req = callback(null, "anything");

    expect(takeOAuthState(req, "google")).toEqual({
      ok: false,
      reason: "missing",
    });
  });

  test("tampered: the payload was edited", () => {
    const { challenge, cookie } = start();
    const edited = cookie.replace('"intent":"sign-in"', '"intent":"connect"');
    expect(edited).not.toBe(cookie);
    const req = callback(edited, challenge.state);

    expect(takeOAuthState(req, "google")).toEqual({
      ok: false,
      reason: "tampered",
    });
    expectDeleted(req);
  });

  test("tampered: the signature is not one at all", () => {
    const { challenge, cookie } = start();
    const payload = cookie.slice(cookie.indexOf(".") + 1);

    for (const forged of [`nope.${payload}`, payload, "garbage"]) {
      const req = callback(forged, challenge.state);

      expect(takeOAuthState(req, "google")).toEqual({
        ok: false,
        reason: "tampered",
      });
      expectDeleted(req);
    }
  });

  // Flash cookies are signed with the same pepper. Without the signing prefix
  // this one would verify.
  test("tampered: a payload signed the way a flash cookie is", () => {
    const { challenge, cookie } = start();
    const payload = cookie.slice(cookie.indexOf(".") + 1);
    const req = callback(`${computeHMAC(payload)}.${payload}`, challenge.state);

    expect(takeOAuthState(req, "google")).toEqual({
      ok: false,
      reason: "tampered",
    });
  });

  test("tampered: a correctly signed payload of the wrong shape", () => {
    const { challenge, cookie } = start();
    const { codeVerifier: _dropped, ...rest } = payloadOf(cookie);
    const req = callback(sign(rest), challenge.state);

    expect(takeOAuthState(req, "google")).toEqual({
      ok: false,
      reason: "tampered",
    });
  });

  test("state-mismatch: the callback carries a different state", () => {
    const { cookie } = start();
    const other = start();
    const req = callback(cookie, other.challenge.state);

    expect(takeOAuthState(req, "google")).toEqual({
      ok: false,
      reason: "state-mismatch",
    });
    expectDeleted(req);
  });

  test("state-mismatch: the callback carries no state", () => {
    const { cookie } = start();
    const req = callback(cookie, null);

    expect(takeOAuthState(req, "google")).toEqual({
      ok: false,
      reason: "state-mismatch",
    });
    expectDeleted(req);
  });

  test("provider-mismatch: the flow was started for another provider", () => {
    const { challenge, cookie } = start();
    const req = callback(cookie, challenge.state);

    expect(takeOAuthState(req, "github")).toEqual({
      ok: false,
      reason: "provider-mismatch",
    });
    expectDeleted(req);
  });

  test("expired: ten minutes after it was issued", () => {
    const issuedAt = new Date("2026-12-20T12:00:00Z");
    setSystemTime(issuedAt);
    const { challenge, cookie } = start();

    setSystemTime(new Date(issuedAt.getTime() + 10 * 60 * 1000 - 1));
    expect(takeOAuthState(callback(cookie, challenge.state), "google").ok).toBe(
      true,
    );

    setSystemTime(new Date(issuedAt.getTime() + 10 * 60 * 1000));
    const req = callback(cookie, challenge.state);
    expect(takeOAuthState(req, "google")).toEqual({
      ok: false,
      reason: "expired",
    });
    expectDeleted(req);
  });

  test("connect: comes back to the user who started it", () => {
    const { challenge, cookie } = start({
      provider: "google",
      intent: "connect",
      userId: USER_ID,
    });

    const result = takeOAuthState(
      callback(cookie, challenge.state),
      "google",
      USER_ID,
    );

    expect(result.ok && result.state.intent).toBe("connect");
    expect(result.ok && result.state.userId).toBe(USER_ID);
  });

  test("user-mismatch: a connect that comes back to a different user", () => {
    const { challenge, cookie } = start({
      provider: "google",
      intent: "connect",
      userId: USER_ID,
    });
    const req = callback(cookie, challenge.state);

    expect(takeOAuthState(req, "google", OTHER_USER_ID)).toEqual({
      ok: false,
      reason: "user-mismatch",
    });
    expectDeleted(req);
  });

  test("user-mismatch: a connect that comes back signed out", () => {
    const { challenge, cookie } = start({
      provider: "google",
      intent: "connect",
      userId: USER_ID,
    });

    for (const currentUserId of [undefined, null]) {
      expect(
        takeOAuthState(
          callback(cookie, challenge.state),
          "google",
          currentUserId,
        ),
      ).toEqual({ ok: false, reason: "user-mismatch" });
    }
  });

  test("user-mismatch: a signed connect payload with no user id", () => {
    const { challenge, cookie } = start();
    const req = callback(
      sign({ ...payloadOf(cookie), intent: "connect" }),
      challenge.state,
    );

    expect(takeOAuthState(req, "google", undefined)).toEqual({
      ok: false,
      reason: "user-mismatch",
    });
  });

  test("a sign-in ignores who is signed in", () => {
    const { challenge, cookie } = start();

    const result = takeOAuthState(
      callback(cookie, challenge.state),
      "google",
      OTHER_USER_ID,
    );

    expect(result.ok && result.state.userId).toBeNull();
  });

  // The write side already sanitised it; this is a cookie that says otherwise.
  test("sanitises next again on the way out", () => {
    const { challenge, cookie } = start();

    for (const next of ["https://evil.example", "//evil.example", "/login"]) {
      const req = callback(
        sign({ ...payloadOf(cookie), next }),
        challenge.state,
      );
      const result = takeOAuthState(req, "google");

      expect(result.ok && result.state.next).toBeNull();
    }
  });
});
