import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { BunRequest } from "bun";
import {
  computeHMAC,
  generateSecureToken,
  verifyHMAC,
} from "../../utils/crypto";
import { safeNextPath } from "../../utils/next-path";
import { SESSION_COOKIE_NAME } from "../sessions";
import type { ProviderKey } from "./types";

// What a sign-in remembers between leaving for the provider and coming back:
// the `state` that proves the callback answers a flow this browser started, the
// `nonce` the ID token must repeat, and the PKCE verifier the code exchange
// must present. It lives in a signed cookie rather than a table because it is
// worth nothing to anyone but the browser that holds it, for ten minutes.
//
// Signed, not encrypted. The verifier sits in the user's own httpOnly cookie,
// which is all PKCE asks of it: the party it has to be kept from is whoever
// intercepts the authorization code, and they don't have this browser's
// cookies.

// Named after the session cookie so worktrees on localhost don't read each
// other's (cookies ignore the port), and so production inherits the `__Host-`
// prefix — which is why the path below has to be "/".
export const OAUTH_STATE_COOKIE_NAME = `${SESSION_COOKIE_NAME}_oauth`;

const OAUTH_STATE_MAX_AGE = 600; // 10 minutes

// The cookie is `signature.payload`, the format utils/flash.ts uses, but the
// HMAC is taken over this prefix plus the payload. Flash cookies are signed
// with the same pepper and carry values a visitor typed, so without the prefix
// a signed flash cookie would also verify here.
const SIGNING_CONTEXT = "oauth-state:";

export type OAuthIntent = "sign-in" | "connect";

export type OAuthStateFailure =
  | "missing"
  | "tampered"
  | "state-mismatch"
  | "provider-mismatch"
  | "expired"
  | "user-mismatch";

/**
 * What the start route asks to have remembered. A `connect` carries the
 * signed-in user's id: the callback refuses unless the same user is still the
 * one signed in when the provider sends them back.
 */
export type OAuthStateInput =
  | { provider: ProviderKey; intent: "sign-in"; next?: unknown }
  | {
      provider: ProviderKey;
      intent: "connect";
      userId: string;
      next?: unknown;
    };

/** What the start route needs to build the provider's authorization URL. */
export interface OAuthStateChallenge {
  state: string;
  nonce: string;
  codeChallenge: string;
}

/** A verified state cookie, as the callback uses it. */
export interface OAuthState {
  provider: ProviderKey;
  intent: OAuthIntent;
  // Set for `connect`, and already checked against the signed-in user.
  userId: string | null;
  nonce: string;
  codeVerifier: string;
  // Already through `safeNextPath`; null when there was no usable destination.
  next: string | null;
}

export type TakeOAuthStateResult =
  | { ok: true; state: OAuthState }
  | { ok: false; reason: OAuthStateFailure };

interface StoredState {
  provider: ProviderKey;
  state: string;
  nonce: string;
  codeVerifier: string;
  intent: OAuthIntent;
  userId?: string;
  next: string | null;
  issuedAt: number;
}

const getCookieOptions = () => ({
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax" as const,
  path: "/",
  maxAge: OAUTH_STATE_MAX_AGE,
});

/**
 * The PKCE S256 challenge for a verifier: base64url(SHA-256(verifier)), per
 * RFC 7636 §4.2.
 */
export const pkceChallenge = (codeVerifier: string): string =>
  createHash("sha256").update(codeVerifier).digest("base64url");

/**
 * Start a flow: mint the state, nonce and PKCE verifier, store them in the
 * signed cookie, and return the three values that go to the provider. The
 * verifier itself never leaves the cookie until the code exchange.
 */
export const writeOAuthState = (
  req: BunRequest,
  input: OAuthStateInput,
): OAuthStateChallenge => {
  const stored: StoredState = {
    provider: input.provider,
    state: generateSecureToken(),
    nonce: generateSecureToken(),
    // 32 random bytes is the length RFC 7636 §4.1 recommends; base64url gives
    // the 43 characters that are the shortest verifier the RFC allows.
    codeVerifier: randomBytes(32).toString("base64url"),
    intent: input.intent,
    ...(input.intent === "connect" ? { userId: input.userId } : {}),
    next: safeNextPath(input.next),
    issuedAt: Date.now(),
  };

  const payload = JSON.stringify(stored);
  const signature = computeHMAC(SIGNING_CONTEXT + payload);

  req.cookies.set(
    OAUTH_STATE_COOKIE_NAME,
    `${signature}.${payload}`,
    getCookieOptions(),
  );

  return {
    state: stored.state,
    nonce: stored.nonce,
    codeChallenge: pkceChallenge(stored.codeVerifier),
  };
};

const isString = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0;

// The signature already says the payload is one this server wrote. The shape
// is checked anyway, so a payload from an older release of this file reads as
// tampered rather than as a state with undefined fields.
const readStoredState = (signedValue: string): StoredState | null => {
  try {
    const dotIndex = signedValue.indexOf(".");
    if (dotIndex === -1) return null;

    const providedSignature = signedValue.slice(0, dotIndex);
    const payload = signedValue.slice(dotIndex + 1);

    if (!verifyHMAC(SIGNING_CONTEXT + payload, providedSignature)) return null;

    const parsed = JSON.parse(payload) as Partial<StoredState> | null;
    if (
      !parsed ||
      !isString(parsed.provider) ||
      !isString(parsed.state) ||
      !isString(parsed.nonce) ||
      !isString(parsed.codeVerifier) ||
      (parsed.intent !== "sign-in" && parsed.intent !== "connect") ||
      typeof parsed.issuedAt !== "number"
    ) {
      return null;
    }

    return parsed as StoredState;
  } catch {
    // verifyHMAC throws on a signature of the wrong length, JSON.parse on a
    // payload that isn't JSON.
    return null;
  }
};

const sameString = (a: string, b: string): boolean => {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
};

/**
 * Finish a flow: read the state cookie for a callback and say whether the
 * callback may go on.
 *
 * The cookie is deleted before anything is checked, so it is gone on every
 * outcome — a state is good for one callback, whether that callback succeeds,
 * fails here, or fails later at the provider.
 *
 * `provider` is the one the callback route names. `currentUserId` is the
 * signed-in user, if there is one; it only matters for a `connect`, which must
 * come back to the same user that started it. The reason on failure is for
 * the log — every one of them is the same "that attempt expired" to the
 * visitor.
 */
export const takeOAuthState = (
  req: BunRequest,
  provider: ProviderKey,
  currentUserId?: string | null,
): TakeOAuthStateResult => {
  const signedValue = req.cookies.get(OAUTH_STATE_COOKIE_NAME);
  if (!signedValue) return { ok: false, reason: "missing" };

  req.cookies.delete(OAUTH_STATE_COOKIE_NAME);

  const stored = readStoredState(signedValue);
  if (!stored) return { ok: false, reason: "tampered" };

  const returnedState = new URL(req.url).searchParams.get("state");
  if (!returnedState || !sameString(returnedState, stored.state)) {
    return { ok: false, reason: "state-mismatch" };
  }

  if (stored.provider !== provider) {
    return { ok: false, reason: "provider-mismatch" };
  }

  if (Date.now() - stored.issuedAt >= OAUTH_STATE_MAX_AGE * 1000) {
    return { ok: false, reason: "expired" };
  }

  if (stored.intent === "connect") {
    if (!isString(stored.userId) || stored.userId !== currentUserId) {
      return { ok: false, reason: "user-mismatch" };
    }
  }

  return {
    ok: true,
    state: {
      provider: stored.provider,
      intent: stored.intent,
      userId: stored.intent === "connect" ? (stored.userId as string) : null,
      nonce: stored.nonce,
      codeVerifier: stored.codeVerifier,
      // Sanitised again on the way out: the write-side check is only as old as
      // the cookie, and the rule may have tightened since.
      next: safeNextPath(stored.next),
    },
  };
};
