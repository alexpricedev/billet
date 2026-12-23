import { randomBytes } from "node:crypto";
import type { BunRequest } from "bun";
import { computeHMAC } from "../utils/crypto";
import {
  IDENTITY_LINK_EXPIRY_MINUTES,
  MAGIC_LINK_EXPIRY_MINUTES,
} from "./auth";
import { getSessionIdFromRequest, SESSION_COOKIE_NAME } from "./sessions";

// Which browser asked for a sign-in link.
//
// A link is only worth a session in the browser that requested it. Anywhere
// else it is worth a code to type back into that browser (services/auth.ts).
// This cookie is how the two are told apart: a secret value the browser keeps,
// whose HMAC is stored on every token the browser asks for.
//
// Named after the session cookie for the reasons the OAuth state cookie is
// (services/oauth/state.ts): worktrees on localhost, and the `__Host-` prefix
// in production, which is why the path is "/".
export const SIGN_IN_BROWSER_COOKIE_NAME = `${SESSION_COOKIE_NAME}_signin`;

// 32 bytes in base64url. Anything else in the cookie isn't ours.
const COOKIE_VALUE = /^[\w-]{43}$/;

// Keeps the stored hash from equalling any other HMAC of the same value.
const HASH_CONTEXT = "signin-browser:";

/** What a token remembers about the browser that asked for it. */
export interface RequestingBrowser {
  hash: string;
  // "Chrome on macOS", or null when the User-Agent says nothing recognisable.
  requestedFrom: string | null;
}

export interface SignInBrowser extends RequestingBrowser {
  value: string;
}

const readCookie = (req: BunRequest): string | null => {
  const value = req.cookies.get(SIGN_IN_BROWSER_COOKIE_NAME);
  return value && COOKIE_VALUE.test(value) ? value : null;
};

// Keeps the cookie from equalling the hash `sessions` stores.
const VALUE_CONTEXT = "signin-browser-value:";

/**
 * The value for a browser that has none.
 *
 * Cut from its session rather than drawn at random, so two requests sent at
 * once (a double-clicked button, two tabs) agree on it. Each would otherwise
 * set its own, the browser would keep one, and the other's link would open here
 * as if somewhere else had asked for it. The session ID is as secret as this
 * has to be, and the HMAC keeps the one from giving away the other.
 */
const newValue = (req: BunRequest): string => {
  const sessionId = getSessionIdFromRequest(req);

  return sessionId
    ? Buffer.from(computeHMAC(VALUE_CONTEXT + sessionId), "hex").toString(
        "base64url",
      )
    : randomBytes(32).toString("base64url");
};

const hashOf = (value: string): string => computeHMAC(HASH_CONTEXT + value);

// Order matters: every Chromium browser also says "Chrome" and "Safari", and
// Chrome also says "Safari".
const BROWSERS: readonly [RegExp, string][] = [
  [/\b(?:Edg|EdgA|EdgiOS)\//, "Edge"],
  [/\b(?:OPR|OPT)\//, "Opera"],
  [/\bSamsungBrowser\//, "Samsung Internet"],
  [/\b(?:Firefox|FxiOS)\//, "Firefox"],
  [/\b(?:Chrome|CriOS)\//, "Chrome"],
  [/\bVersion\/.*\bSafari\//, "Safari"],
];

// iOS says "like Mac OS X" and Android says "Linux", so both come first.
const SYSTEMS: readonly [RegExp, string][] = [
  [/\biPhone\b/, "iPhone"],
  [/\biPad\b/, "iPad"],
  [/\bAndroid\b/, "Android"],
  [/\bWindows\b/, "Windows"],
  [/\bCrOS\b/, "ChromeOS"],
  [/\bMac OS X\b/, "macOS"],
  [/\bLinux\b/, "Linux"],
];

const firstMatch = (
  userAgent: string,
  names: readonly [RegExp, string][],
): string | null =>
  names.find(([pattern]) => pattern.test(userAgent))?.[1] ?? null;

/**
 * A User-Agent as a person would say it, and nothing finer: no version, no
 * device model. Every word comes from the lists above, so nothing the client
 * wrote is ever stored or shown.
 */
export const describeUserAgent = (userAgent: string | null): string | null => {
  if (!userAgent) return null;

  const browser = firstMatch(userAgent, BROWSERS);
  const system = firstMatch(userAgent, SYSTEMS);

  if (browser && system) return `${browser} on ${system}`;
  return browser ?? (system ? `a browser on ${system}` : null);
};

/**
 * This browser, as a token should remember it.
 *
 * A value it already holds is kept, so several links requested from one
 * browser all belong to it. A browser with none gets a new one, which means
 * nothing until `rememberSignInBrowser` sets it.
 */
export const identifySignInBrowser = (req: BunRequest): SignInBrowser => {
  const value = readCookie(req) ?? newValue(req);

  return {
    value,
    hash: hashOf(value),
    requestedFrom: describeUserAgent(req.headers.get("user-agent")),
  };
};

/**
 * Leave the cookie in this browser, or refresh the one it has.
 *
 * Called on every answer that says "check your email", including the ones that
 * sent nothing (a tripped honeypot, an address at its limit): a cookie that
 * only came with real sends would say which those were.
 */
export const rememberSignInBrowser = (
  req: BunRequest,
  browser: SignInBrowser = identifySignInBrowser(req),
): SignInBrowser => {
  req.cookies.set(SIGN_IN_BROWSER_COOKIE_NAME, browser.value, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    // As long as the longest-lived link it vouches for.
    maxAge:
      Math.max(MAGIC_LINK_EXPIRY_MINUTES, IDENTITY_LINK_EXPIRY_MINUTES) * 60,
  });

  return browser;
};

/** The hash to compare a token's against, or null if this browser has none. */
export const signInBrowserHash = (req: BunRequest): string | null => {
  const value = readCookie(req);
  return value ? hashOf(value) : null;
};
