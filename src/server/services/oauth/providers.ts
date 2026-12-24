import { appUrl } from "../../utils/app-url";
import { createGitHubClient } from "./github";
import {
  createOidcClient,
  genericOidcConfig,
  googleConfig,
  MICROSOFT_DEFAULT_TENANT,
  microsoftConfig,
} from "./oidc";
import type { OAuthClient, ProviderKey } from "./types";

// Which providers this deployment offers. A provider exists when its env vars
// are set and at no other time: with none set there is no button, and every
// social sign-in route 404s from inside its controller, the way the team
// routes do without TEAMS_ENABLED.
//
// Read from process.env on every call (not captured at import) so tests can
// switch a provider on between cases, matching `authMode` in auth-mode.ts.

// The order the buttons render in. Fixed, so a page doesn't reshuffle when a
// provider is added to the environment.
export const PROVIDER_KEYS: readonly ProviderKey[] = [
  "google",
  "microsoft",
  "github",
  "oidc",
];

export const isProviderKey = (value: unknown): value is ProviderKey =>
  PROVIDER_KEYS.includes(value as ProviderKey);

interface ProviderEnv {
  // What the provider is called in a boot error, where OIDC_NAME may be the
  // very thing that is missing.
  name: string;
  // All of these, or the provider is off.
  required: readonly string[];
  optional: readonly string[];
}

/**
 * Every env var social sign-in reads, by provider. `oauthProblems()` in
 * utils/env.ts checks a deployment against this at boot, and
 * `test-utils/test-env.ts` unsets all of them — `providers.test.ts` fails if
 * the two lists drift.
 */
export const PROVIDER_ENV: Record<ProviderKey, ProviderEnv> = {
  google: {
    name: "Google",
    required: ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"],
    optional: [],
  },
  microsoft: {
    name: "Microsoft",
    required: ["MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET"],
    optional: ["MICROSOFT_TENANT"],
  },
  github: {
    name: "GitHub",
    required: ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"],
    optional: [],
  },
  oidc: {
    name: "Generic OIDC",
    required: [
      "OIDC_ISSUER",
      "OIDC_CLIENT_ID",
      "OIDC_CLIENT_SECRET",
      "OIDC_NAME",
    ],
    optional: ["OIDC_SCOPES"],
  },
};

/**
 * A provider variable's value, or undefined. Blank counts as unset, the way
 * SITE_URL does: an empty value is what a copied-out `GOOGLE_CLIENT_ID=` line
 * leaves behind, and it must not read as half a configuration.
 */
export const providerEnvValue = (key: string): string | undefined =>
  process.env[key]?.trim() || undefined;

const providerEnabled = (key: ProviderKey): boolean =>
  PROVIDER_ENV[key].required.every(
    (name) => providerEnvValue(name) !== undefined,
  );

/**
 * The providers that are configured, in button order.
 *
 * A provider with only some of its variables set is refused at boot by
 * validateEnv, so by the time a request is served each one is all or nothing.
 */
export const enabledProviders = (): ProviderKey[] =>
  PROVIDER_KEYS.filter(providerEnabled);

/** What the button says after "Continue with". */
export const providerLabel = (key: ProviderKey): string => {
  if (key === "oidc") {
    // Required whenever the provider is enabled, so the fallback is never on
    // a button; it only keeps this total.
    return providerEnvValue("OIDC_NAME") ?? PROVIDER_ENV.oidc.name;
  }
  return PROVIDER_ENV[key].name;
};

/**
 * The redirect URI registered with the provider. Built from APP_URL's origin,
 * never from the request, for the reason every emailed link is
 * (utils/app-url.ts) — and because the provider compares it to the registered
 * value exactly, so it has to be one fixed string.
 */
export const callbackUrl = (key: ProviderKey): string =>
  appUrl(`/auth/oauth/${key}/callback`);

/**
 * The client for a provider, or null when the provider isn't enabled.
 *
 * `fetchImpl` is injectable so tests can stand in for the provider without a
 * network, and without going through happy-dom's same-origin fetch.
 */
export const getProvider = (
  key: ProviderKey,
  fetchImpl: typeof fetch = fetch,
): OAuthClient | null => {
  if (!isProviderKey(key) || !providerEnabled(key)) return null;

  const value = (name: string): string => providerEnvValue(name) as string;
  const redirectUri = callbackUrl(key);

  switch (key) {
    case "google":
      return createOidcClient(
        googleConfig({
          clientId: value("GOOGLE_CLIENT_ID"),
          clientSecret: value("GOOGLE_CLIENT_SECRET"),
          redirectUri,
        }),
        fetchImpl,
      );
    case "microsoft":
      return createOidcClient(
        microsoftConfig({
          clientId: value("MICROSOFT_CLIENT_ID"),
          clientSecret: value("MICROSOFT_CLIENT_SECRET"),
          redirectUri,
          tenant:
            providerEnvValue("MICROSOFT_TENANT") ?? MICROSOFT_DEFAULT_TENANT,
        }),
        fetchImpl,
      );
    case "github":
      return createGitHubClient(
        {
          clientId: value("GITHUB_CLIENT_ID"),
          clientSecret: value("GITHUB_CLIENT_SECRET"),
          redirectUri,
          appName: process.env.APP_NAME as string,
        },
        fetchImpl,
      );
    case "oidc":
      return createOidcClient(
        genericOidcConfig({
          issuer: value("OIDC_ISSUER"),
          clientId: value("OIDC_CLIENT_ID"),
          clientSecret: value("OIDC_CLIENT_SECRET"),
          redirectUri,
          // Replaces the default rather than adding to it.
          scopes: providerEnvValue("OIDC_SCOPES"),
        }),
        fetchImpl,
      );
  }
};
