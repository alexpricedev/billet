import { PROVIDER_ENV, PROVIDER_KEYS } from "../services/oauth/providers";
import type { ProviderKey } from "../services/oauth/types";

// The preload pins every social sign-in provider unset, so a test about a page
// with provider buttons turns on the ones it is about, at runtime, and turns
// them all off again afterwards.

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

export const enableProviders = (...keys: ProviderKey[]): void => {
  for (const key of keys) Object.assign(process.env, CONFIGURED[key]);
};

/** Back to the preload's state. Call from `afterEach`. */
export const disableProviders = (): void => {
  for (const key of PROVIDER_KEYS) {
    for (const name of [
      ...PROVIDER_ENV[key].required,
      ...PROVIDER_ENV[key].optional,
    ]) {
      delete process.env[name];
    }
  }
};

/**
 * Every provider form on a rendered page, in document order: where it posts
 * and the hidden fields it carries.
 */
export const providerForms = (
  html: string,
): { action: string; fields: Record<string, string> }[] =>
  [
    ...html.matchAll(
      /<form method="POST" action="(\/auth\/oauth\/[^"]+)">(.*?)<\/form>/gs,
    ),
  ].map(([, action, body]) => ({
    action,
    fields: Object.fromEntries(
      [
        ...body.matchAll(
          /<input type="hidden" name="([^"]+)" value="([^"]*)"/g,
        ),
      ].map(([, name, value]) => [name, value]),
    ),
  }));
