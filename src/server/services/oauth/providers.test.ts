import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { fakeFetch, jsonResponse } from "../../test-utils/fake-fetch";
import { clearDiscoveryCacheForTest } from "./oidc";
import {
  callbackUrl,
  enabledProviders,
  getProvider,
  isProviderKey,
  PROVIDER_ENV,
  PROVIDER_KEYS,
  providerLabel,
} from "./providers";
import type { ProviderKey } from "./types";

const VARIABLES = PROVIDER_KEYS.flatMap((key) => [
  ...PROVIDER_ENV[key].required,
  ...PROVIDER_ENV[key].optional,
]);

// Read before any test sets one, so it reflects what the preload left.
const AT_START = new Map(VARIABLES.map((key) => [key, process.env[key]]));

const APP_URL = process.env.APP_URL;
const APP_NAME = process.env.APP_NAME;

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

const configure = (...keys: ProviderKey[]): void => {
  for (const key of keys) {
    Object.assign(process.env, CONFIGURED[key]);
  }
};

const clear = (): void => {
  for (const key of VARIABLES) {
    delete process.env[key];
  }
};

beforeEach(() => {
  clear();
  clearDiscoveryCacheForTest();
});

afterEach(() => {
  clear();
  process.env.APP_URL = APP_URL;
  process.env.APP_NAME = APP_NAME;
});

// The standard discovery document for an issuer, at the URL given.
const discovery = (issuer: string) => () =>
  jsonResponse({
    issuer,
    authorization_endpoint: "https://idp.test/authorize",
    token_endpoint: "https://idp.test/token",
  });

describe("the test environment", () => {
  // test-env.ts spells the variables out rather than importing them.
  test("the preload leaves every provider variable unset", async () => {
    const preload = await Bun.file(
      new URL("../../test-utils/test-env.ts", import.meta.url),
    ).text();

    expect(VARIABLES).toHaveLength(12);
    for (const key of VARIABLES) {
      expect(preload).toContain(`"${key}"`);
      expect(AT_START.get(key)).toBeUndefined();
    }
  });
});

describe("enabledProviders", () => {
  test("none by default", () => {
    expect(enabledProviders()).toEqual([]);
  });

  test("a provider is on when its variables are set", () => {
    for (const key of PROVIDER_KEYS) {
      clear();
      configure(key);

      expect(enabledProviders()).toEqual([key]);
    }
  });

  test("always in button order: Google, Microsoft, GitHub, OIDC", () => {
    configure("oidc", "github", "microsoft", "google");

    expect(enabledProviders()).toEqual([
      "google",
      "microsoft",
      "github",
      "oidc",
    ]);
  });

  test("reads the environment on every call", () => {
    expect(enabledProviders()).toEqual([]);

    configure("github");
    expect(enabledProviders()).toEqual(["github"]);

    delete process.env.GITHUB_CLIENT_SECRET;
    expect(enabledProviders()).toEqual([]);
  });

  test("a provider missing any required variable is off", () => {
    for (const key of PROVIDER_KEYS) {
      for (const missing of PROVIDER_ENV[key].required) {
        clear();
        configure(key);
        delete process.env[missing];

        expect(enabledProviders()).toEqual([]);
        expect(getProvider(key)).toBeNull();
      }
    }
  });

  test("a blank value counts as unset", () => {
    configure("google");
    process.env.GOOGLE_CLIENT_SECRET = "  ";

    expect(enabledProviders()).toEqual([]);
  });

  test("an optional variable alone enables nothing", () => {
    process.env.MICROSOFT_TENANT = "common";
    process.env.OIDC_SCOPES = "openid";

    expect(enabledProviders()).toEqual([]);
  });
});

describe("isProviderKey", () => {
  test("accepts the four keys and nothing else", () => {
    for (const key of PROVIDER_KEYS) {
      expect(isProviderKey(key)).toBe(true);
    }
    for (const value of ["Google", "apple", "", "__proto__", undefined, 1]) {
      expect(isProviderKey(value)).toBe(false);
    }
  });
});

describe("providerLabel", () => {
  test("names the three services, and OIDC by OIDC_NAME", () => {
    configure("oidc");

    expect(PROVIDER_KEYS.map(providerLabel)).toEqual([
      "Google",
      "Microsoft",
      "GitHub",
      "Acme SSO",
    ]);
  });
});

describe("callbackUrl", () => {
  test("is APP_URL's origin plus the provider's callback path", () => {
    expect(PROVIDER_KEYS.map(callbackUrl)).toEqual([
      "http://localhost:3000/auth/oauth/google/callback",
      "http://localhost:3000/auth/oauth/microsoft/callback",
      "http://localhost:3000/auth/oauth/github/callback",
      "http://localhost:3000/auth/oauth/oidc/callback",
    ]);
  });

  test("a trailing slash or a path on APP_URL doesn't reach it", () => {
    process.env.APP_URL = "https://app.example.com/";
    expect(callbackUrl("google")).toBe(
      "https://app.example.com/auth/oauth/google/callback",
    );

    process.env.APP_URL = "https://app.example.com/some/path";
    expect(callbackUrl("github")).toBe(
      "https://app.example.com/auth/oauth/github/callback",
    );
  });
});

describe("getProvider", () => {
  test("null for a provider that isn't enabled", () => {
    configure("google");

    expect(getProvider("github")).toBeNull();
    expect(getProvider("microsoft")).toBeNull();
    expect(getProvider("oidc")).toBeNull();
  });

  test("null for a key that isn't a provider", () => {
    configure("google");

    expect(getProvider("apple" as ProviderKey)).toBeNull();
    expect(getProvider("__proto__" as ProviderKey)).toBeNull();
  });

  test("Google: its client id, its callback URL, its discovery document", async () => {
    configure("google");
    const idp = fakeFetch({
      "https://accounts.google.com/.well-known/openid-configuration": discovery(
        "https://accounts.google.com",
      ),
    });

    const url = new URL(
      await (getProvider("google", idp.fetch)?.authorizationUrl(
        "s",
        "n",
        "c",
      ) as Promise<string>),
    );

    expect(url.searchParams.get("client_id")).toBe("google-id");
    expect(url.searchParams.get("redirect_uri")).toBe(callbackUrl("google"));
    expect(url.searchParams.get("prompt")).toBe("select_account");
    expect(url.toString()).not.toContain("google-secret");
  });

  test("Microsoft: the tenant defaults to organizations", async () => {
    configure("microsoft");
    const idp = fakeFetch({
      "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration":
        discovery("https://login.microsoftonline.com/{tenantid}/v2.0"),
    });

    const url = new URL(
      await (getProvider("microsoft", idp.fetch)?.authorizationUrl(
        "s",
        "n",
        "c",
      ) as Promise<string>),
    );

    expect(idp.requests).toHaveLength(1);
    expect(url.searchParams.get("client_id")).toBe("microsoft-id");
    expect(url.searchParams.get("redirect_uri")).toBe(callbackUrl("microsoft"));
  });

  test("Microsoft: MICROSOFT_TENANT goes into the discovery URL", async () => {
    configure("microsoft");
    const tenant = "8f6b1c2e-4a7d-4e1b-9c3f-0a1b2c3d4e5f";
    process.env.MICROSOFT_TENANT = tenant;
    const idp = fakeFetch({
      [`https://login.microsoftonline.com/${tenant}/v2.0/.well-known/openid-configuration`]:
        discovery(`https://login.microsoftonline.com/${tenant}/v2.0`),
    });

    await getProvider("microsoft", idp.fetch)?.authorizationUrl("s", "n", "c");

    expect(idp.requests).toHaveLength(1);
  });

  test("GitHub: its client id and callback URL, and APP_NAME as the User-Agent", async () => {
    configure("github");
    process.env.APP_NAME = "Acme Portal";
    const api = fakeFetch({
      "https://github.com/login/oauth/access_token": () =>
        jsonResponse({ access_token: "gho_token" }),
      "https://api.github.com/user": () => jsonResponse({ id: 7 }),
      "https://api.github.com/user/emails": () => jsonResponse([]),
    });
    const client = getProvider("github", api.fetch);

    const url = new URL(
      await (client?.authorizationUrl("s", "n", "c") as Promise<string>),
    );
    const profile = await client?.exchange("code", "verifier", "n");

    expect(url.searchParams.get("client_id")).toBe("github-id");
    expect(url.searchParams.get("redirect_uri")).toBe(callbackUrl("github"));
    expect(api.requests[1].headers.get("user-agent")).toBe("Acme Portal");
    expect(profile?.subject).toBe("7");
  });

  test("OIDC: OIDC_ISSUER is discovered, with the default scopes", async () => {
    configure("oidc");
    const idp = fakeFetch({
      "https://id.example.com/.well-known/openid-configuration": discovery(
        "https://id.example.com",
      ),
    });

    const url = new URL(
      await (getProvider("oidc", idp.fetch)?.authorizationUrl(
        "s",
        "n",
        "c",
      ) as Promise<string>),
    );

    expect(url.searchParams.get("client_id")).toBe("oidc-id");
    expect(url.searchParams.get("redirect_uri")).toBe(callbackUrl("oidc"));
    expect(url.searchParams.get("scope")).toBe("openid email profile");
  });

  test("OIDC: OIDC_SCOPES replaces the default", async () => {
    configure("oidc");
    process.env.OIDC_SCOPES = "openid email groups";
    const idp = fakeFetch({
      "https://id.example.com/.well-known/openid-configuration": discovery(
        "https://id.example.com",
      ),
    });

    const url = new URL(
      await (getProvider("oidc", idp.fetch)?.authorizationUrl(
        "s",
        "n",
        "c",
      ) as Promise<string>),
    );

    expect(url.searchParams.get("scope")).toBe("openid email groups");
  });

  test("nothing is fetched to build a client", () => {
    configure("google", "microsoft", "github", "oidc");
    const idp = fakeFetch({});

    for (const key of PROVIDER_KEYS) {
      expect(getProvider(key, idp.fetch)).not.toBeNull();
    }

    expect(idp.requests).toHaveLength(0);
  });
});
