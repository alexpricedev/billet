import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PROVIDER_ENV, PROVIDER_KEYS } from "../services/oauth/providers";
import {
  cookieNameProblem,
  databaseTlsProblem,
  oauthProblems,
  PEPPER_MIN_LENGTH,
  pepperProblem,
  urlProblem,
} from "./env";

// validateEnv() itself answers a bad value with process.exit(1), so these
// exercise the rule it applies rather than the function that applies it.

const NODE_ENV = process.env.NODE_ENV;

afterEach(() => {
  process.env.NODE_ENV = NODE_ENV;
});

describe("urlProblem", () => {
  test("accepts an absolute https URL", () => {
    expect(urlProblem("APP_URL", "https://example.com")).toBeNull();
  });

  test("accepts http outside production, where localhost has no TLS", () => {
    expect(urlProblem("APP_URL", "http://localhost:3000")).toBeNull();
  });

  test("rejects a value with no scheme", () => {
    expect(urlProblem("APP_URL", "example.com")).toBe(
      'APP_URL must be an absolute URL including the scheme (got "example.com")',
    );
  });

  // new URL() parses this happily and reports an origin of the literal string
  // "null", which would ship canonicals reading "null/stack".
  test("rejects a URL that parses but isn't http(s)", () => {
    expect(urlProblem("SITE_URL", "mailto:hi@example.com")).toBe(
      'SITE_URL must use http:// or https:// (got "mailto:hi@example.com")',
    );
  });

  test("rejects http in production", () => {
    process.env.NODE_ENV = "production";

    expect(urlProblem("APP_URL", "http://example.com")).toBe(
      'APP_URL must use https:// in production (got "http://example.com")',
    );
  });

  test("names the key it was given, so the message points at the fix", () => {
    expect(urlProblem("SITE_URL", "nope")).toContain("SITE_URL");
  });
});

describe("pepperProblem", () => {
  test("accepts a generated pepper", () => {
    expect(pepperProblem("a".repeat(64))).toBeNull();
  });

  test("accepts exactly the minimum length", () => {
    expect(pepperProblem("a".repeat(PEPPER_MIN_LENGTH))).toBeNull();
  });

  test("rejects a short value and says how to fix it", () => {
    const problem = pepperProblem("short");

    expect(problem).toContain(`at least ${PEPPER_MIN_LENGTH} characters`);
    expect(problem).toContain("generate:pepper");
  });

  test("rejects the .env.example placeholder by name", () => {
    expect(pepperProblem("something-random")).toContain("placeholder");
  });
});

describe("databaseTlsProblem", () => {
  test("is silent for loopback, where nothing leaves the machine", () => {
    expect(databaseTlsProblem("postgres://u:p@localhost:5432/app")).toBeNull();
    expect(databaseTlsProblem("postgres://u:p@127.0.0.1/app")).toBeNull();
    expect(databaseTlsProblem("postgres://u:p@[::1]/app")).toBeNull();
  });

  test("is silent for a unix socket, which has no host", () => {
    expect(databaseTlsProblem("postgres:///app")).toBeNull();
  });

  test("is silent once sslmode is stated, whatever the value", () => {
    expect(
      databaseTlsProblem("postgres://u:p@db.internal/app?sslmode=verify-full"),
    ).toBeNull();
    // An explicit disable is a decision, not an oversight.
    expect(
      databaseTlsProblem("postgres://u:p@db.internal/app?sslmode=disable"),
    ).toBeNull();
  });

  test("names the host when a remote URL has no sslmode", () => {
    const problem = databaseTlsProblem("postgresql://u:p@db.internal:5432/app");

    expect(problem).toContain("db.internal");
    expect(problem).toContain("sslmode=verify-full");
  });

  test("leaves a malformed URL to the driver", () => {
    expect(databaseTlsProblem("not a url")).toBeNull();
  });
});

describe("cookieNameProblem", () => {
  test("accepts a __Host- name", () => {
    expect(cookieNameProblem("__Host-myapp_session")).toBeNull();
  });

  test("suggests the prefixed form of a bare name", () => {
    expect(cookieNameProblem("myapp_session")).toContain(
      "__Host-myapp_session",
    );
  });
});

describe("oauthProblems", () => {
  const VARIABLES = PROVIDER_KEYS.flatMap((key) => [
    ...PROVIDER_ENV[key].required,
    ...PROVIDER_ENV[key].optional,
  ]);

  const clear = (): void => {
    for (const key of VARIABLES) {
      delete process.env[key];
    }
  };

  const OIDC = {
    OIDC_ISSUER: "https://id.example.com",
    OIDC_CLIENT_ID: "oidc-id",
    OIDC_CLIENT_SECRET: "oidc-secret",
    OIDC_NAME: "Acme SSO",
  };

  const MICROSOFT = {
    MICROSOFT_CLIENT_ID: "microsoft-id",
    MICROSOFT_CLIENT_SECRET: "microsoft-secret",
  };

  beforeEach(clear);
  afterEach(clear);

  test("nothing configured is not a problem", () => {
    expect(oauthProblems()).toEqual([]);
  });

  test("every provider fully configured is not a problem", () => {
    Object.assign(process.env, OIDC, MICROSOFT, {
      GOOGLE_CLIENT_ID: "google-id",
      GOOGLE_CLIENT_SECRET: "google-secret",
      GITHUB_CLIENT_ID: "github-id",
      GITHUB_CLIENT_SECRET: "github-secret",
      MICROSOFT_TENANT: "common",
      OIDC_SCOPES: "openid email",
    });

    expect(oauthProblems()).toEqual([]);
  });

  test("a client id without its secret, for each provider", () => {
    process.env.GOOGLE_CLIENT_ID = "google-id";
    expect(oauthProblems()).toEqual([
      "Google sign-in is half-configured: GOOGLE_CLIENT_ID set without GOOGLE_CLIENT_SECRET — set all of them, or none to leave it off",
    ]);

    clear();
    process.env.GITHUB_CLIENT_SECRET = "github-secret";
    expect(oauthProblems()).toEqual([
      "GitHub sign-in is half-configured: GITHUB_CLIENT_SECRET set without GITHUB_CLIENT_ID — set all of them, or none to leave it off",
    ]);

    clear();
    process.env.MICROSOFT_CLIENT_ID = "microsoft-id";
    expect(oauthProblems()).toEqual([
      "Microsoft sign-in is half-configured: MICROSOFT_CLIENT_ID set without MICROSOFT_CLIENT_SECRET — set all of them, or none to leave it off",
    ]);
  });

  test("each required OIDC variable, missing alone", () => {
    for (const missing of Object.keys(OIDC)) {
      clear();
      Object.assign(process.env, OIDC);
      delete process.env[missing];

      const problems = oauthProblems();

      expect(problems).toHaveLength(1);
      expect(problems[0]).toStartWith(
        "Generic OIDC sign-in is half-configured:",
      );
      expect(problems[0]).toContain(`set without ${missing} —`);
    }
  });

  test("OIDC_NAME is required: the button has no default label", () => {
    const { OIDC_NAME: _name, ...withoutName } = OIDC;
    Object.assign(process.env, withoutName);

    expect(oauthProblems()).toEqual([
      "Generic OIDC sign-in is half-configured: OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET set without OIDC_NAME — set all of them, or none to leave it off",
    ]);
  });

  test("an optional variable on its own is half a configuration too", () => {
    process.env.MICROSOFT_TENANT = "common";
    process.env.OIDC_SCOPES = "openid";

    expect(oauthProblems()).toEqual([
      "Microsoft sign-in is half-configured: MICROSOFT_TENANT set without MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET — set all of them, or none to leave it off",
      "Generic OIDC sign-in is half-configured: OIDC_SCOPES set without OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, OIDC_NAME — set all of them, or none to leave it off",
    ]);
  });

  test("a blank value is unset, not half a configuration", () => {
    process.env.GOOGLE_CLIENT_ID = "";
    process.env.GOOGLE_CLIENT_SECRET = "   ";

    expect(oauthProblems()).toEqual([]);

    process.env.GOOGLE_CLIENT_ID = "google-id";
    expect(oauthProblems()).toHaveLength(1);
  });

  test("accepts each kind of MICROSOFT_TENANT", () => {
    for (const tenant of [
      "common",
      "organizations",
      "consumers",
      "8f6b1c2e-4a7d-4e1b-9c3f-0a1b2c3d4e5f",
      "contoso.onmicrosoft.com",
    ]) {
      Object.assign(process.env, MICROSOFT, { MICROSOFT_TENANT: tenant });

      expect(oauthProblems()).toEqual([]);
    }
  });

  test("rejects any other MICROSOFT_TENANT", () => {
    for (const tenant of ["organisations", "contoso", "https://contoso.com"]) {
      Object.assign(process.env, MICROSOFT, { MICROSOFT_TENANT: tenant });

      expect(oauthProblems()).toEqual([
        `MICROSOFT_TENANT must be common, organizations, consumers, a tenant ID (GUID) or a tenant domain (got "${tenant}")`,
      ]);
    }
  });

  test("OIDC_ISSUER is held to urlProblem", () => {
    Object.assign(process.env, OIDC, { OIDC_ISSUER: "id.example.com" });
    expect(oauthProblems()).toEqual([
      'OIDC_ISSUER must be an absolute URL including the scheme (got "id.example.com")',
    ]);

    Object.assign(process.env, OIDC, { OIDC_ISSUER: "http://localhost:8080" });
    expect(oauthProblems()).toEqual([]);

    process.env.NODE_ENV = "production";
    expect(oauthProblems()).toEqual([
      'OIDC_ISSUER must use https:// in production (got "http://localhost:8080")',
    ]);
  });

  test("OIDC_ISSUER may end in a slash, but not carry a query or fragment", () => {
    Object.assign(process.env, OIDC, {
      OIDC_ISSUER: "https://tenant.auth.example.com/",
    });
    expect(oauthProblems()).toEqual([]);

    for (const issuer of [
      "https://id.example.com?tenant=a",
      "https://id.example.com/#x",
    ]) {
      Object.assign(process.env, OIDC, { OIDC_ISSUER: issuer });

      expect(oauthProblems()).toEqual([
        `OIDC_ISSUER must not contain a query string or fragment (got "${issuer}")`,
      ]);
    }
  });

  test("OIDC_SCOPES must still ask for openid", () => {
    Object.assign(process.env, OIDC, { OIDC_SCOPES: "email profile" });
    expect(oauthProblems()).toEqual([
      'OIDC_SCOPES must include openid — it replaces the default "openid email profile" (got "email profile")',
    ]);

    process.env.OIDC_SCOPES = "email  openid";
    expect(oauthProblems()).toEqual([]);

    process.env.OIDC_SCOPES = "openidconnect";
    expect(oauthProblems()).toHaveLength(1);
  });

  test("reports every problem at once", () => {
    Object.assign(process.env, OIDC, {
      GOOGLE_CLIENT_ID: "google-id",
      MICROSOFT_TENANT: "nope",
      OIDC_ISSUER: "nope",
    });

    expect(oauthProblems()).toHaveLength(4);
  });

  test("never repeats a secret", () => {
    Object.assign(process.env, OIDC, {
      OIDC_NAME: "",
      GOOGLE_CLIENT_SECRET: "google-secret",
    });

    const problems = oauthProblems().join("\n");

    expect(problems).toContain("GOOGLE_CLIENT_SECRET");
    expect(problems).not.toContain("google-secret");
    expect(problems).not.toContain("oidc-secret");
  });
});
