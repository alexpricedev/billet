import { beforeEach, describe, expect, test } from "bun:test";
import {
  type FakeFetch,
  type FakeRoute,
  fakeFetch,
  jsonResponse,
} from "../../test-utils/fake-fetch";
import { OAuthError, type OAuthErrorReason, PROVIDER_TIMEOUT_MS } from "./http";
import {
  clearDiscoveryCacheForTest,
  createOidcClient,
  genericOidcConfig,
  googleConfig,
  isMicrosoftTenant,
  microsoftConfig,
  type OidcConfig,
} from "./oidc";

// Every test drives a client through a fake `fetch` standing in for one
// identity provider: a discovery document, a token endpoint and a userinfo
// endpoint, each replaceable per test.

const CLIENT_ID = "client-123";
const CLIENT_SECRET = "secret-456";
const REDIRECT_URI = "http://localhost:3000/auth/oauth/oidc/callback";
const CREDENTIALS = {
  clientId: CLIENT_ID,
  clientSecret: CLIENT_SECRET,
  redirectUri: REDIRECT_URI,
};

const NONCE = "nonce-abc";
const VERIFIER = "verifier-def";

const ISSUER = "https://id.example.com";
const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
const AUTHORIZE_URL = `${ISSUER}/authorize`;
const TOKEN_URL = `${ISSUER}/token`;
const USERINFO_URL = `${ISSUER}/userinfo`;

const GOOGLE_DISCOVERY_URL =
  "https://accounts.google.com/.well-known/openid-configuration";

const TENANT = "8f6b1c2e-4a7d-4e1b-9c3f-0a1b2c3d4e5f";
const OTHER_TENANT = "11111111-2222-4333-8444-555555555555";
const MICROSOFT = "https://login.microsoftonline.com";
const microsoftDiscoveryUrl = (tenant: string): string =>
  `${MICROSOFT}/${tenant}/v2.0/.well-known/openid-configuration`;

const base64url = (value: string): string =>
  Buffer.from(value).toString("base64url");

// An ID token as a token endpoint would return it. The signature is three
// characters of nothing: the client never looks at it.
const idToken = (claims: Record<string, unknown>): string =>
  `${base64url(JSON.stringify({ alg: "RS256" }))}.${base64url(JSON.stringify(claims))}.sig`;

const now = (): number => Math.floor(Date.now() / 1000);

const validClaims = (
  overrides: Record<string, unknown> = {},
): Record<string, unknown> => ({
  iss: ISSUER,
  aud: CLIENT_ID,
  exp: now() + 300,
  nonce: NONCE,
  sub: "subject-1",
  email: "ada@example.com",
  email_verified: true,
  name: "Ada Lovelace",
  ...overrides,
});

interface ProviderOptions {
  issuer?: string;
  discoveryUrl?: string;
  // Merged over the standard discovery document; undefined removes a field.
  document?: Record<string, unknown>;
  discovery?: FakeRoute;
  claims?: Record<string, unknown>;
  token?: FakeRoute;
  userinfo?: FakeRoute;
}

const provider = ({
  issuer = ISSUER,
  discoveryUrl = DISCOVERY_URL,
  document = {},
  discovery,
  claims = validClaims(),
  token,
  userinfo,
}: ProviderOptions = {}): FakeFetch =>
  fakeFetch({
    [discoveryUrl]:
      discovery ??
      (() =>
        jsonResponse({
          issuer,
          authorization_endpoint: AUTHORIZE_URL,
          token_endpoint: TOKEN_URL,
          userinfo_endpoint: USERINFO_URL,
          ...document,
        })),
    [TOKEN_URL]:
      token ??
      (() =>
        jsonResponse({
          access_token: "access-token-789",
          token_type: "Bearer",
          id_token: idToken(claims),
        })),
    [USERINFO_URL]:
      userinfo ??
      (() => jsonResponse({ sub: claims.sub, email: "from-userinfo@x.test" })),
  });

const generic = (overrides: Partial<OidcConfig> = {}): OidcConfig => ({
  ...genericOidcConfig({ ...CREDENTIALS, issuer: ISSUER }),
  ...overrides,
});

const exchange = (idp: FakeFetch, config: OidcConfig = generic()) =>
  createOidcClient(config, idp.fetch).exchange("the-code", VERIFIER, NONCE);

// Awaits a rejection and hands back the OAuthError, so a test can assert the
// reason and that nothing sensitive reached the message.
const failure = async (promise: Promise<unknown>): Promise<OAuthError> => {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(OAuthError);
    const oauthError = error as OAuthError;
    expect(oauthError.message).not.toContain(CLIENT_SECRET);
    return oauthError;
  }
  throw new Error("expected the call to reject");
};

const expectFailure = async (
  promise: Promise<unknown>,
  reason: OAuthErrorReason,
): Promise<OAuthError> => {
  const error = await failure(promise);
  expect(error.reason).toBe(reason);
  return error;
};

beforeEach(() => {
  clearDiscoveryCacheForTest();
});

describe("discovery", () => {
  test("is not fetched until the provider is used", () => {
    const idp = provider();

    createOidcClient(generic(), idp.fetch);

    expect(idp.requests).toHaveLength(0);
  });

  test("is fetched once and cached, across calls and clients", async () => {
    const idp = provider();

    const client = createOidcClient(generic(), idp.fetch);
    await client.authorizationUrl("s", NONCE, "c");
    await client.exchange("the-code", VERIFIER, NONCE);
    await createOidcClient(generic(), idp.fetch).authorizationUrl(
      "s",
      NONCE,
      "c",
    );

    expect(idp.to(DISCOVERY_URL)).toHaveLength(1);
  });

  test("simultaneous first uses share one fetch", async () => {
    const idp = provider();
    const client = createOidcClient(generic(), idp.fetch);

    await Promise.all([
      client.authorizationUrl("s1", NONCE, "c"),
      client.authorizationUrl("s2", NONCE, "c"),
    ]);

    expect(idp.to(DISCOVERY_URL)).toHaveLength(1);
  });

  test("a failed fetch is not cached: the next attempt retries", async () => {
    let down = true;
    const idp = provider({
      discovery: () =>
        down
          ? new Response("upstream is down", { status: 503 })
          : jsonResponse({
              issuer: ISSUER,
              authorization_endpoint: AUTHORIZE_URL,
              token_endpoint: TOKEN_URL,
            }),
    });
    const client = createOidcClient(generic(), idp.fetch);

    const error = await expectFailure(
      client.authorizationUrl("s", NONCE, "c"),
      "discovery-failed",
    );
    expect(error.message).toBe("discovery document answered HTTP 503");

    down = false;
    expect(await client.authorizationUrl("s", NONCE, "c")).toStartWith(
      AUTHORIZE_URL,
    );
    expect(idp.to(DISCOVERY_URL)).toHaveLength(2);
  });

  test("a network failure is an OAuthError, and is not cached", async () => {
    const idp = fakeFetch({});
    const client = createOidcClient(generic(), idp.fetch);

    const error = await expectFailure(
      client.authorizationUrl("s", NONCE, "c"),
      "discovery-failed",
    );
    expect(error.message).toBe("discovery document could not be reached");

    await expectFailure(
      client.authorizationUrl("s", NONCE, "c"),
      "discovery-failed",
    );
    expect(idp.requests).toHaveLength(2);
  });

  test("times out, on a five-second default", async () => {
    expect(PROVIDER_TIMEOUT_MS).toBe(5000);

    // Never answers; rejects only when the client's own signal gives up.
    const idp = provider({
      discovery: (request) =>
        new Promise((_resolve, reject) => {
          request.signal?.addEventListener("abort", () =>
            reject(request.signal?.reason),
          );
        }),
    });
    const client = createOidcClient(generic({ timeoutMs: 20 }), idp.fetch);

    const error = await expectFailure(
      client.authorizationUrl("s", NONCE, "c"),
      "discovery-failed",
    );

    expect(error.message).toBe("discovery document timed out");
    expect(idp.requests[0].signal).toBeInstanceOf(AbortSignal);
  });

  test("refuses to follow a redirect", async () => {
    const idp = provider();

    await exchange(idp);

    for (const request of idp.requests) {
      expect(request.redirect).toBe("error");
      expect(request.signal).toBeInstanceOf(AbortSignal);
    }
  });

  test("an issuer mismatch is refused, and the document is not kept", async () => {
    const idp = provider({ issuer: "https://someone-else.example.com" });
    const client = createOidcClient(generic(), idp.fetch);

    await expectFailure(
      client.authorizationUrl("s", NONCE, "c"),
      "discovery-issuer-mismatch",
    );
    await expectFailure(
      client.exchange("the-code", VERIFIER, NONCE),
      "discovery-issuer-mismatch",
    );

    expect(idp.to(DISCOVERY_URL)).toHaveLength(2);
    expect(idp.to(TOKEN_URL)).toHaveLength(0);
  });

  test("a document that isn't JSON is refused", async () => {
    const idp = provider({
      discovery: () => new Response("<html>hello</html>"),
    });

    const error = await expectFailure(exchange(idp), "discovery-failed");

    expect(error.message).toBe("discovery document did not answer with JSON");
  });

  test("a document missing an endpoint is refused", async () => {
    for (const field of [
      "issuer",
      "authorization_endpoint",
      "token_endpoint",
    ]) {
      clearDiscoveryCacheForTest();
      const idp = provider({ document: { [field]: undefined } });

      const error = await expectFailure(exchange(idp), "discovery-failed");

      expect(error.message).toBe(`discovery document has no usable ${field}`);
    }
  });

  // The ID token is trusted because of the TLS connection to the token
  // endpoint, so an https issuer may not hand out a plaintext one.
  test("an https issuer naming an http endpoint is refused", async () => {
    for (const field of ["authorization_endpoint", "token_endpoint"]) {
      clearDiscoveryCacheForTest();
      const idp = provider({
        document: { [field]: "http://id.example.com/plaintext" },
      });

      await expectFailure(exchange(idp), "discovery-failed");
      expect(idp.to(TOKEN_URL)).toHaveLength(0);
    }
  });

  test("an endpoint that isn't a URL is refused", async () => {
    const idp = provider({ document: { token_endpoint: "/token" } });

    const error = await expectFailure(exchange(idp), "discovery-failed");

    expect(error.message).toBe(
      "discovery document has no usable token_endpoint",
    );
  });

  test("an http issuer, as in local development, may name http endpoints", async () => {
    const issuer = "http://localhost:8080/realms/dev";
    const tokenUrl = `${issuer}/token`;
    const idp = fakeFetch({
      [`${issuer}/.well-known/openid-configuration`]: () =>
        jsonResponse({
          issuer,
          authorization_endpoint: `${issuer}/auth`,
          token_endpoint: tokenUrl,
        }),
      [tokenUrl]: () =>
        jsonResponse({ id_token: idToken(validClaims({ iss: issuer })) }),
    });

    const profile = await exchange(
      idp,
      genericOidcConfig({ ...CREDENTIALS, issuer }),
    );

    expect(profile.issuer).toBe(issuer);
  });
});

describe("authorization URL", () => {
  test("carries the code-flow parameters with an S256 challenge", async () => {
    const idp = provider();
    const client = createOidcClient(generic(), idp.fetch);

    const url = new URL(
      await client.authorizationUrl("the-state", NONCE, "the-challenge"),
    );

    expect(`${url.origin}${url.pathname}`).toBe(AUTHORIZE_URL);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "openid email profile",
      state: "the-state",
      nonce: NONCE,
      code_challenge: "the-challenge",
      code_challenge_method: "S256",
    });
    expect(url.toString()).not.toContain(CLIENT_SECRET);
  });

  test("keeps a query string the provider's endpoint already has", async () => {
    const idp = provider({
      document: { authorization_endpoint: `${AUTHORIZE_URL}?tenant=acme` },
    });
    const client = createOidcClient(generic(), idp.fetch);

    const url = new URL(await client.authorizationUrl("s", NONCE, "c"));

    expect(url.searchParams.get("tenant")).toBe("acme");
    expect(url.searchParams.get("state")).toBe("s");
  });

  test("OIDC_SCOPES replaces the default scopes", async () => {
    const idp = provider();
    const client = createOidcClient(
      genericOidcConfig({
        ...CREDENTIALS,
        issuer: ISSUER,
        scopes: "openid email",
      }),
      idp.fetch,
    );

    const url = new URL(await client.authorizationUrl("s", NONCE, "c"));

    expect(url.searchParams.get("scope")).toBe("openid email");
  });

  test("Google asks which account to use; the others don't", async () => {
    const google = provider({
      issuer: "https://accounts.google.com",
      discoveryUrl: GOOGLE_DISCOVERY_URL,
    });
    const googleUrl = new URL(
      await createOidcClient(
        googleConfig(CREDENTIALS),
        google.fetch,
      ).authorizationUrl("s", NONCE, "c"),
    );

    const other = provider();
    const otherUrl = new URL(
      await createOidcClient(generic(), other.fetch).authorizationUrl(
        "s",
        NONCE,
        "c",
      ),
    );

    expect(googleUrl.searchParams.get("prompt")).toBe("select_account");
    expect(otherUrl.searchParams.has("prompt")).toBe(false);
  });
});

describe("code exchange", () => {
  test("posts the code, the PKCE verifier and the redirect URI", async () => {
    const idp = provider();

    await exchange(idp);

    const [request] = idp.to(TOKEN_URL);
    expect(request.method).toBe("POST");
    expect(request.headers.get("content-type")).toBe(
      "application/x-www-form-urlencoded",
    );
    expect(request.headers.get("accept")).toBe("application/json");
    expect(Object.fromEntries(new URLSearchParams(request.body))).toEqual({
      grant_type: "authorization_code",
      code: "the-code",
      redirect_uri: REDIRECT_URI,
      code_verifier: VERIFIER,
    });
  });

  const basic = `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")}`;

  test("client_secret_basic when the document lists no methods", async () => {
    const idp = provider();

    await exchange(idp);

    const [request] = idp.to(TOKEN_URL);
    expect(request.headers.get("authorization")).toBe(basic);
    expect(request.body).not.toContain(CLIENT_SECRET);
    expect(request.body).not.toContain("client_id");
  });

  test("client_secret_basic when the document lists it among others", async () => {
    const idp = provider({
      document: {
        token_endpoint_auth_methods_supported: [
          "client_secret_post",
          "private_key_jwt",
          "client_secret_basic",
        ],
      },
    });

    await exchange(idp);

    const [request] = idp.to(TOKEN_URL);
    expect(request.headers.get("authorization")).toBe(basic);
    expect(request.body).not.toContain(CLIENT_SECRET);
  });

  test("client_secret_post when the document lists methods and basic isn't one", async () => {
    const idp = provider({
      document: {
        token_endpoint_auth_methods_supported: [
          "client_secret_post",
          "private_key_jwt",
        ],
      },
    });

    await exchange(idp);

    const [request] = idp.to(TOKEN_URL);
    const form = new URLSearchParams(request.body);
    expect(request.headers.has("authorization")).toBe(false);
    expect(form.get("client_id")).toBe(CLIENT_ID);
    expect(form.get("client_secret")).toBe(CLIENT_SECRET);
    expect(form.get("code_verifier")).toBe(VERIFIER);
  });

  // RFC 6749 §2.3.1: form-urlencode each half first, so a colon in the secret
  // can't be read as the separator.
  test("basic form-encodes the id and secret before base64", async () => {
    const idp = provider({ claims: validClaims({ aud: "client id+1" }) });

    await exchange(
      idp,
      generic({ clientId: "client id+1", clientSecret: "p:ss/w@rd é" }),
    );

    const header = idp.to(TOKEN_URL)[0].headers.get("authorization") as string;
    const decoded = Buffer.from(header.slice("Basic ".length), "base64");
    expect(decoded.toString()).toBe("client+id%2B1:p%3Ass%2Fw%40rd+%C3%A9");
  });

  test("a refused exchange reports the status and the OAuth error code, nothing else", async () => {
    const idp = provider({
      token: () =>
        jsonResponse(
          {
            error: "invalid_grant",
            error_description: "Code for trace 4f1c was already redeemed",
          },
          400,
        ),
    });

    const error = await expectFailure(exchange(idp), "token-request-failed");

    expect(error.message).toBe(
      "token endpoint answered HTTP 400 (invalid_grant)",
    );
  });

  test("an error field that isn't shaped like a code is left out", async () => {
    const idp = provider({
      token: () =>
        jsonResponse({ error: "<script>alert(1)</script> go away" }, 401),
    });

    const error = await expectFailure(exchange(idp), "token-request-failed");

    expect(error.message).toBe("token endpoint answered HTTP 401");
  });

  test("a network failure at the token endpoint is an OAuthError", async () => {
    const idp = provider({
      token: () => {
        throw new TypeError("socket closed");
      },
    });

    const error = await expectFailure(exchange(idp), "token-request-failed");

    expect(error.message).toBe("token endpoint could not be reached");
  });

  test("a response without an id_token is an error", async () => {
    const idp = provider({
      token: () => jsonResponse({ access_token: "access-token-789" }),
    });

    await expectFailure(exchange(idp), "token-response-invalid");
  });

  test("a response that isn't an object is an error", async () => {
    const idp = provider({ token: () => jsonResponse(["id_token"]) });

    await expectFailure(exchange(idp), "token-response-invalid");
  });

  test("returns the normalised profile and none of the tokens", async () => {
    const idp = provider();

    const profile = await exchange(idp);

    expect(profile).toEqual({
      provider: "oidc",
      issuer: ISSUER,
      subject: "subject-1",
      email: "ada@example.com",
      emailVerified: true,
      name: "Ada Lovelace",
    });
  });
});

describe("ID token checks", () => {
  // Each case breaks exactly one thing in an otherwise valid token.
  const rejects = async (
    claims: Record<string, unknown>,
    reason: OAuthErrorReason,
  ): Promise<void> => {
    clearDiscoveryCacheForTest();
    const idp = provider({ claims: validClaims(claims) });
    await expectFailure(exchange(idp), reason);
    // Nothing is fetched on the strength of a token that failed.
    expect(idp.to(USERINFO_URL)).toHaveLength(0);
  };

  const accepts = async (claims: Record<string, unknown>): Promise<void> => {
    clearDiscoveryCacheForTest();
    const profile = await exchange(provider({ claims: validClaims(claims) }));
    expect(profile.subject).toBe("subject-1");
  };

  test("wrong iss", async () => {
    await rejects({ iss: "https://evil.example.com" }, "id-token-issuer");
    await rejects({ iss: `${ISSUER}/` }, "id-token-issuer");
    await rejects({ iss: undefined }, "id-token-issuer");
  });

  test("wrong aud", async () => {
    await rejects({ aud: "another-client" }, "id-token-audience");
    await rejects({ aud: ["another-client"] }, "id-token-audience");
    await rejects({ aud: undefined }, "id-token-audience");
  });

  test("an aud array with a bad azp", async () => {
    await rejects(
      { aud: [CLIENT_ID, "another-client"], azp: "another-client" },
      "id-token-audience",
    );
  });

  test("several audiences and no azp", async () => {
    await rejects({ aud: [CLIENT_ID, "another-client"] }, "id-token-audience");
  });

  test("an azp naming another client, even with aud right", async () => {
    await rejects({ azp: "another-client" }, "id-token-audience");
  });

  test("an aud array is accepted when azp is this client", async () => {
    await accepts({ aud: [CLIENT_ID, "another-client"], azp: CLIENT_ID });
    await accepts({ aud: [CLIENT_ID] });
    await accepts({ azp: CLIENT_ID });
  });

  test("expired", async () => {
    await rejects({ exp: now() - 3600 }, "id-token-expired");
    await rejects({ exp: undefined }, "id-token-expired");
    await rejects({ exp: String(now() + 300) }, "id-token-expired");
  });

  test("sixty seconds of clock skew are allowed, and no more", async () => {
    await accepts({ exp: now() - 30 });
    await rejects({ exp: now() - 90 }, "id-token-expired");
  });

  test("nonce mismatch", async () => {
    await rejects({ nonce: "someone-elses-nonce" }, "id-token-nonce");
    await rejects({ nonce: undefined }, "id-token-nonce");
  });

  test("no subject", async () => {
    await rejects({ sub: undefined }, "id-token-subject");
    await rejects({ sub: "" }, "id-token-subject");
    await rejects({ sub: 42 }, "id-token-subject");
  });

  test("a malformed token", async () => {
    const payload = base64url(JSON.stringify(validClaims()));
    const malformed = [
      "not-a-jwt",
      `header.${payload}`,
      `a.${payload}.c.d.e`,
      "header.!!!not base64!!!.sig",
      `header.${base64url("not json")}.sig`,
      `header.${base64url('["an","array"]')}.sig`,
      `header.${base64url("null")}.sig`,
      "header..sig",
    ];

    for (const token of malformed) {
      clearDiscoveryCacheForTest();
      const idp = provider({
        token: () => jsonResponse({ id_token: token }),
      });

      await expectFailure(exchange(idp), "id-token-malformed");
    }
  });

  // JWTs drop base64 padding. Three payloads whose lengths leave 0, 1 and 2
  // characters of it missing.
  test("decodes a payload whatever padding it is missing", async () => {
    for (const name of ["Ada", "Adaa", "Adaaa"]) {
      clearDiscoveryCacheForTest();
      const claims = validClaims({ name: `${name} Løvelace ✓` });
      expect(idToken(claims)).not.toContain("=");

      const profile = await exchange(provider({ claims }));

      expect(profile.name).toBe(`${name} Løvelace ✓`);
    }
  });
});

describe("email trust", () => {
  test("email_verified must be the boolean true", async () => {
    for (const value of [false, "true", 1, undefined, null]) {
      clearDiscoveryCacheForTest();
      const profile = await exchange(
        provider({ claims: validClaims({ email_verified: value }) }),
      );

      expect(profile.email).toBe("ada@example.com");
      expect(profile.emailVerified).toBe(false);
    }
  });

  test("no email is never a verified email", async () => {
    const idp = provider({
      claims: validClaims({ email: undefined, email_verified: true }),
      document: { userinfo_endpoint: undefined },
    });

    const profile = await exchange(idp);

    expect(profile.email).toBeNull();
    expect(profile.emailVerified).toBe(false);
  });

  test("a missing name is null", async () => {
    const profile = await exchange(
      provider({ claims: validClaims({ name: undefined }) }),
    );

    expect(profile.name).toBeNull();
  });
});

describe("userinfo fallback", () => {
  const noEmail = (): Record<string, unknown> =>
    validClaims({ email: undefined, email_verified: undefined });

  test("is not called when the ID token has an email", async () => {
    const idp = provider();

    await exchange(idp);

    expect(idp.to(USERINFO_URL)).toHaveLength(0);
  });

  test("supplies the email when the ID token has none", async () => {
    const idp = provider({
      claims: noEmail(),
      userinfo: () =>
        jsonResponse({
          sub: "subject-1",
          email: "ada@userinfo.example",
          email_verified: true,
        }),
    });

    const profile = await exchange(idp);

    const [request] = idp.to(USERINFO_URL);
    expect(request.method).toBe("GET");
    expect(request.headers.get("authorization")).toBe(
      "Bearer access-token-789",
    );
    expect(profile.email).toBe("ada@userinfo.example");
    expect(profile.emailVerified).toBe(true);
    expect(profile.name).toBe("Ada Lovelace");
  });

  // The ID token vouching for an address it didn't carry vouches for nothing.
  test("an address from userinfo is only verified if userinfo says so", async () => {
    const idp = provider({
      claims: validClaims({ email: undefined, email_verified: true }),
      userinfo: () =>
        jsonResponse({ sub: "subject-1", email: "ada@userinfo.example" }),
    });

    const profile = await exchange(idp);

    expect(profile.email).toBe("ada@userinfo.example");
    expect(profile.emailVerified).toBe(false);
  });

  test("a userinfo response about another subject is an error", async () => {
    for (const sub of ["someone-else", undefined]) {
      clearDiscoveryCacheForTest();
      const idp = provider({
        claims: noEmail(),
        userinfo: () => jsonResponse({ sub, email: "victim@example.com" }),
      });

      await expectFailure(exchange(idp), "userinfo-subject-mismatch");
    }
  });

  test("a userinfo response that isn't an object is an error", async () => {
    const idp = provider({
      claims: noEmail(),
      userinfo: () => jsonResponse(["ada@userinfo.example"]),
    });

    await expectFailure(exchange(idp), "userinfo-failed");
  });

  test("a failed userinfo call is an error", async () => {
    const idp = provider({
      claims: noEmail(),
      userinfo: () => new Response("nope", { status: 401 }),
    });

    const error = await expectFailure(exchange(idp), "userinfo-failed");

    expect(error.message).toBe("userinfo endpoint answered HTTP 401");
  });

  test("with no userinfo endpoint, or no access token, there is simply no email", async () => {
    const withoutEndpoint = await exchange(
      provider({
        claims: noEmail(),
        document: { userinfo_endpoint: undefined },
      }),
    );
    expect(withoutEndpoint.email).toBeNull();

    clearDiscoveryCacheForTest();
    const idp = provider({
      token: () => jsonResponse({ id_token: idToken(noEmail()) }),
    });
    const withoutToken = await exchange(idp);
    expect(withoutToken.email).toBeNull();
    expect(idp.to(USERINFO_URL)).toHaveLength(0);
  });
});

describe("Google", () => {
  const GOOGLE_ISSUER = "https://accounts.google.com";

  const google = (claims: Record<string, unknown>): FakeFetch =>
    provider({
      issuer: GOOGLE_ISSUER,
      discoveryUrl: GOOGLE_DISCOVERY_URL,
      claims: validClaims(claims),
    });

  test("accepts iss with or without the scheme, and stores one issuer", async () => {
    for (const iss of [GOOGLE_ISSUER, "accounts.google.com"]) {
      clearDiscoveryCacheForTest();

      const profile = await exchange(
        google({ iss }),
        googleConfig(CREDENTIALS),
      );

      expect(profile).toEqual({
        provider: "google",
        issuer: GOOGLE_ISSUER,
        subject: "subject-1",
        email: "ada@example.com",
        emailVerified: true,
        name: "Ada Lovelace",
      });
    }
  });

  test("refuses any other iss", async () => {
    for (const iss of [
      "https://accounts.google.com.evil.example",
      "google.com",
    ]) {
      clearDiscoveryCacheForTest();

      await expectFailure(
        exchange(google({ iss }), googleConfig(CREDENTIALS)),
        "id-token-issuer",
      );
    }
  });

  test("an unverified Google address is not trusted", async () => {
    const profile = await exchange(
      google({ iss: GOOGLE_ISSUER, email_verified: false }),
      googleConfig(CREDENTIALS),
    );

    expect(profile.emailVerified).toBe(false);
  });
});

describe("Microsoft", () => {
  const TEMPLATE = `${MICROSOFT}/{tenantid}/v2.0`;
  const tenantIssuer = (tenant: string): string =>
    `${MICROSOFT}/${tenant}/v2.0`;

  const microsoftClaims = (
    overrides: Record<string, unknown> = {},
  ): Record<string, unknown> =>
    validClaims({
      iss: tenantIssuer(TENANT),
      tid: TENANT,
      oid: "object-id-1",
      sub: "pairwise-sub-1",
      email_verified: undefined,
      ...overrides,
    });

  const microsoft = (
    tenant: string,
    documentIssuer: string,
    claims: Record<string, unknown> = microsoftClaims(),
  ): FakeFetch =>
    provider({
      issuer: documentIssuer,
      discoveryUrl: microsoftDiscoveryUrl(tenant.toLowerCase()),
      claims,
    });

  const config = (tenant: string): OidcConfig =>
    microsoftConfig({ ...CREDENTIALS, tenant });

  test("fills the {tenantid} template with the token's tid", async () => {
    for (const tenant of ["organizations", "common"]) {
      clearDiscoveryCacheForTest();

      const profile = await exchange(
        microsoft(tenant, TEMPLATE),
        config(tenant),
      );

      expect(profile).toEqual({
        provider: "microsoft",
        // The token's own iss, which is what carries the tenant.
        issuer: tenantIssuer(TENANT),
        // oid, not the pairwise sub.
        subject: "object-id-1",
        email: "ada@example.com",
        emailVerified: false,
        name: "Ada Lovelace",
      });
    }
  });

  test("two tenants are two issuers", async () => {
    const profile = await exchange(
      microsoft(
        "organizations",
        TEMPLATE,
        microsoftClaims({ iss: tenantIssuer(OTHER_TENANT), tid: OTHER_TENANT }),
      ),
      config("organizations"),
    );

    expect(profile.issuer).toBe(tenantIssuer(OTHER_TENANT));
  });

  test("refuses an iss that isn't the template filled with tid", async () => {
    const wrong = [
      { iss: tenantIssuer(OTHER_TENANT) },
      { iss: TEMPLATE },
      { iss: `https://evil.example.com/${TENANT}/v2.0` },
      { iss: `https://sts.windows.net/${TENANT}/` },
    ];

    for (const claims of wrong) {
      clearDiscoveryCacheForTest();

      await expectFailure(
        exchange(
          microsoft("organizations", TEMPLATE, microsoftClaims(claims)),
          config("organizations"),
        ),
        "id-token-issuer",
      );
    }
  });

  test("requires tid", async () => {
    await expectFailure(
      exchange(
        microsoft(
          "organizations",
          TEMPLATE,
          microsoftClaims({ tid: undefined }),
        ),
        config("organizations"),
      ),
      "id-token-issuer",
    );
  });

  // String.prototype.replace would expand "$&" to the placeholder itself.
  test("a tid is substituted literally", async () => {
    await expectFailure(
      exchange(
        microsoft(
          "organizations",
          TEMPLATE,
          microsoftClaims({ tid: "$&", iss: TEMPLATE }),
        ),
        config("organizations"),
      ),
      "id-token-issuer",
    );
  });

  test("requires oid, and never falls back to sub", async () => {
    await expectFailure(
      exchange(
        microsoft(
          "organizations",
          TEMPLATE,
          microsoftClaims({ oid: undefined }),
        ),
        config("organizations"),
      ),
      "id-token-subject",
    );
  });

  test("a single tenant's issuer is concrete, and holds tokens to that tenant", async () => {
    const profile = await exchange(
      microsoft(TENANT, tenantIssuer(TENANT)),
      config(TENANT),
    );
    expect(profile.issuer).toBe(tenantIssuer(TENANT));

    clearDiscoveryCacheForTest();
    await expectFailure(
      exchange(
        microsoft(
          TENANT,
          tenantIssuer(TENANT),
          microsoftClaims({
            iss: tenantIssuer(OTHER_TENANT),
            tid: OTHER_TENANT,
          }),
        ),
        config(TENANT),
      ),
      "id-token-issuer",
    );
  });

  test("a tenant GUID configured in capitals is used in lower case", async () => {
    const idp = microsoft(TENANT, tenantIssuer(TENANT));

    const profile = await exchange(idp, config(TENANT.toUpperCase()));

    expect(idp.requests[0].url).toBe(microsoftDiscoveryUrl(TENANT));
    expect(profile.issuer).toBe(tenantIssuer(TENANT));
  });

  test("a single tenant refuses a document for another tenant, or the template", async () => {
    for (const documentIssuer of [tenantIssuer(OTHER_TENANT), TEMPLATE]) {
      clearDiscoveryCacheForTest();

      await expectFailure(
        exchange(microsoft(TENANT, documentIssuer), config(TENANT)),
        "discovery-issuer-mismatch",
      );
    }
  });

  test("a multi-tenant value refuses a document that isn't the template", async () => {
    for (const documentIssuer of [
      tenantIssuer(TENANT),
      "https://evil.example.com/{tenantid}/v2.0",
    ]) {
      clearDiscoveryCacheForTest();

      await expectFailure(
        exchange(
          microsoft("organizations", documentIssuer),
          config("organizations"),
        ),
        "discovery-issuer-mismatch",
      );
    }
  });

  // Both resolve to a tenant GUID the configuration doesn't spell out.
  test("consumers and a tenant domain accept a concrete Microsoft issuer", async () => {
    for (const tenant of ["consumers", "contoso.onmicrosoft.com"]) {
      clearDiscoveryCacheForTest();

      const profile = await exchange(
        microsoft(tenant, tenantIssuer(TENANT)),
        config(tenant),
      );
      expect(profile.issuer).toBe(tenantIssuer(TENANT));

      clearDiscoveryCacheForTest();
      await expectFailure(
        exchange(
          microsoft(tenant, `https://evil.example.com/${TENANT}/v2.0`),
          config(tenant),
        ),
        "discovery-issuer-mismatch",
      );
    }
  });

  test("the email is trusted only when xms_edov is the boolean true", async () => {
    const verified = await exchange(
      microsoft("organizations", TEMPLATE, microsoftClaims({ xms_edov: true })),
      config("organizations"),
    );
    expect(verified.emailVerified).toBe(true);

    // Absent, false, a string, and email_verified standing in for it.
    const untrusted = [
      {},
      { xms_edov: false },
      { xms_edov: "true" },
      { xms_edov: 1 },
      { email_verified: true },
    ];
    for (const claims of untrusted) {
      clearDiscoveryCacheForTest();

      const profile = await exchange(
        microsoft("organizations", TEMPLATE, microsoftClaims(claims)),
        config("organizations"),
      );

      expect(profile.email).toBe("ada@example.com");
      expect(profile.emailVerified).toBe(false);
    }
  });

  test("an address from userinfo is never trusted, whatever the ID token said", async () => {
    const idp = provider({
      issuer: TEMPLATE,
      discoveryUrl: microsoftDiscoveryUrl("organizations"),
      claims: microsoftClaims({ email: undefined, xms_edov: true }),
      userinfo: () =>
        jsonResponse({
          sub: "pairwise-sub-1",
          email: "ada@contoso.example",
          email_verified: true,
        }),
    });

    const profile = await exchange(idp, config("organizations"));

    expect(profile.email).toBe("ada@contoso.example");
    expect(profile.emailVerified).toBe(false);
  });
});

describe("generic OIDC", () => {
  // Auth0 and others end their issuer in a slash, and it is part of the value.
  test("an issuer with a trailing slash is compared exactly, and discovered without doubling it", async () => {
    const issuer = "https://tenant.auth.example.com/";
    const discoveryUrl =
      "https://tenant.auth.example.com/.well-known/openid-configuration";
    const config = genericOidcConfig({ ...CREDENTIALS, issuer });

    const idp = provider({
      issuer,
      discoveryUrl,
      claims: validClaims({ iss: issuer }),
    });
    const profile = await exchange(idp, config);

    expect(idp.requests[0].url).toBe(discoveryUrl);
    expect(profile.issuer).toBe(issuer);

    clearDiscoveryCacheForTest();
    await expectFailure(
      exchange(provider({ issuer: issuer.slice(0, -1), discoveryUrl }), config),
      "discovery-issuer-mismatch",
    );

    clearDiscoveryCacheForTest();
    await expectFailure(
      exchange(
        provider({
          issuer,
          discoveryUrl,
          claims: validClaims({ iss: issuer.slice(0, -1) }),
        }),
        config,
      ),
      "id-token-issuer",
    );
  });
});

describe("isMicrosoftTenant", () => {
  test("accepts the keywords, a GUID and a domain", () => {
    for (const tenant of [
      "common",
      "organizations",
      "consumers",
      TENANT,
      TENANT.toUpperCase(),
      "contoso.onmicrosoft.com",
      "contoso.com",
    ]) {
      expect(isMicrosoftTenant(tenant)).toBe(true);
    }
  });

  test("refuses anything else", () => {
    for (const tenant of [
      "",
      "organisations",
      "Common",
      "contoso",
      "8f6b1c2e-4a7d-4e1b-9c3f",
      "contoso.com/evil",
      "contoso.com?x=1",
      "https://contoso.com",
      "-contoso.com",
      "con toso.com",
    ]) {
      expect(isMicrosoftTenant(tenant)).toBe(false);
    }
  });
});
