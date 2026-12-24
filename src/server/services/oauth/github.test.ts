import { describe, expect, test } from "bun:test";
import {
  type FakeFetch,
  type FakeRoute,
  fakeFetch,
  jsonResponse,
} from "../../test-utils/fake-fetch";
import { createGitHubClient, type GitHubConfig } from "./github";
import { OAuthError, type OAuthErrorReason } from "./http";

const CLIENT_ID = "Iv1.client";
const CLIENT_SECRET = "github-secret-456";
const ACCESS_TOKEN = "gho_access_token_789";
const REDIRECT_URI = "http://localhost:3000/auth/oauth/github/callback";

const TOKEN_URL = "https://github.com/login/oauth/access_token";
const USER_URL = "https://api.github.com/user";
const EMAILS_URL = "https://api.github.com/user/emails";

const CONFIG: GitHubConfig = {
  clientId: CLIENT_ID,
  clientSecret: CLIENT_SECRET,
  redirectUri: REDIRECT_URI,
  appName: "Test App",
};

const VERIFIED_PRIMARY = {
  email: "octocat@example.com",
  primary: true,
  verified: true,
  visibility: "private",
};

interface GitHubOptions {
  token?: FakeRoute;
  user?: FakeRoute;
  emails?: unknown;
  emailsRoute?: FakeRoute;
}

const github = ({
  token,
  user,
  emails = [VERIFIED_PRIMARY],
  emailsRoute,
}: GitHubOptions = {}): FakeFetch =>
  fakeFetch({
    [TOKEN_URL]:
      token ??
      (() =>
        jsonResponse({
          access_token: ACCESS_TOKEN,
          token_type: "bearer",
          scope: "read:user,user:email",
        })),
    [USER_URL]:
      user ??
      (() =>
        jsonResponse({ id: 583231, login: "octocat", name: "The Octocat" })),
    [EMAILS_URL]: emailsRoute ?? (() => jsonResponse(emails)),
  });

const exchange = (api: FakeFetch, config: GitHubConfig = CONFIG) =>
  createGitHubClient(config, api.fetch).exchange(
    "the-code",
    "the-verifier",
    "unused-nonce",
  );

// Awaits a rejection and hands back the OAuthError. Neither the client secret
// nor the access token may ever reach a message.
const expectFailure = async (
  promise: Promise<unknown>,
  reason: OAuthErrorReason,
): Promise<OAuthError> => {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(OAuthError);
    const oauthError = error as OAuthError;
    expect(oauthError.reason).toBe(reason);
    expect(oauthError.message).not.toContain(CLIENT_SECRET);
    expect(oauthError.message).not.toContain(ACCESS_TOKEN);
    return oauthError;
  }
  throw new Error("expected the call to reject");
};

describe("authorization URL", () => {
  test("carries the state, the scopes and an S256 challenge", async () => {
    const api = github();
    const client = createGitHubClient(CONFIG, api.fetch);

    const url = new URL(
      await client.authorizationUrl("the-state", "unused", "the-challenge"),
    );

    expect(`${url.origin}${url.pathname}`).toBe(
      "https://github.com/login/oauth/authorize",
    );
    expect(Object.fromEntries(url.searchParams)).toEqual({
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "read:user user:email",
      state: "the-state",
      code_challenge: "the-challenge",
      code_challenge_method: "S256",
    });
    expect(api.requests).toHaveLength(0);
  });
});

describe("code exchange", () => {
  test("posts the code and the PKCE verifier, asking for JSON", async () => {
    const api = github();

    await exchange(api);

    const [request] = api.to(TOKEN_URL);
    expect(request.method).toBe("POST");
    expect(request.headers.get("accept")).toBe("application/json");
    expect(Object.fromEntries(new URLSearchParams(request.body))).toEqual({
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      code: "the-code",
      redirect_uri: REDIRECT_URI,
      code_verifier: "the-verifier",
    });
    expect(request.redirect).toBe("error");
    expect(request.signal).toBeInstanceOf(AbortSignal);
  });

  // GitHub answers a refused exchange with HTTP 200.
  test("an error field in a 200 response is a failure", async () => {
    const api = github({
      token: () =>
        jsonResponse({
          error: "bad_verification_code",
          error_description: "The code passed is incorrect or expired.",
        }),
    });

    const error = await expectFailure(exchange(api), "token-request-failed");

    expect(error.message).toBe(
      "GitHub token endpoint refused the code (bad_verification_code)",
    );
    expect(api.to(USER_URL)).toHaveLength(0);
  });

  test("an error field wins over an access token sent with it", async () => {
    const api = github({
      token: () =>
        jsonResponse({ error: "Not A Code!", access_token: ACCESS_TOKEN }),
    });

    const error = await expectFailure(exchange(api), "token-request-failed");

    expect(error.message).toBe("GitHub token endpoint refused the code");
    expect(api.to(USER_URL)).toHaveLength(0);
  });

  test("a response with no access token is an error", async () => {
    for (const body of [{}, { access_token: "" }, ["nope"]]) {
      const api = github({ token: () => jsonResponse(body) });

      await expectFailure(exchange(api), "token-response-invalid");
      expect(api.to(USER_URL)).toHaveLength(0);
    }
  });

  test("a bad status, a network failure and a non-JSON body are OAuthErrors", async () => {
    const failures: FakeRoute[] = [
      () => new Response("Service Unavailable", { status: 503 }),
      () => {
        throw new TypeError("socket closed");
      },
      () => new Response("access_token=abc&token_type=bearer"),
    ];

    for (const token of failures) {
      await expectFailure(exchange(github({ token })), "token-request-failed");
    }
  });

  test("times out", async () => {
    const api = github({
      token: (request) =>
        new Promise((_resolve, reject) => {
          request.signal?.addEventListener("abort", () =>
            reject(request.signal?.reason),
          );
        }),
    });

    const error = await expectFailure(
      exchange(api, { ...CONFIG, timeoutMs: 20 }),
      "token-request-failed",
    );

    expect(error.message).toBe("GitHub token endpoint timed out");
  });
});

describe("API calls", () => {
  test("send the bearer token, a User-Agent and the API version", async () => {
    const api = github();

    await exchange(api);

    const calls = [...api.to(USER_URL), ...api.to(EMAILS_URL)];
    expect(calls).toHaveLength(2);
    for (const request of calls) {
      expect(request.method).toBe("GET");
      expect(request.headers.get("authorization")).toBe(
        `Bearer ${ACCESS_TOKEN}`,
      );
      expect(request.headers.get("user-agent")).toBe("Test App");
      expect(request.headers.get("x-github-api-version")).toBe("2022-11-28");
      expect(request.headers.get("accept")).toBe("application/vnd.github+json");
      expect(request.redirect).toBe("error");
    }
  });

  test("asks for a full page of addresses", async () => {
    const api = github();

    await exchange(api);

    expect(api.to(EMAILS_URL)[0].url).toBe(`${EMAILS_URL}?per_page=100`);
  });

  // A header value must be printable ASCII; an app name needn't be.
  test("an app name is made safe for a header", async () => {
    const accented = github();
    await exchange(accented, { ...CONFIG, appName: "Café ☕ Billet\r\n" });
    expect(accented.to(USER_URL)[0].headers.get("user-agent")).toBe(
      "Caf  Billet",
    );

    const emoji = github();
    await exchange(emoji, { ...CONFIG, appName: "☕" });
    expect(emoji.to(USER_URL)[0].headers.get("user-agent")).toBe("Billet");
  });

  test("a failed API call is an OAuthError", async () => {
    await expectFailure(
      exchange(
        github({ user: () => jsonResponse({ message: "Bad creds" }, 401) }),
      ),
      "profile-request-failed",
    );

    const error = await expectFailure(
      exchange(
        github({
          emailsRoute: () => jsonResponse({ message: "Not Found" }, 404),
        }),
      ),
      "profile-request-failed",
    );
    expect(error.message).toBe("GitHub user emails answered HTTP 404");
  });
});

describe("profile", () => {
  test("a verified primary address is used", async () => {
    const profile = await exchange(github());

    expect(profile).toEqual({
      provider: "github",
      issuer: "https://github.com",
      subject: "583231",
      email: "octocat@example.com",
      emailVerified: true,
      name: "The Octocat",
    });
  });

  test("carries nothing but the profile: no access token", async () => {
    const profile = await exchange(github());

    expect(JSON.stringify(profile)).not.toContain(ACCESS_TOKEN);
    expect(Object.keys(profile).sort()).toEqual([
      "email",
      "emailVerified",
      "issuer",
      "name",
      "provider",
      "subject",
    ]);
  });

  test("the subject is the numeric id, never the login", async () => {
    const profile = await exchange(
      github({
        user: () =>
          jsonResponse({ id: 42, login: "renamed-since", name: null }),
      }),
    );

    expect(profile.subject).toBe("42");
    expect(JSON.stringify(profile)).not.toContain("renamed-since");
    expect(profile.name).toBeNull();
  });

  test("a user without a numeric id is refused, whatever the login", async () => {
    for (const id of [undefined, null, "583231", 1.5]) {
      await expectFailure(
        exchange(
          github({ user: () => jsonResponse({ id, login: "octocat" }) }),
        ),
        "profile-invalid",
      );
    }
  });

  test("the verified primary is picked out from the other addresses", async () => {
    const profile = await exchange(
      github({
        emails: [
          { email: "old@example.com", primary: false, verified: true },
          { email: "new@example.com", primary: false, verified: false },
          VERIFIED_PRIMARY,
        ],
      }),
    );

    expect(profile.email).toBe("octocat@example.com");
    expect(profile.emailVerified).toBe(true);
  });

  test("an unverified primary is refused, even beside a verified secondary", async () => {
    const profile = await exchange(
      github({
        emails: [
          { email: "primary@example.com", primary: true, verified: false },
          { email: "other@example.com", primary: false, verified: true },
        ],
      }),
    );

    expect(profile.email).toBeNull();
    expect(profile.emailVerified).toBe(false);
  });

  test("no addresses at all is refused", async () => {
    const profile = await exchange(github({ emails: [] }));

    expect(profile.email).toBeNull();
    expect(profile.emailVerified).toBe(false);
    expect(profile.subject).toBe("583231");
  });

  test("primary and verified must be the boolean true", async () => {
    const profile = await exchange(
      github({
        emails: [
          { email: "a@example.com", primary: "true", verified: true },
          { email: "b@example.com", primary: true, verified: 1 },
          { email: "", primary: true, verified: true },
          "c@example.com",
          null,
        ],
      }),
    );

    expect(profile.email).toBeNull();
    expect(profile.emailVerified).toBe(false);
  });

  test("an emails response that isn't a list is an error", async () => {
    await expectFailure(
      exchange(github({ emails: { message: "nope" } })),
      "profile-invalid",
    );
  });
});
