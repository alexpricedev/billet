import { isRecord, OAuthError, oauthErrorCode, requestJson } from "./http";
import type { OAuthClient, ProviderProfile } from "./types";

// GitHub is OAuth 2, not OpenID Connect: there is no ID token and no discovery
// document, so who signed in is read from the REST API with the access token.
// That token is used for the two calls below and then dropped — it is never
// returned, stored or logged.

export const GITHUB_ISSUER = "https://github.com";

const AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const TOKEN_URL = "https://github.com/login/oauth/access_token";
const USER_URL = "https://api.github.com/user";
// The default page is 30 addresses and the primary can be anywhere in the
// list; 100 is the most one page holds.
const EMAILS_URL = "https://api.github.com/user/emails?per_page=100";

// `read:user` for the profile, `user:email` for /user/emails. The address on
// the public profile is neither verified nor necessarily the primary one.
const SCOPES = "read:user user:email";

const API_VERSION = "2022-11-28";

export interface GitHubConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  // APP_NAME. GitHub's API refuses a request with no User-Agent.
  appName: string;
  // Defaults to PROVIDER_TIMEOUT_MS. Here so a test can make it short.
  timeoutMs?: number;
}

// A header value has to be printable ASCII, and an app's name doesn't.
const userAgent = (appName: string): string =>
  appName.replace(/[^\x20-\x7e]/g, "").trim() || "Billet";

export const createGitHubClient = (
  config: GitHubConfig,
  fetchImpl: typeof fetch = fetch,
): OAuthClient => {
  const exchangeCode = async (
    code: string,
    codeVerifier: string,
  ): Promise<string> => {
    const body = await requestJson({
      fetchImpl,
      url: TOKEN_URL,
      init: {
        method: "POST",
        headers: {
          // Without this GitHub answers form-encoded.
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          client_id: config.clientId,
          client_secret: config.clientSecret,
          code,
          redirect_uri: config.redirectUri,
          code_verifier: codeVerifier,
        }).toString(),
      },
      timeoutMs: config.timeoutMs,
      reason: "token-request-failed",
      what: "GitHub token endpoint",
    });

    // GitHub documents a refused exchange — a spent code, a wrong secret — as
    // HTTP 200 with an `error` field, so a 200 alone proves nothing. A failed
    // PKCE check answers 400, which requestJson has already thrown on.
    if (isRecord(body) && body.error !== undefined) {
      const errorCode = oauthErrorCode(body);
      throw new OAuthError(
        "token-request-failed",
        `GitHub token endpoint refused the code${errorCode ? ` (${errorCode})` : ""}`,
      );
    }

    if (
      !isRecord(body) ||
      typeof body.access_token !== "string" ||
      !body.access_token
    ) {
      throw new OAuthError(
        "token-response-invalid",
        "GitHub token endpoint answered without an access token",
      );
    }
    return body.access_token;
  };

  const api = (url: string, accessToken: string, what: string) =>
    requestJson({
      fetchImpl,
      url,
      init: {
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${accessToken}`,
          "User-Agent": userAgent(config.appName),
          "X-GitHub-Api-Version": API_VERSION,
        },
      },
      timeoutMs: config.timeoutMs,
      reason: "profile-request-failed",
      what,
    });

  return {
    // GitHub has no nonce: that belongs to OpenID Connect's ID token.
    async authorizationUrl(state, _nonce, codeChallenge) {
      const url = new URL(AUTHORIZE_URL);
      url.search = new URLSearchParams({
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        scope: SCOPES,
        state,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
      }).toString();
      return url.toString();
    },

    async exchange(code, codeVerifier) {
      const accessToken = await exchangeCode(code, codeVerifier);

      const user = await api(USER_URL, accessToken, "GitHub user");
      // The numeric id, which never changes. `login` is a name its owner can
      // change and someone else can then register, so an identity keyed on it
      // would pass to whoever took the name next.
      if (!isRecord(user) || !Number.isSafeInteger(user.id)) {
        throw new OAuthError(
          "profile-invalid",
          "GitHub user has no numeric id",
        );
      }

      const emails = await api(EMAILS_URL, accessToken, "GitHub user emails");
      if (!Array.isArray(emails)) {
        throw new OAuthError(
          "profile-invalid",
          "GitHub user emails did not answer with a list",
        );
      }

      // Only the address that is both primary and verified. An unverified
      // primary, or a verified address that isn't primary, is not offered as
      // an unverified email either: with none, the linking rules refuse the
      // sign-in rather than start an email confirmation for an address GitHub
      // itself wouldn't vouch for.
      const primary = emails.find(
        (entry) =>
          isRecord(entry) &&
          entry.primary === true &&
          entry.verified === true &&
          typeof entry.email === "string" &&
          entry.email.length > 0,
      ) as { email: string } | undefined;

      const profile: ProviderProfile = {
        provider: "github",
        issuer: GITHUB_ISSUER,
        subject: String(user.id),
        email: primary?.email ?? null,
        emailVerified: primary !== undefined,
        name: typeof user.name === "string" && user.name ? user.name : null,
      };
      return profile;
    },
  };
};
