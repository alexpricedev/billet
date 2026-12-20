import { isRecord, OAuthError, requestJson } from "./http";
import type { OAuthClient, ProviderKey, ProviderProfile } from "./types";

// One OpenID Connect client for Google, Microsoft and the generic issuer:
// authorization code flow with PKCE, written against the spec rather than
// taken from a package. The three differ only in the hooks on `OidcConfig`,
// and the presets at the bottom of this file are where those differences are
// written down.

export type IdTokenClaims = Record<string, unknown>;

export interface OidcConfig {
  provider: ProviderKey;
  // The full `.well-known/openid-configuration` URL.
  discoveryUrl: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  // Space-separated, as it goes on the wire.
  scopes: string;
  // Added to the authorization URL as-is.
  authorizeParams?: Record<string, string>;
  // Defaults to PROVIDER_TIMEOUT_MS. Here so a test can make it short.
  timeoutMs?: number;
  // Whether the discovery document's `issuer` is the one this configuration
  // was written for.
  discoveryIssuerMatches(documentIssuer: string): boolean;
  // Whether an ID token's `iss` is acceptable, given the discovery document's
  // issuer.
  tokenIssuerMatches(claims: IdTokenClaims, documentIssuer: string): boolean;
  // The issuer the identity is stored under. It is half of the key the linking
  // rules look identities up by, so it has to be the same string on every
  // sign-in by the same account.
  issuerFrom(claims: IdTokenClaims): string;
  // The provider's stable user id, or null when the token doesn't carry one.
  subjectFrom(claims: IdTokenClaims): string | null;
  // Whether the provider vouches that the email belongs to the user. Given the
  // claims the email was read from: the ID token's, or userinfo's.
  emailVerifiedFrom(claims: IdTokenClaims): boolean;
}

interface DiscoveryDocument {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint: string | null;
  // null when the document doesn't say, which the spec defines as basic.
  tokenAuthMethods: string[] | null;
}

// Tolerance for the provider's clock and ours disagreeing about `exp`.
const CLOCK_SKEW_SECONDS = 60;

const nonEmptyString = (value: unknown): string | null =>
  typeof value === "string" && value.length > 0 ? value : null;

// An endpoint is where the client secret and the authorization code are sent,
// and the ID token is trusted because of the TLS connection it came back over
// (see `decodeIdToken`). So a document served over https may not name an http
// endpoint. An http issuer is a local identity provider in development — in
// production `validateEnv()` refuses one — and may name what it likes.
const endpoint = (value: unknown, discoveryUrl: string): string | null => {
  const raw = nonEmptyString(value);
  if (!raw) return null;

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }

  if (parsed.protocol === "https:") return raw;
  if (parsed.protocol === "http:" && discoveryUrl.startsWith("http://")) {
    return raw;
  }
  return null;
};

const fetchDiscovery = async (
  config: OidcConfig,
  fetchImpl: typeof fetch,
): Promise<DiscoveryDocument> => {
  const body = await requestJson({
    fetchImpl,
    url: config.discoveryUrl,
    init: { headers: { Accept: "application/json" } },
    timeoutMs: config.timeoutMs,
    reason: "discovery-failed",
    what: "discovery document",
  });

  const invalid = (field: string): OAuthError =>
    new OAuthError(
      "discovery-failed",
      `discovery document has no usable ${field}`,
    );

  if (!isRecord(body)) throw invalid("content");

  const issuer = nonEmptyString(body.issuer);
  if (!issuer) throw invalid("issuer");

  const authorizationEndpoint = endpoint(
    body.authorization_endpoint,
    config.discoveryUrl,
  );
  if (!authorizationEndpoint) throw invalid("authorization_endpoint");

  const tokenEndpoint = endpoint(body.token_endpoint, config.discoveryUrl);
  if (!tokenEndpoint) throw invalid("token_endpoint");

  // Optional in the spec. One that is present but unusable is dropped rather
  // than refused: the client only goes there when the ID token has no email.
  const userinfoEndpoint = endpoint(
    body.userinfo_endpoint,
    config.discoveryUrl,
  );

  const methods = body.token_endpoint_auth_methods_supported;
  const tokenAuthMethods = Array.isArray(methods)
    ? methods.filter((method): method is string => typeof method === "string")
    : null;

  return {
    issuer,
    authorizationEndpoint,
    tokenEndpoint,
    userinfoEndpoint,
    tokenAuthMethods,
  };
};

// Discovery documents, by URL, for the life of the process. The promise is
// what is cached, so callbacks arriving together share one fetch. A fetch that
// fails takes its entry back out, so the next sign-in tries again — and
// nothing fetches at boot, because an identity provider being down is no
// reason for the app not to start.
//
// Module state, which `bun test --isolate` doesn't reset between files:
// tests call `clearDiscoveryCacheForTest()` in `beforeEach`.
const discoveryCache = new Map<string, Promise<DiscoveryDocument>>();

export const clearDiscoveryCacheForTest = (): void => {
  discoveryCache.clear();
};

const discover = async (
  config: OidcConfig,
  fetchImpl: typeof fetch,
): Promise<DiscoveryDocument> => {
  let pending = discoveryCache.get(config.discoveryUrl);
  if (!pending) {
    const fetching = fetchDiscovery(config, fetchImpl);
    pending = fetching;
    discoveryCache.set(config.discoveryUrl, fetching);
    fetching.catch(() => {
      if (discoveryCache.get(config.discoveryUrl) === fetching) {
        discoveryCache.delete(config.discoveryUrl);
      }
    });
  }

  const document = await pending;

  // Checked on every use rather than once inside the fetch, so the cache
  // being keyed by URL alone can never hand one configuration a document
  // another one accepted. A document that fails is dropped with it.
  if (!config.discoveryIssuerMatches(document.issuer)) {
    discoveryCache.delete(config.discoveryUrl);
    throw new OAuthError(
      "discovery-issuer-mismatch",
      "discovery document names a different issuer than the one configured",
    );
  }

  return document;
};

// application/x-www-form-urlencoded, for one value.
const formEncode = (value: string): string =>
  new URLSearchParams({ v: value }).toString().slice(2);

// RFC 6749 §2.3.1: the id and secret are each form-urlencoded *before* they
// are joined and base64-encoded, so a colon or a non-ASCII character in a
// secret survives the trip.
const basicAuthorization = (clientId: string, clientSecret: string): string =>
  `Basic ${Buffer.from(`${formEncode(clientId)}:${formEncode(clientSecret)}`).toString("base64")}`;

const BASE64URL = /^[A-Za-z0-9_-]+$/;

// The ID token's signature is deliberately NOT verified.
//
// OpenID Connect Core §3.1.3.7 (step 6): "If the ID Token is received via
// direct communication between the Client and the Token Endpoint, the TLS
// server validation MAY be used to validate the issuer in place of checking
// the token signature." That is always how this client receives one — the
// authorization code flow, with the token read straight out of the token
// endpoint's response — and it is what lets social sign-in ship with no JOSE
// dependency and no JWKS fetching. Don't "harden" this into a package.
//
// The other half of that bargain: this decoder must never be used on a token
// that arrived any other way — from a browser, a query string, a form post, a
// header. Such a token is just a string its sender wrote, and without the
// signature nothing here would notice.
const decodeIdToken = (idToken: string): IdTokenClaims => {
  const malformed = (): OAuthError =>
    new OAuthError("id-token-malformed", "ID token is not a decodable JWT");

  // header.payload.signature. Five parts would be an encrypted token (JWE),
  // which this client can't read and didn't ask for.
  const parts = idToken.split(".");
  if (parts.length !== 3 || !BASE64URL.test(parts[1])) throw malformed();

  let claims: unknown;
  try {
    // "base64url" accepts the unpadded form JWTs use.
    claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    throw malformed();
  }

  if (!isRecord(claims)) throw malformed();
  return claims;
};

// §3.1.3.7 steps 3–5. `aud` must name this client. With several audiences
// `azp` says which of them the token was issued to and must be present; when
// `azp` is present at all, it must be this client.
const audienceMatches = (claims: IdTokenClaims, clientId: string): boolean => {
  const { aud, azp } = claims;
  const audiences = Array.isArray(aud) ? aud : [aud];

  if (!audiences.includes(clientId)) return false;
  if (audiences.length > 1 && azp === undefined) return false;
  return azp === undefined || azp === clientId;
};

const validateIdToken = (
  claims: IdTokenClaims,
  config: OidcConfig,
  document: DiscoveryDocument,
  nonce: string,
): void => {
  if (
    typeof claims.iss !== "string" ||
    !config.tokenIssuerMatches(claims, document.issuer)
  ) {
    throw new OAuthError("id-token-issuer", "ID token has the wrong issuer");
  }

  if (!audienceMatches(claims, config.clientId)) {
    throw new OAuthError(
      "id-token-audience",
      "ID token was not issued to this client",
    );
  }

  if (
    typeof claims.exp !== "number" ||
    claims.exp + CLOCK_SKEW_SECONDS <= Date.now() / 1000
  ) {
    throw new OAuthError("id-token-expired", "ID token has expired");
  }

  if (!nonce || claims.nonce !== nonce) {
    throw new OAuthError(
      "id-token-nonce",
      "ID token does not carry this flow's nonce",
    );
  }
};

export const createOidcClient = (
  config: OidcConfig,
  fetchImpl: typeof fetch = fetch,
): OAuthClient => {
  const exchangeCode = async (
    document: DiscoveryDocument,
    code: string,
    codeVerifier: string,
  ): Promise<Record<string, unknown>> => {
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: config.redirectUri,
      code_verifier: codeVerifier,
    });
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    };

    // client_secret_basic is the default when the document lists no methods
    // (OIDC Discovery §3), and the preferred one when it lists several.
    const useBasic =
      document.tokenAuthMethods === null ||
      document.tokenAuthMethods.includes("client_secret_basic");
    if (useBasic) {
      headers.Authorization = basicAuthorization(
        config.clientId,
        config.clientSecret,
      );
    } else {
      form.set("client_id", config.clientId);
      form.set("client_secret", config.clientSecret);
    }

    const body = await requestJson({
      fetchImpl,
      url: document.tokenEndpoint,
      init: { method: "POST", headers, body: form.toString() },
      timeoutMs: config.timeoutMs,
      reason: "token-request-failed",
      what: "token endpoint",
    });

    if (!isRecord(body)) {
      throw new OAuthError(
        "token-response-invalid",
        "token endpoint did not answer with an object",
      );
    }
    return body;
  };

  // Only reached when the ID token has no email. OIDC Core §5.3.2: the `sub`
  // here must be the ID token's, or the response is about someone else and
  // none of it may be used.
  const fetchUserinfo = async (
    url: string,
    accessToken: string,
    subject: unknown,
  ): Promise<IdTokenClaims> => {
    const body = await requestJson({
      fetchImpl,
      url,
      init: {
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${accessToken}`,
        },
      },
      timeoutMs: config.timeoutMs,
      reason: "userinfo-failed",
      what: "userinfo endpoint",
    });

    if (!isRecord(body)) {
      throw new OAuthError(
        "userinfo-failed",
        "userinfo endpoint did not answer with an object",
      );
    }

    if (!nonEmptyString(body.sub) || body.sub !== subject) {
      throw new OAuthError(
        "userinfo-subject-mismatch",
        "userinfo is about a different subject than the ID token",
      );
    }
    return body;
  };

  return {
    async authorizationUrl(state, nonce, codeChallenge) {
      const document = await discover(config, fetchImpl);

      const url = new URL(document.authorizationEndpoint);
      const params: Record<string, string> = {
        response_type: "code",
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        scope: config.scopes,
        state,
        nonce,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        ...config.authorizeParams,
      };
      for (const [key, value] of Object.entries(params)) {
        url.searchParams.set(key, value);
      }
      return url.toString();
    },

    async exchange(code, codeVerifier, nonce) {
      const document = await discover(config, fetchImpl);
      const tokens = await exchangeCode(document, code, codeVerifier);

      const idToken = nonEmptyString(tokens.id_token);
      if (!idToken) {
        throw new OAuthError(
          "token-response-invalid",
          "token endpoint answered without an id_token",
        );
      }

      const claims = decodeIdToken(idToken);
      validateIdToken(claims, config, document, nonce);

      const subject = config.subjectFrom(claims);
      if (!subject) {
        throw new OAuthError(
          "id-token-subject",
          "ID token does not identify a user",
        );
      }

      // The email, its verification and (failing the ID token) the name are
      // all read from one place. A verified flag from the ID token never
      // vouches for an address that came from userinfo.
      let emailSource = claims;
      const accessToken = nonEmptyString(tokens.access_token);
      if (
        !nonEmptyString(claims.email) &&
        document.userinfoEndpoint &&
        accessToken
      ) {
        emailSource = await fetchUserinfo(
          document.userinfoEndpoint,
          accessToken,
          claims.sub,
        );
      }

      const email = nonEmptyString(emailSource.email);

      const profile: ProviderProfile = {
        provider: config.provider,
        issuer: config.issuerFrom(claims),
        subject,
        email,
        emailVerified: email !== null && config.emailVerifiedFrom(emailSource),
        name: nonEmptyString(claims.name) ?? nonEmptyString(emailSource.name),
      };
      return profile;
    },
  };
};

// ---------------------------------------------------------------------------
// The three providers.
// ---------------------------------------------------------------------------

interface ClientCredentials {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

const DEFAULT_SCOPES = "openid email profile";

const subClaim = (claims: IdTokenClaims): string | null =>
  nonEmptyString(claims.sub);

// Strictly the boolean. A provider that sends the string "true" hasn't said
// what this client needs it to have said.
const emailVerifiedClaim = (claims: IdTokenClaims): boolean =>
  claims.email_verified === true;

const GOOGLE_ISSUER = "https://accounts.google.com";

/**
 * Google. Its ID tokens carry `iss` with or without the scheme — both are
 * documented, and both mean the same issuer — so both are accepted and the
 * identity is always stored under the https form.
 */
export const googleConfig = (credentials: ClientCredentials): OidcConfig => ({
  ...credentials,
  provider: "google",
  discoveryUrl: `${GOOGLE_ISSUER}/.well-known/openid-configuration`,
  scopes: DEFAULT_SCOPES,
  // Someone signed in to several Google accounts is asked which one, rather
  // than silently getting whichever Google considers the default.
  authorizeParams: { prompt: "select_account" },
  discoveryIssuerMatches: (documentIssuer) => documentIssuer === GOOGLE_ISSUER,
  tokenIssuerMatches: (claims) =>
    claims.iss === GOOGLE_ISSUER || claims.iss === "accounts.google.com",
  issuerFrom: () => GOOGLE_ISSUER,
  subjectFrom: subClaim,
  emailVerifiedFrom: emailVerifiedClaim,
});

const MICROSOFT_AUTHORITY = "https://login.microsoftonline.com";
const TENANT_PLACEHOLDER = "{tenantid}";

// The tenant values that mean "more than one tenant". `consumers` is not
// among them: it is the single tenant personal accounts live in.
const MICROSOFT_MULTI_TENANT = ["common", "organizations"];
const MICROSOFT_TENANT_KEYWORDS = [...MICROSOFT_MULTI_TENANT, "consumers"];
export const MICROSOFT_DEFAULT_TENANT = "organizations";

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const MICROSOFT_TENANT_ISSUER = new RegExp(
  `^${MICROSOFT_AUTHORITY.replaceAll(".", "\\.")}/${GUID.source.slice(1, -1)}/v2\\.0$`,
  "i",
);

/**
 * Whether a MICROSOFT_TENANT value is one Entra accepts in the authority URL:
 * `common`, `organizations`, `consumers`, a tenant GUID, or a tenant domain.
 * `validateEnv()` is fatal on anything else, so the value below is never
 * arbitrary text in a URL.
 */
export const isMicrosoftTenant = (value: string): boolean =>
  MICROSOFT_TENANT_KEYWORDS.includes(value) ||
  GUID.test(value) ||
  DOMAIN.test(value);

/**
 * Microsoft (Entra ID and personal accounts).
 *
 * **Issuer.** For `common` and `organizations` the discovery document's issuer
 * is a template, `https://login.microsoftonline.com/{tenantid}/v2.0`, and each
 * token's `iss` is that template with the user's own tenant in it. So the
 * token is checked by filling the template with its `tid` claim and comparing
 * exactly. For a single tenant the document's issuer is already concrete, the
 * substitution changes nothing, and the same comparison holds the token to
 * that one tenant. The identity is stored under the token's `iss`: `oid` is
 * only unique within a tenant, and that issuer is what carries the tenant.
 *
 * **Subject.** `oid`, the user's id in their tenant, the same for every app.
 * `sub` is pairwise — different for each app registration — so an identity
 * keyed on it would be orphaned by re-registering the app.
 *
 * **Email.** Trusted only when the optional claim `xms_edov` is the boolean
 * true, which is Entra saying the email's domain is one the tenant has
 * verified. Without it the `email` claim is whatever the tenant's
 * administrator typed, and anyone can be the administrator of a tenant.
 */
export const microsoftConfig = (
  credentials: ClientCredentials & { tenant: string },
): OidcConfig => {
  const { tenant: configuredTenant, ...rest } = credentials;
  // A GUID is lowercased because that is how Microsoft writes it in `iss`.
  const tenant = GUID.test(configuredTenant)
    ? configuredTenant.toLowerCase()
    : configuredTenant;
  const authority = `${MICROSOFT_AUTHORITY}/${encodeURIComponent(tenant)}/v2.0`;

  // What the discovery document's issuer has to be for this tenant value: the
  // template for the multi-tenant keywords, the tenant's own issuer for a
  // GUID. `consumers` and a domain both resolve to a tenant GUID that isn't in
  // the configuration, so there the shape is checked instead.
  const discoveryIssuerMatches = (documentIssuer: string): boolean => {
    if (MICROSOFT_MULTI_TENANT.includes(tenant)) {
      return (
        documentIssuer === `${MICROSOFT_AUTHORITY}/${TENANT_PLACEHOLDER}/v2.0`
      );
    }
    if (GUID.test(tenant)) return documentIssuer === authority;
    return MICROSOFT_TENANT_ISSUER.test(documentIssuer);
  };

  return {
    ...rest,
    provider: "microsoft",
    discoveryUrl: `${authority}/.well-known/openid-configuration`,
    scopes: DEFAULT_SCOPES,
    discoveryIssuerMatches,
    tokenIssuerMatches: (claims, documentIssuer) => {
      const tid = nonEmptyString(claims.tid);
      // split/join, not replace(): a `$` in the replacement string is special
      // to replace(), and `tid` is the token's to choose.
      return (
        tid !== null &&
        claims.iss === documentIssuer.split(TENANT_PLACEHOLDER).join(tid)
      );
    },
    issuerFrom: (claims) => claims.iss as string,
    subjectFrom: (claims) => nonEmptyString(claims.oid),
    emailVerifiedFrom: (claims) => claims.xms_edov === true,
  };
};

/**
 * The one generic issuer a fork configures with OIDC_ISSUER.
 *
 * The issuer is compared exactly as configured, in the discovery document and
 * in every token — OIDC Discovery §4.3 requires the document's `issuer` to be
 * identical to the URL the document was found under, and some issuers (Auth0)
 * end theirs in a slash that is part of the value. The slash is only dropped
 * to build the discovery URL, so it isn't doubled.
 */
export const genericOidcConfig = (
  credentials: ClientCredentials & { issuer: string; scopes?: string },
): OidcConfig => {
  const { issuer, scopes, ...rest } = credentials;

  return {
    ...rest,
    provider: "oidc",
    discoveryUrl: `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`,
    scopes: scopes ?? DEFAULT_SCOPES,
    discoveryIssuerMatches: (documentIssuer) => documentIssuer === issuer,
    tokenIssuerMatches: (claims) => claims.iss === issuer,
    issuerFrom: () => issuer,
    subjectFrom: subClaim,
    emailVerifiedFrom: emailVerifiedClaim,
  };
};
