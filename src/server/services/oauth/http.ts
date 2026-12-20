// What the two provider clients share: the one error they throw, and the one
// way they call a provider.

// How long any single call to a provider may take. A sign-in is a person
// waiting on a redirect, and a provider that hasn't answered in five seconds
// is better reported as unreachable than waited on.
export const PROVIDER_TIMEOUT_MS = 5000;

export type OAuthErrorReason =
  // The discovery document couldn't be fetched, or isn't one.
  | "discovery-failed"
  // It was fetched, and its issuer isn't the configured one.
  | "discovery-issuer-mismatch"
  // The code exchange was refused or never answered.
  | "token-request-failed"
  // The token endpoint answered without the token the flow needs.
  | "token-response-invalid"
  | "id-token-malformed"
  | "id-token-issuer"
  | "id-token-audience"
  | "id-token-expired"
  | "id-token-nonce"
  | "id-token-subject"
  | "userinfo-failed"
  | "userinfo-subject-mismatch"
  // GitHub's /user or /user/emails couldn't be read, or isn't the shape
  // documented.
  | "profile-request-failed"
  | "profile-invalid";

/**
 * Every failure a provider client can have, whatever caused it — network,
 * timeout, a bad status, a body that isn't JSON, an ID token that fails a
 * check.
 *
 * `reason` is for the log. `message` adds the HTTP status or the OAuth error
 * code where there is one, and is written here rather than copied from the
 * provider: it never carries a response body, a token or a secret. The visitor
 * is shown neither — the controller answers every one of these with the same
 * neutral line.
 */
export class OAuthError extends Error {
  readonly reason: OAuthErrorReason;

  constructor(reason: OAuthErrorReason, message: string) {
    super(message);
    this.name = "OAuthError";
    this.reason = reason;
  }
}

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

// RFC 6749 §5.2 error codes ("invalid_grant", "invalid_client") are what tell
// an operator which half of the configuration is wrong, so one is worth
// logging. Only something shaped like a code is kept: the field is the
// provider's to fill, and nothing free-form from a response belongs in a log.
const ERROR_CODE = /^[a-z0-9_]{1,64}$/;

export const oauthErrorCode = (body: unknown): string | null =>
  isRecord(body) &&
  typeof body.error === "string" &&
  ERROR_CODE.test(body.error)
    ? body.error
    : null;

interface ProviderRequest {
  fetchImpl: typeof fetch;
  url: string;
  init?: RequestInit;
  timeoutMs?: number;
  // The reason to fail with, and what to call the request in the message.
  reason: OAuthErrorReason;
  what: string;
}

/**
 * Call a provider and parse its JSON answer, or throw `OAuthError`.
 *
 * Redirects are refused rather than followed. None of these endpoints has a
 * reason to redirect, and following one would send the client secret or an
 * access token wherever the `Location` pointed.
 */
export const requestJson = async ({
  fetchImpl,
  url,
  init = {},
  timeoutMs = PROVIDER_TIMEOUT_MS,
  reason,
  what,
}: ProviderRequest): Promise<unknown> => {
  let response: Response;
  try {
    response = await fetchImpl(url, {
      ...init,
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    throw new OAuthError(
      reason,
      `${what} ${timedOut ? "timed out" : "could not be reached"}`,
    );
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    if (response.ok) {
      throw new OAuthError(reason, `${what} did not answer with JSON`);
    }
  }

  if (!response.ok) {
    const code = oauthErrorCode(body);
    throw new OAuthError(
      reason,
      `${what} answered HTTP ${response.status}${code ? ` (${code})` : ""}`,
    );
  }

  return body;
};
