import type { BunRequest } from "bun";
import { LOGIN_CODE_PATH } from "../../components/sign-in-code-form";
import { getSessionContext, type SessionContext } from "../../middleware/auth";
import {
  checkCsrf,
  csrfProtection,
  isRecoverableCsrfFailure,
} from "../../middleware/csrf";
import { rateLimit } from "../../middleware/rate-limit";
import {
  IDENTITY_LINK_EXPIRY_MINUTES,
  regenerateSession,
} from "../../services/auth";
import { authMode } from "../../services/auth-mode";
import { createCsrfToken } from "../../services/csrf";
import { getEmailService } from "../../services/email";
import {
  confirmIdentity,
  disconnectIdentity,
  listIdentities,
  type ResolveIdentityResult,
  resolveIdentity,
} from "../../services/identities";
import { log } from "../../services/logger";
import { OAuthError, oauthErrorCode } from "../../services/oauth/http";
import {
  enabledProviders,
  getProvider,
  isProviderKey,
  providerLabel,
} from "../../services/oauth/providers";
import {
  OAUTH_STATE_COOKIE_NAME,
  type OAuthIntent,
  type OAuthState,
  takeOAuthState,
  writeOAuthState,
} from "../../services/oauth/state";
import type { ProviderKey, ProviderProfile } from "../../services/oauth/types";
import {
  getSessionIdFromRequest,
  setSessionCookie,
} from "../../services/sessions";
import {
  identifySignInBrowser,
  rememberSignInBrowser,
  type SignInBrowser,
  signInBrowserHash,
} from "../../services/sign-in-browser";
import {
  AuthConfirm,
  OAUTH_CONFIRM_PATH,
  OtherBrowserCode,
} from "../../templates/auth-confirm";
import { IdentityConfirmSent } from "../../templates/identity-confirm-sent";
import { appUrl } from "../../utils/app-url";
import { csrfTokens } from "../../utils/csrf-tokens";
import { render404 } from "../../utils/errors";
import { type FlashMessage, setFlashCookie } from "../../utils/flash";
import { safeNextPath, withNext } from "../../utils/next-path";
import { redirect, render } from "../../utils/response";
import { landingAfterAuth } from "./landing";

// Social sign-in's four routes. Which account a provider's identity belongs to
// is decided in services/identities.ts and nowhere here: this file moves the
// browser to the provider and back, sends the mail a result calls for, and
// issues the session.

const SPENT_LINK =
  "This link has already been used or has expired. Sign in again.";
const EXPIRED_ATTEMPT = "That sign-in attempt expired. Try again.";
const SOMETHING_WRONG = "Something went wrong. Please try again.";

const unreachable = (label: string): string =>
  `We couldn't reach ${label}. Try again in a moment.`;

/** The route's provider, when it is one this deployment has configured. */
const enabledProvider = (value: unknown): ProviderKey | null =>
  isProviderKey(value) && enabledProviders().includes(value) ? value : null;

/**
 * Leave a line for the next page and go there.
 *
 * Every outcome here ends on a page another controller renders, so the line
 * rides the cross-page "message" flash that /login, /account and the homepage
 * all read. A provider's own error text never goes in one.
 */
const leave = (
  req: BunRequest,
  path: string,
  type: FlashMessage["type"],
  text: string,
): Response => {
  setFlashCookie<FlashMessage>(req, "message", { text, type });
  return redirect(path);
};

// Where a flow that didn't finish puts someone back: connecting started on
// /account, signing in on /login — which keeps the destination they were
// heading for.
const backTo = (intent: OAuthIntent, next: string | null): string =>
  intent === "connect" ? "/account" : withNext("/login", next);

const signIn = async (
  req: BunRequest,
  userId: string,
  next: string | null,
): Promise<Response> => {
  const sessionId = await regenerateSession(
    userId,
    getSessionIdFromRequest(req),
  );
  setSessionCookie(req, sessionId);

  return redirect(await landingAfterAuth(userId, next));
};

/**
 * Rule D's answer: send the link if one was minted, and show the same page
 * whether or not it was.
 *
 * `rawToken` is null when the address has had its limit, or its account
 * already has a different identity from this provider. Neither may be told
 * apart from a send by whoever is looking at the response, so the body, the
 * status and the cookies don't depend on it. The send itself is awaited,
 * as /login's magic link is, so the timing still differs by a mail round trip
 * — the same trade the rest of auth makes.
 */
const sendConfirmation = async (
  req: BunRequest,
  ctx: SessionContext,
  browser: SignInBrowser,
  provider: ProviderKey,
  state: OAuthState,
  result: Extract<ResolveIdentityResult, { kind: "confirm-email-sent" }>,
): Promise<Response> => {
  const label = providerLabel(provider);

  if (result.rawToken) {
    try {
      await getEmailService().sendIdentityConfirmEmail({
        to: { email: result.email },
        providerName: label,
        // The provider rides the link because the confirm POST has to name the
        // pending identity's provider, and `next` because the link is the only
        // thing that survives the trip through an inbox.
        confirmUrl: appUrl(
          withNext(
            `${OAUTH_CONFIRM_PATH}?token=${result.rawToken}&provider=${provider}`,
            state.next,
          ),
        ),
        expiryMinutes: IDENTITY_LINK_EXPIRY_MINUTES,
      });
    } catch (error) {
      log.error("oauth", `failed to send identity confirmation: ${error}`);
      return leave(
        req,
        backTo("sign-in", state.next),
        "error",
        SOMETHING_WRONG,
      );
    }
  }

  rememberSignInBrowser(req, browser);

  // The code form's CSRF token is cut from the session's secret, so a session
  // made for this request has to reach the browser along with the page.
  if (ctx.requiresSetCookie && ctx.sessionId) {
    setSessionCookie(req, ctx.sessionId);
  }

  return render(
    <IdentityConfirmSent
      providerLabel={label}
      codeCsrfToken={await csrfTokens(ctx).for(LOGIN_CODE_PATH)}
      next={state.next}
    />,
  );
};

/** What each answer from the linking rules means to the browser. */
const finish = async (
  req: BunRequest,
  ctx: SessionContext,
  browser: SignInBrowser,
  provider: ProviderKey,
  state: OAuthState,
  result: ResolveIdentityResult,
): Promise<Response> => {
  const label = providerLabel(provider);

  switch (result.kind) {
    case "signed-in":
      // Rule C just joined an account that already existed. The provider
      // vouched for the address, so this is almost always its owner — but a
      // new way in is worth a line to the inbox in case the vouching was
      // wrong. As with connect, a failed send doesn't undo it.
      if (result.linked) {
        try {
          await getEmailService().sendIdentityConnectedEmail({
            to: { email: result.linked.email },
            providerName: label,
            accountUrl: appUrl("/account"),
          });
        } catch (error) {
          log.error("oauth", `failed to send connected notice: ${error}`);
        }
      }
      return signIn(req, result.userId, state.next);

    case "connected":
      // The notice goes to the account's address, not the provider's: it is
      // the owner who needs to hear that their account has a new way in.
      // takeOAuthState has already matched the signed-in user to the one who
      // started the connect, so there is always a user here. A failed send
      // doesn't undo the connect, which has already happened.
      if (ctx.user) {
        try {
          await getEmailService().sendIdentityConnectedEmail({
            to: { email: ctx.user.email },
            providerName: label,
            accountUrl: appUrl("/account"),
          });
        } catch (error) {
          log.error("oauth", `failed to send connected notice: ${error}`);
        }
      }
      return leave(
        req,
        "/account",
        "success",
        `${label} is now connected to your account.`,
      );

    case "unproven-account":
      return leave(
        req,
        "/account",
        "error",
        `Confirm your email address before connecting ${label}.`,
      );

    case "already-connected":
      return leave(
        req,
        "/account",
        "success",
        `${label} is already connected.`,
      );

    case "belongs-to-other":
      return leave(
        req,
        "/account",
        "error",
        `That ${label} account is already connected to a different account.`,
      );

    case "provider-conflict":
      // On a sign-in this names a fact about the account — but only to someone
      // the provider has just vouched for as the owner of its address.
      return state.intent === "connect"
        ? leave(
            req,
            "/account",
            "error",
            `Your account already has a different ${label} account connected. Disconnect it first.`,
          )
        : leave(
            req,
            backTo("sign-in", state.next),
            "error",
            `Your account already signs in with a different ${label} account.`,
          );

    case "confirm-email-sent":
      return sendConfirmation(req, ctx, browser, provider, state, result);

    case "no-email":
      return leave(
        req,
        backTo("sign-in", state.next),
        "error",
        provider === "github"
          ? "GitHub didn't share a verified email address with us. Add a verified primary email on GitHub, or sign in another way."
          : `${label} didn't share a verified email address with us. Sign in another way.`,
      );
  }
};

export const oauth = {
  /**
   * Send the browser to the provider. A POST, so the CSRF check stops a
   * cross-site page from starting a flow — login CSRF, before it ever reaches
   * the provider — and a link prefetcher can't start one either.
   */
  async start(req: BunRequest): Promise<Response> {
    const provider = enabledProvider(req.params.provider);
    const client = provider && getProvider(provider);
    if (!provider || !client) return render404();

    // Looser than the 5 the credential forms get, and the same as the callback
    // below. Starting a flow sends no email and burns no hash, and one attempt
    // spends two requests from the shared "auth" budget — this one and the
    // callback — so 10 is five attempts a minute, which is what /login allows.
    const limited = rateLimit(req, "auth", 10, 60_000);
    if (limited) return limited;

    // Before the body is read: checkCsrf clones the request to find the field.
    const csrf = await checkCsrf(req, {
      method: "POST",
      path: new URL(req.url).pathname,
    });
    if (!csrf.ok && !isRecoverableCsrfFailure(csrf)) return csrf.response;

    const formData = await req.formData();
    const intent: OAuthIntent =
      formData.get("intent") === "connect" ? "connect" : "sign-in";
    const next = safeNextPath(formData.get("next"));

    // A stale token is an old tab, as on /login: back to a page that mints a
    // fresh one, with nothing started.
    if (!csrf.ok) {
      return leave(
        req,
        backTo(intent, next),
        "error",
        "This page expired while it was open. Please try again.",
      );
    }

    let userId: string | null = null;
    if (intent === "connect") {
      const ctx = await getSessionContext(req);
      if (!ctx.user) return redirect("/login");
      userId = ctx.user.id;
    }

    const challenge = writeOAuthState(
      req,
      userId
        ? { provider, intent: "connect", userId }
        : { provider, intent: "sign-in", next },
    );

    try {
      return redirect(
        await client.authorizationUrl(
          challenge.state,
          challenge.nonce,
          challenge.codeChallenge,
        ),
      );
    } catch (error) {
      if (!(error instanceof OAuthError)) throw error;

      // Nothing is coming back to claim it.
      req.cookies.delete(OAUTH_STATE_COOKIE_NAME);

      log.error(
        "oauth",
        `${provider} sign-in could not start (${error.reason}): ${error.message}`,
      );
      return leave(
        req,
        backTo(intent, next),
        "error",
        unreachable(providerLabel(provider)),
      );
    }
  },

  /**
   * Where the provider sends the browser back.
   *
   * A GET that acts, and deliberately not a confirm step like the emailed
   * links: this URL is never mailed, so no scanner fetches it, and it can't be
   * replayed — it needs this browser's state cookie, which is gone after one
   * use, and a code that is single-use and bound to the PKCE verifier. The
   * state check is also what stands in for a CSRF token here.
   */
  async callback(req: BunRequest): Promise<Response> {
    const provider = enabledProvider(req.params.provider);
    const client = provider && getProvider(provider);
    if (!provider || !client) return render404();

    const limited = rateLimit(req, "auth", 10, 60_000);
    if (limited) return limited;

    const ctx = await getSessionContext(req);

    // First, because it deletes the cookie whatever happens next. Every
    // reason reads the same to the visitor; which one it was is for the log.
    const taken = takeOAuthState(req, provider, ctx.user?.id);
    if (!taken.ok) {
      log.warn("oauth", `${provider} callback refused: ${taken.reason}`);
      return leave(req, "/login", "error", EXPIRED_ATTEMPT);
    }

    const { state } = taken;
    const label = providerLabel(provider);
    const url = new URL(req.url);

    // `access_denied` is the visitor saying no. Anything else — a bad scope,
    // a misconfigured registration, the provider's own outage — is a failure,
    // and calling it "cancelled" would send the visitor round the same loop.
    // Only the code is logged: `error_description` is the provider's free text.
    const providerError = url.searchParams.get("error");
    if (providerError !== null) {
      const errorCode = oauthErrorCode({ error: providerError });
      log.warn(
        "oauth",
        `${provider} returned an error: ${errorCode ?? "unrecognised"}`,
      );
      return errorCode === "access_denied"
        ? leave(
            req,
            backTo(state.intent, state.next),
            "warning",
            `Sign-in with ${label} was cancelled.`,
          )
        : leave(
            req,
            backTo(state.intent, state.next),
            "error",
            `${label} couldn't sign you in. Try again, or sign in another way.`,
          );
    }

    const code = url.searchParams.get("code");
    if (!code) {
      log.warn("oauth", `${provider} callback refused: missing-code`);
      return leave(req, "/login", "error", EXPIRED_ATTEMPT);
    }

    let profile: ProviderProfile;
    try {
      profile = await client.exchange(code, state.codeVerifier, state.nonce);
    } catch (error) {
      if (!(error instanceof OAuthError)) throw error;

      // The client writes these messages itself, so there is no code, token
      // or secret in one to leak.
      log.error(
        "oauth",
        `${provider} sign-in failed (${error.reason}): ${error.message}`,
      );
      return leave(
        req,
        backTo(state.intent, state.next),
        "error",
        unreachable(label),
      );
    }

    try {
      // Only rule D has a use for it, and only then is the cookie set.
      const browser = identifySignInBrowser(req);
      const result = await resolveIdentity(
        profile,
        state.intent,
        browser,
        state.userId ?? undefined,
      );

      return await finish(req, ctx, browser, provider, state, result);
    } catch (error) {
      log.error("oauth", `${provider} callback failed: ${error}`);
      return leave(
        req,
        backTo(state.intent, state.next),
        "error",
        SOMETHING_WRONG,
      );
    }
  },

  /**
   * Where rule D's emailed link lands, in two halves like /auth/callback: the
   * GET shows a confirm step and the POST spends the token, because a mail
   * scanner's fetch must not be what redeems it.
   */
  confirm: {
    async index(req: BunRequest): Promise<Response> {
      const url = new URL(req.url);

      const provider = enabledProvider(url.searchParams.get("provider"));
      if (!provider) return render404();

      const token = url.searchParams.get("token");
      if (!token) return leave(req, "/login", "error", SPENT_LINK);

      // As on /auth/callback, the token is not looked up: that would spend it
      // or sort real tokens from guesses.
      const ctx = await getSessionContext(req);

      // The form's CSRF token is cut from the session's secret, so that
      // session has to reach the browser along with the page.
      if (ctx.requiresSetCookie && ctx.sessionId) {
        setSessionCookie(req, ctx.sessionId);
      }

      const csrfToken = ctx.sessionId
        ? await createCsrfToken(ctx.sessionId, "POST", OAUTH_CONFIRM_PATH)
        : null;

      return render(
        <AuthConfirm
          intent="identity-link"
          token={token}
          csrfToken={csrfToken}
          // Through a mail client since the site last saw it.
          next={safeNextPath(url.searchParams.get("next"))}
          provider={provider}
        />,
      );
    },

    async create(req: BunRequest): Promise<Response> {
      if (enabledProviders().length === 0) return render404();

      const csrfFailure = await csrfProtection(req, {
        method: "POST",
        path: OAUTH_CONFIRM_PATH,
      });
      if (csrfFailure) return csrfFailure;

      const formData = await req.formData();

      const provider = enabledProvider(formData.get("provider"));
      if (!provider) return render404();

      const token = formData.get("token");
      const next = safeNextPath(formData.get("next"));
      const login = withNext("/login", next);

      if (typeof token !== "string" || !token) {
        return leave(req, login, "error", SPENT_LINK);
      }

      try {
        const result = await confirmIdentity(
          token,
          provider,
          signInBrowserHash(req),
        );

        if (!result) return leave(req, login, "error", SPENT_LINK);

        // As on /auth/callback: another browser gets a code and no session.
        if (result.kind === "code") {
          return render(
            <OtherBrowserCode intent="identity-link" code={result.code} />,
          );
        }

        return await signIn(req, result.userId, next);
      } catch (error) {
        log.error("oauth", `identity confirmation failed: ${error}`);
        return leave(req, login, "error", SOMETHING_WRONG);
      }
    },
  },

  async disconnect(req: BunRequest): Promise<Response> {
    const provider = enabledProvider(req.params.provider);
    if (!provider) return render404();

    const csrf = await checkCsrf(req, {
      method: "POST",
      path: new URL(req.url).pathname,
    });
    if (!csrf.ok) return csrf.response;

    const ctx = await getSessionContext(req);
    if (!ctx.user) return redirect("/login");

    const label = providerLabel(provider);

    // The rule about keeping a way in is the service's, inside its DELETE.
    // Whatever the page showed, this is where it is decided.
    const removed = await disconnectIdentity(
      ctx.user.id,
      provider,
      authMode(),
      enabledProviders(),
    );

    if (!removed) {
      // Refused, or there was nothing to remove — a second submit of a form
      // that already worked. Only the first is about passwords.
      const connected = (await listIdentities(ctx.user.id)).some(
        (identity) => identity.provider === provider,
      );
      return leave(
        req,
        "/account",
        "error",
        connected
          ? `Set a password before disconnecting ${label}.`
          : `${label} wasn't connected.`,
      );
    }

    // As with the connected notice: the owner hears about it, and a failed
    // send doesn't put the identity back.
    try {
      await getEmailService().sendIdentityDisconnectedEmail({
        to: { email: ctx.user.email },
        providerName: label,
        accountUrl: appUrl("/account"),
      });
    } catch (error) {
      log.error("oauth", `failed to send disconnected notice: ${error}`);
    }

    return leave(req, "/account", "success", `${label} was disconnected.`);
  },
};
