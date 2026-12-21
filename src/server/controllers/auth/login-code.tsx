import type { BunRequest } from "bun";
import { LOGIN_CODE_PATH } from "../../components/sign-in-code-form";
import { guestPageContext } from "../../middleware/auth";
import { checkCsrf, isRecoverableCsrfFailure } from "../../middleware/csrf";
import { rateLimit } from "../../middleware/rate-limit";
import { regenerateSession } from "../../services/auth";
import { passwordAuthEnabled } from "../../services/auth-mode";
import { log } from "../../services/logger";
import { enabledProviders } from "../../services/oauth/providers";
import {
  getSessionIdFromRequest,
  setSessionCookie,
} from "../../services/sessions";
import { signInBrowserHash } from "../../services/sign-in-browser";
import { redeemSignInCode } from "../../services/sign-in-code";
import { LoginCode, type LoginCodeState } from "../../templates/login-code";
import { csrfTokens } from "../../utils/csrf-tokens";
import { render404 } from "../../utils/errors";
import { safeNextPath, withNext } from "../../utils/next-path";
import { redirect, render } from "../../utils/response";
import { stateHelpers } from "../../utils/state";
import { landingAfterAuth } from "./landing";

const { getFlash, setFlash } = stateHelpers<LoginCodeState>();

// A code comes from a magic link or from social sign-in's confirmation email.
// With neither in use nothing can mint one.
const codesInUse = (): boolean =>
  !passwordAuthEnabled() || enabledProviders().length > 0;

const SIX_DIGITS = /^\d{6}$/;

/** The code as typed, without the gap or dash someone may copy it with. */
const readCode = (formData: FormData): string => {
  const value = formData.get("code");
  return typeof value === "string" ? value.replace(/[\s-]/g, "") : "";
};

/**
 * Where the browser that asked for a sign-in link enters the code that link
 * showed somewhere else.
 */
export const loginCode = {
  async index(req: BunRequest): Promise<Response> {
    if (!codesInUse()) return render404();

    const page = await guestPageContext(req);
    if ("redirect" in page) return page.redirect;

    // See login.index: the token binds to the guest session.
    const { ctx } = page;
    if (ctx.requiresSetCookie && ctx.sessionId) {
      setSessionCookie(req, ctx.sessionId);
    }

    return render(
      <LoginCode
        csrfToken={await csrfTokens(ctx).for(LOGIN_CODE_PATH)}
        // Reads the cookie and nothing else, so it says only what this browser
        // already knows about itself.
        startedHere={signInBrowserHash(req) !== null}
        state={getFlash(req)}
        next={safeNextPath(new URL(req.url).searchParams.get("next"))}
      />,
    );
  },

  async create(req: BunRequest): Promise<Response> {
    if (!codesInUse()) return render404();

    // The budget /login spends from, but ten rather than five. Asking for the
    // link has already used one, so five would answer the last of a code's five
    // tries with a 429. The cap that protects the code is the one on its row.
    const limited = rateLimit(req, "auth", 10, 60_000);
    if (limited) return limited;

    // Before the body is read: checkCsrf clones the request to find the field.
    const csrf = await checkCsrf(req, {
      method: "POST",
      path: LOGIN_CODE_PATH,
    });
    if (!csrf.ok && !isRecoverableCsrfFailure(csrf)) return csrf.response;

    const formData = await req.formData();
    const next = safeNextPath(formData.get("next"));

    const back = (error: string): Response => {
      setFlash(req, { error });
      return redirect(withNext(LOGIN_CODE_PATH, next));
    };

    if (!csrf.ok) {
      return back("This page expired while it was open. Please try again.");
    }

    // The page says this itself, and offers the way out.
    const browserHash = signInBrowserHash(req);
    if (!browserHash) return redirect(withNext(LOGIN_CODE_PATH, next));

    // Not a guess, so it doesn't cost one.
    const code = readCode(formData);
    if (!SIX_DIGITS.test(code)) return back("Enter the 6-digit code.");

    try {
      const result = await redeemSignInCode(code, browserHash);

      switch (result.kind) {
        case "wrong":
          return back(
            "That code is wrong or has expired. Check it, or request a new link.",
          );

        case "used-up":
          return back(
            "That was too many wrong tries, so the code no longer works. Request a new link.",
          );

        case "signed-in": {
          const sessionId = await regenerateSession(
            result.userId,
            getSessionIdFromRequest(req),
          );
          setSessionCookie(req, sessionId);

          return redirect(await landingAfterAuth(result.userId, next));
        }
      }
    } catch (error) {
      log.error("login", `code sign-in failed: ${error}`);
      return back("Something went wrong. Please try again.");
    }
  },
};
