import { AuthPage } from "../components/auth-page";
import { CsrfField } from "../components/csrf-field";
import { Flash } from "../components/flash";
import type { ProviderKey } from "../services/oauth/types";
import { withNext } from "../utils/next-path";

export const CALLBACK_PATH = "/auth/callback";
export const VERIFY_PATH = "/auth/verify";
export const OAUTH_CONFIRM_PATH = "/auth/oauth/confirm";

// Which link the visitor arrived on. Sign-in mints a session, confirmation
// only stamps the address — the copy and the CSRF rules differ on that.
// "identity-link" is social sign-in's confirmation: it proves the address a
// provider wouldn't vouch for, and then signs in, so it follows sign-in's rules.
export type ConfirmIntent = "sign-in" | "email-verification" | "identity-link";

export interface AuthConfirmProps {
  intent: ConfirmIntent;
  token: string;
  // Null in the sign-in case means no session could be started, which is a
  // dead end worth naming. Email confirmation submits without one — see below.
  csrfToken: string | null;
  /**
   * Where to go once the link is spent, already validated by the controller.
   * Only the two that sign in pass one: email confirmation ends on its own
   * page. In the body with the token, so it stays out of the URL.
   */
  next?: string | null;
  /**
   * "identity-link" only: the provider the emailed link named. It goes back in
   * the form because the POST has to say which pending identity the token is
   * for — and only that; the identity itself is found from the token's user.
   */
  provider?: ProviderKey;
  /**
   * "identity-link" only: this isn't the browser that started the sign-in, so
   * the POST would be refused. The page says so instead of offering a button
   * that can't work. See the binding cookie in controllers/auth/oauth.tsx.
   */
  otherBrowser?: boolean;
}

const COPY = {
  "sign-in": {
    title: "Confirm sign in - Billet",
    description: "Finish signing in to Billet.",
    canonicalPath: CALLBACK_PATH,
    heading: "Confirm sign in",
    subtitle: "Your link works once, so we ask before spending it",
    submit: "Sign in",
  },
  "email-verification": {
    title: "Confirm your email - Billet",
    description: "Confirm your email address for Billet.",
    canonicalPath: VERIFY_PATH,
    heading: "Confirm your email",
    subtitle: "Your link works once, so we ask before spending it",
    submit: "Confirm my email",
  },
  "identity-link": {
    title: "Finish signing in - Billet",
    description: "Finish signing in to Billet.",
    canonicalPath: OAUTH_CONFIRM_PATH,
    heading: "Finish signing in",
    subtitle: "Your link works once, so we ask before spending it",
    submit: "Finish signing in",
  },
} as const;

/**
 * The click-to-continue step between a single-use link and the thing it spends.
 *
 * Corporate mail filters (Microsoft Defender Safe Links and friends) fetch
 * every link they deliver, and a fetch is enough to burn a single-use token —
 * so the recipient clicks a link that has already been spent and lands on a
 * page that can't explain why. Redemption therefore happens on this form's
 * POST: scanners follow links, they don't submit forms.
 *
 * Sign-in POSTs are CSRF-checked, because a cross-site auto-submit there would
 * be login CSRF — dropping a visitor into a session they didn't ask for.
 * Confirming an address creates no session and the token is the only thing
 * being presented, so that form is deliberately submittable without one; it has
 * to work from a mail client's browser that keeps no cookies at all.
 */
export const AuthConfirm = ({
  intent,
  token,
  csrfToken,
  next,
  provider,
  otherBrowser,
}: AuthConfirmProps) => {
  const copy = COPY[intent];
  const needsCsrf = intent !== "email-verification";

  return (
    <AuthPage
      title={copy.title}
      description={copy.description}
      canonicalPath={copy.canonicalPath}
      heading={copy.heading}
      subtitle={copy.subtitle}
      footer={<a href="/">Back to home</a>}
    >
      {otherBrowser ? (
        <Flash
          tone="warning"
          title="Open this link in the browser where you started signing in, or sign in again from this device."
          actions={[{ href: withNext("/login", next), label: "Sign in again" }]}
        />
      ) : needsCsrf && !csrfToken ? (
        <Flash
          tone="danger"
          title="We couldn't start a session in your browser. Check that cookies are enabled and open the link again."
        />
      ) : (
        <form method="POST" action={copy.canonicalPath}>
          <CsrfField token={csrfToken} />
          {/* In the body rather than the action URL, so it stays out of the
              Referer header when a browser follows a link off this page. */}
          <input type="hidden" name="token" value={token} />
          {provider && <input type="hidden" name="provider" value={provider} />}
          {next && <input type="hidden" name="next" value={next} />}

          <button type="submit" className="login-submit btn-primary">
            {copy.submit}
          </button>
        </form>
      )}
    </AuthPage>
  );
};
