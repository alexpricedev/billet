import { AuthPage } from "../components/auth-page";
import { CsrfField } from "../components/csrf-field";
import { Flash } from "../components/flash";
import { LOGIN_CODE_PATH } from "../components/sign-in-code-form";
import type { SignInCode } from "../services/auth";
import type { ProviderKey } from "../services/oauth/types";
import { appUrl } from "../utils/app-url";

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
 *
 * The page is the same in every browser, including one the sign-in link won't
 * sign in. Which it is comes out of the POST (OtherBrowserCode below): saying
 * so here would mean looking the token up on a GET.
 */
export const AuthConfirm = ({
  intent,
  token,
  csrfToken,
  next,
  provider,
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
      {needsCsrf && !csrfToken ? (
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

const howLongAgo = (date: Date): string => {
  const minutes = Math.floor((Date.now() - date.getTime()) / 60_000);
  if (minutes < 1) return "less than a minute ago";
  return minutes === 1 ? "1 minute ago" : `${minutes} minutes ago`;
};

interface OtherBrowserCodeProps {
  intent: Exclude<ConfirmIntent, "email-verification">;
  code: SignInCode;
}

/**
 * What a sign-in link is worth in a browser that didn't ask for it: a code for
 * the one that did.
 *
 * The warning is the page's main job, not small print. Someone can type a
 * stranger's address into /login, wait for them to open the genuine email, and
 * talk them into reading the code out. Naming what asked and when is what lets
 * the stranger see that it wasn't them. runbooks/SECURITY.md §9.
 *
 * There is no "sign in here instead", deliberately. See callback.tsx.
 */
export const OtherBrowserCode = ({ intent, code }: OtherBrowserCodeProps) => {
  const { title, description, canonicalPath } = COPY[intent];

  return (
    <AuthPage
      title={title}
      description={description}
      canonicalPath={canonicalPath}
      heading="Your sign-in code"
      subtitle={`Requested from ${code.requestedFrom ?? "a browser we don't recognise"}, ${howLongAgo(code.requestedAt)}`}
      footer={<a href="/">Back to home</a>}
    >
      <p className="sign-in-code">{code.code}</p>
      <p className="sign-in-code-use">
        Enter this code in that browser to finish signing in. If its page has
        gone, open {appUrl(LOGIN_CODE_PATH)} there.
      </p>
      <Flash
        tone="warning"
        title="Never give this code to anyone, including anyone claiming to be from Billet."
        detail="If you didn't just try to sign in, ignore this. Nothing happens without the code."
      />
    </AuthPage>
  );
};
