import { AuthPage } from "../components/auth-page";
import { Flash } from "../components/flash";
import { SignInCodeForm } from "../components/sign-in-code-form";

export interface IdentityConfirmSentProps {
  // What the provider's button is called: "Google", or OIDC_NAME.
  providerLabel: string;
  // For the code form, and the same whether or not an email went out.
  codeCsrfToken: string | null;
  next: string | null;
}

/**
 * What a provider sign-in answers when the address has to be proven by email
 * first (rule D in services/identities.ts).
 *
 * Nothing here may depend on what happened. The provider's label and the
 * destination are what the visitor asked for, and the CSRF token is their own
 * session's. This page is also what is shown when no email went out — the address
 * has had its limit, or its account already has a different identity from this
 * provider — so anything here that depended on the outcome would tell whoever
 * is asking which of those it was. No address, no session, no emailed token.
 */
export const IdentityConfirmSent = ({
  providerLabel,
  codeCsrfToken,
  next,
}: IdentityConfirmSentProps) => (
  <AuthPage
    title="Check your email - Billet"
    description="Finish signing in to Billet from your inbox."
    canonicalPath="/login"
    heading="Check your email"
    subtitle="One more step before you're signed in"
    footer={
      <>
        <a href="/login">Back to sign in</a>
        {" · "}
        <a href="/">Back to home</a>
      </>
    }
  >
    <Flash
      tone="success"
      title={`Check your email to finish signing in with ${providerLabel}.`}
      detail="We've sent you a link. Open it in this browser to finish."
    />
    <SignInCodeForm csrfToken={codeCsrfToken} next={next} />
  </AuthPage>
);
