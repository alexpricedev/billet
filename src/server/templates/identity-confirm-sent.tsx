import { AuthPage } from "../components/auth-page";
import { Flash } from "../components/flash";

export interface IdentityConfirmSentProps {
  // What the provider's button is called: "Google", or OIDC_NAME.
  providerLabel: string;
}

/**
 * What a provider sign-in answers when the address has to be proven by email
 * first (rule D in services/identities.ts).
 *
 * The provider's label is the only thing that varies, and it has to stay that
 * way. This page is also what is shown when no email went out — the address
 * has had its limit, or its account already has a different identity from this
 * provider — so anything here that depended on the outcome would tell whoever
 * is asking which of those it was. No address, no session, no token.
 */
export const IdentityConfirmSent = ({
  providerLabel,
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
      detail="We've sent you a link. Open it in this browser: it only works where you started signing in."
    />
  </AuthPage>
);
