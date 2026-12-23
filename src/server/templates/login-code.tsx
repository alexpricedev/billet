import { AuthPage } from "../components/auth-page";
import { Flash } from "../components/flash";
import {
  LOGIN_CODE_PATH,
  SignInCodeForm,
} from "../components/sign-in-code-form";
import { withNext } from "../utils/next-path";

export interface LoginCodeState {
  error?: string;
}

export interface LoginCodeProps {
  csrfToken: string | null;
  // Whether this browser holds the cookie a code is checked against. Without
  // it no code can match, so the page says so rather than take one.
  startedHere: boolean;
  state?: LoginCodeState;
  next?: string | null;
}

export const LoginCode = ({
  csrfToken,
  startedHere,
  state,
  next,
}: LoginCodeProps) => (
  <AuthPage
    title="Enter your sign-in code - Billet"
    description="Finish signing in to Billet with a code."
    canonicalPath={LOGIN_CODE_PATH}
    heading="Enter your code"
    subtitle="It's on the page your sign-in link opened"
    footer={
      <>
        {startedHere && (
          <>
            <a href={withNext("/login", next)}>Request a new link</a>
            {" · "}
          </>
        )}
        <a href="/">Back to home</a>
      </>
    }
  >
    {startedHere ? (
      <>
        {state?.error && <Flash tone="danger" title={state.error} />}
        <SignInCodeForm csrfToken={csrfToken} next={next} />
      </>
    ) : (
      <Flash
        tone="warning"
        title="This browser didn't start a sign-in. Request a new link."
        actions={[
          { href: withNext("/login", next), label: "Request a new link" },
        ]}
      />
    )}
  </AuthPage>
);
