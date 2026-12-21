import { CsrfField } from "./csrf-field";
import { FormField } from "./form-field";

export const LOGIN_CODE_PATH = "/login/code";

interface SignInCodeFormProps {
  // Bound to LOGIN_CODE_PATH, not to the page the form is drawn on.
  csrfToken: string | null | undefined;
  /** Where to go once signed in, already validated by the controller. */
  next?: string | null;
}

/**
 * Where the code goes when a sign-in link was opened in another browser: under
 * every "check your email", and on /login/code, which is what is still there
 * after a reload.
 */
export const SignInCodeForm = ({ csrfToken, next }: SignInCodeFormProps) => (
  <form method="POST" action={LOGIN_CODE_PATH}>
    <CsrfField token={csrfToken} />
    {next && <input type="hidden" name="next" value={next} />}

    <FormField label="6-digit code" id="code">
      <input
        id="code"
        name="code"
        type="text"
        inputMode="numeric"
        autoComplete="one-time-code"
        required
        aria-describedby="code-hint"
      />
      <p id="code-hint" className="field-hint">
        If you opened the link on another device or in another browser, enter
        the code it shows you.
      </p>
    </FormField>

    <button type="submit" className="login-submit btn-primary">
      Sign in with code
    </button>
  </form>
);
