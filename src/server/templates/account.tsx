import { CsrfField } from "../components/csrf-field";
import { Flash } from "../components/flash";
import { FormField } from "../components/form-field";
import { Layout } from "../components/layouts";
import { PageHeader } from "../components/page-header";
import {
  type ProviderChoice,
  ProviderMark,
  providerDisconnectPath,
  providerStartPath,
} from "../components/provider-buttons";
import { toneForMessage } from "../components/tone";
import type { AuthMode } from "../services/auth-mode";
import type { Identity } from "../services/identities";
import { MIN_PASSWORD_LENGTH } from "../services/passwords";
import type { User } from "../services/users";
import type { FlashMessage } from "../utils/flash";

export interface AccountState {
  state?:
    | "verified"
    | "verification-sent"
    | "verify-failed"
    | "password-changed"
    | "password-set"
    | "password-error";
  error?: string;
}

export interface AccountProps {
  mode: AuthMode;
  user: User;
  // False for an account carried over from magic-link mode, which has no
  // password until it sets one here. Always false in magic-link mode.
  hasPassword: boolean;
  // The viewer's team, when TEAMS_ENABLED is on and they're in one. Null
  // otherwise, which is always the case with the flag off. /team isn't in the
  // nav — neither is /admin — so this is how a member finds it.
  team?: { name: string; canManage: boolean } | null;
  state?: AccountState;
  // The cross-page "message" flash, not this page's own state: a provider was
  // connected or disconnected, or an attempt to was turned away.
  message?: FlashMessage;
  csrfToken?: string;
  resendCsrfToken?: string;
  passwordCsrfToken?: string;
  // The enabled social sign-in providers, in button order, each with a token
  // for its start route. Empty — the default — when none is configured, and
  // then there is no "Sign-in methods" section at all.
  providers?: ProviderChoice[];
  // Every provider identity connected to the account. One whose provider this
  // deployment no longer enables is neither listed nor counted as a way in,
  // as in `disconnectIdentity`: it signs nobody in.
  identities?: Pick<Identity, "provider" | "email">[];
  // A token per connected provider, bound to its disconnect path.
  disconnectCsrfTokens?: Partial<Record<ProviderChoice["key"], string>>;
}

const formatDate = (date: Date): string =>
  date.toLocaleDateString("en-GB", {
    year: "numeric",
    month: "long",
    day: "numeric",
  });

type SignInMethodsProps = Required<
  Pick<
    AccountProps,
    "mode" | "hasPassword" | "providers" | "identities" | "disconnectCsrfTokens"
  >
> & {
  // Connecting needs a proven address — the rule is in `resolveIdentity`, and
  // hiding the Connect buttons here is cosmetic.
  addressProven: boolean;
};

/**
 * Each enabled provider as connected or not, with the one action that fits.
 * Nothing at all when no provider is enabled.
 *
 * Tier 1 throughout: Connect posts to the provider's start route with
 * `intent=connect`, Disconnect to its own route, and both come back here with
 * a flash.
 */
const SignInMethods = ({
  mode,
  hasPassword,
  providers,
  identities,
  disconnectCsrfTokens,
  addressProven,
}: SignInMethodsProps) => {
  if (providers.length === 0) return null;

  // Disconnecting must leave a way in. In magic-link mode the email always is
  // one; in password mode it takes a password or another connected identity.
  // This only decides what to draw — the rule itself is the WHERE of the
  // DELETE in `disconnectIdentity`, which a hand-made POST still meets.
  const usable = identities.filter(({ provider }) =>
    providers.some((choice) => choice.key === provider),
  );
  const lastWayIn = mode === "password" && !hasPassword && usable.length <= 1;

  return (
    <section className="account-section card">
      <h2>Sign-in methods</h2>
      <p className="text-tertiary">
        {addressProven
          ? "Connect a provider to sign in to this account with it."
          : "Confirm your email address above to connect a provider."}
      </p>

      <ul className="sign-in-methods">
        {providers.map(({ key, label, csrfToken: startCsrfToken }) => {
          const identity = identities.find(
            (candidate) => candidate.provider === key,
          );

          return (
            <li className="sign-in-method" key={key}>
              <ProviderMark provider={key} />
              <div className="sign-in-method-body">
                <span className="sign-in-method-name">{label}</span>
                <span className="sign-in-method-status">
                  {!identity
                    ? "Not connected"
                    : identity.email
                      ? `Connected as ${identity.email}`
                      : "Connected"}
                </span>
              </div>

              {!identity ? (
                addressProven && (
                  <form method="POST" action={providerStartPath(key)}>
                    <CsrfField token={startCsrfToken} />
                    <input type="hidden" name="intent" value="connect" />
                    {/* The rows all say "Connect"; the label says which. */}
                    <button
                      type="submit"
                      className="btn-secondary"
                      aria-label={`Connect ${label}`}
                    >
                      Connect
                    </button>
                  </form>
                )
              ) : lastWayIn ? (
                <p className="sign-in-method-note">
                  Set a password before disconnecting {label}.
                </p>
              ) : (
                <form method="POST" action={providerDisconnectPath(key)}>
                  <CsrfField token={disconnectCsrfTokens[key] ?? null} />
                  <button
                    type="submit"
                    className="btn-secondary"
                    aria-label={`Disconnect ${label}`}
                  >
                    Disconnect
                  </button>
                </form>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
};

export const Account = ({
  mode,
  user,
  hasPassword,
  team,
  state,
  message,
  csrfToken,
  resendCsrfToken,
  passwordCsrfToken,
  providers = [],
  identities = [],
  disconnectCsrfTokens = {},
}: AccountProps) => (
  <Layout
    title="Account - Billet"
    name="account"
    description="Manage your Billet account."
    canonicalPath="/account"
    user={user}
    csrfToken={csrfToken}
    noindex
  >
    <PageHeader title="Account" />

    {message && (
      <Flash tone={toneForMessage(message.type)} title={message.text} />
    )}

    {state?.state === "verified" && (
      <Flash tone="success" title="Your email address is confirmed." />
    )}

    {state?.state === "verification-sent" && (
      <Flash
        tone="success"
        title={`Confirmation link sent to ${user.email}.`}
      />
    )}

    {state?.state === "password-changed" && (
      <Flash
        tone="success"
        title="Password updated. You've been signed out everywhere else."
      />
    )}

    {state?.state === "password-set" && (
      <Flash
        tone="success"
        title="Password set. You can now sign in with your email and password. You've been signed out everywhere else."
      />
    )}

    {(state?.state === "verify-failed" || state?.state === "password-error") &&
      state.error && <Flash tone="danger" title={state.error} />}

    <section className="account-section card">
      <h2>Email address</h2>
      <p className="account-email">{user.email}</p>

      {user.email_verified_at ? (
        <p className="text-tertiary">
          Confirmed on {formatDate(user.email_verified_at)}.
        </p>
      ) : (
        <div id="verify-email">
          <p className="text-tertiary">
            Not confirmed yet. We sent a link when you signed up — send another
            if you can't find it.
          </p>
          <form method="POST" action="/auth/verify/resend">
            <CsrfField token={resendCsrfToken ?? null} />
            <button type="submit" className="btn-ghost">
              Resend confirmation email
            </button>
          </form>
        </div>
      )}
    </section>

    {/* Only password accounts have a password to change. In magic-link mode
        there is nothing to render here, not even a disabled form.

        An account that predates the switch to password mode has no password
        yet, and asking it for a current one would be a form that can never
        succeed — so that case gets a set-a-password form instead. */}
    {mode === "password" && (
      <section className="account-section card">
        <h2>{hasPassword ? "Change password" : "Set a password"}</h2>
        <p className="text-tertiary">
          {hasPassword
            ? "Changing your password signs you out of every other device."
            : "This account doesn't have a password yet. Set one to sign in with it from now on. Like a change, it signs you out of every other device."}
        </p>

        <form method="POST" action="/account/password">
          <CsrfField token={passwordCsrfToken ?? null} />

          {hasPassword && (
            <FormField label="Current password" id="current_password">
              <input
                id="current_password"
                name="current_password"
                type="password"
                autoComplete="current-password"
                required
              />
            </FormField>
          )}

          <FormField
            label={hasPassword ? "New password" : "Password"}
            id="new_password"
          >
            <input
              id="new_password"
              name="new_password"
              type="password"
              autoComplete="new-password"
              required
              minLength={MIN_PASSWORD_LENGTH}
              placeholder={`At least ${MIN_PASSWORD_LENGTH} characters`}
            />
          </FormField>

          <button type="submit" className="btn-primary">
            {hasPassword ? "Update password" : "Set password"}
          </button>
        </form>
      </section>
    )}

    <SignInMethods
      mode={mode}
      hasPassword={hasPassword}
      providers={providers}
      identities={identities}
      disconnectCsrfTokens={disconnectCsrfTokens}
      addressProven={user.email_verified_at != null}
    />

    {team && (
      <section className="account-section card">
        <h2>Team</h2>
        <p>
          You're in <strong>{team.name}</strong>.
        </p>
        {team.canManage && <a href="/team">Manage team members</a>}
      </section>
    )}

    <section className="account-section card">
      <h2>Details</h2>
      <dl className="account-details">
        <dt>Role</dt>
        <dd>{user.role}</dd>
        <dt>Member since</dt>
        <dd>{formatDate(user.created_at)}</dd>
        <dt>Sign-in method</dt>
        <dd>
          {mode !== "password"
            ? "Magic link"
            : hasPassword
              ? "Email and password"
              : "Email and password (not set yet)"}
        </dd>
      </dl>
    </section>
  </Layout>
);
