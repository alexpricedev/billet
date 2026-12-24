import type { JSX } from "preact";
import type { OAuthIntent } from "../services/oauth/state";
import type { ProviderKey } from "../services/oauth/types";
import { CsrfField } from "./csrf-field";

/** The route a provider's button posts to. A token is bound to this path. */
export const providerStartPath = (key: ProviderKey): string =>
  `/auth/oauth/${key}`;

/** The route the account page's Disconnect form posts to. */
export const providerDisconnectPath = (key: ProviderKey): string =>
  `${providerStartPath(key)}/disconnect`;

export interface ProviderChoice {
  key: ProviderKey;
  // What the button says after "Continue with": "Google", or OIDC_NAME.
  label: string;
  // Bound to this provider's start path, so each button carries its own. Null
  // when no session could be made: the button still renders, and the post it
  // produces fails the check, as on the form below it.
  csrfToken: string | null;
}

// The provider brand marks are the one place a colour is written outside the
// tokens — DESIGN.md, "Provider brand marks", has the exemption and its
// reason. Google's and Microsoft's are their published artwork, colours
// included, and may not be redrawn or recoloured. GitHub's mark and the
// generic key are single-colour, so they take `currentColor` and theme for
// free.
const MARKS: Record<ProviderKey, JSX.Element> = {
  google: (
    <svg
      className="provider-mark"
      width="16"
      height="16"
      viewBox="0 0 48 48"
      aria-hidden="true"
      focusable="false"
    >
      <path
        fill="#EA4335"
        d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
      />
      <path
        fill="#4285F4"
        d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
      />
      <path
        fill="#FBBC05"
        d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
      />
      <path
        fill="#34A853"
        d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
      />
    </svg>
  ),
  microsoft: (
    <svg
      className="provider-mark"
      width="16"
      height="16"
      viewBox="0 0 21 21"
      aria-hidden="true"
      focusable="false"
    >
      <rect x="1" y="1" width="9" height="9" fill="#F25022" />
      <rect x="11" y="1" width="9" height="9" fill="#7FBA00" />
      <rect x="1" y="11" width="9" height="9" fill="#00A4EF" />
      <rect x="11" y="11" width="9" height="9" fill="#FFB900" />
    </svg>
  ),
  github: (
    <svg
      className="provider-mark"
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z" />
    </svg>
  ),
  // Lucide's key-round, like every other line icon in the project: a generic
  // issuer has no mark of its own, and a key says "sign in" without borrowing
  // anyone's.
  oidc: (
    <svg
      className="provider-mark"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z" />
      <circle cx="16.5" cy="7.5" r=".5" fill="currentColor" />
    </svg>
  ),
};

/**
 * A provider's brand mark. Always decorative: it sits beside the provider's
 * name, which is what a screen reader should hear.
 */
export const ProviderMark = ({ provider }: { provider: ProviderKey }) =>
  MARKS[provider];

interface ProviderButtonsProps {
  // The enabled providers, already in button order (`enabledProviders()`).
  providers: ProviderChoice[];
  intent?: OAuthIntent;
  // Where to go once signed in, already validated by the controller. In the
  // body for the reason the form below it keeps it there: out of the Referer.
  next?: string | null;
}

/**
 * One "Continue with …" button per enabled provider, for /login and /signup.
 *
 * Tier 1: each is a plain form posting to the start route, which answers with
 * a redirect to the provider. A form rather than a link because starting a
 * flow is CSRF-checked — see `oauth.start`. With no providers enabled this
 * renders nothing at all, so a deployment without social sign-in serves the
 * markup it always did.
 */
export const ProviderButtons = ({
  providers,
  intent = "sign-in",
  next,
}: ProviderButtonsProps) => {
  if (providers.length === 0) return null;

  return (
    <div className="provider-buttons">
      {providers.map(({ key, label, csrfToken }) => (
        <form method="POST" action={providerStartPath(key)} key={key}>
          <CsrfField token={csrfToken} />
          <input type="hidden" name="intent" value={intent} />
          {next && <input type="hidden" name="next" value={next} />}
          <button type="submit" className="provider-button btn-secondary">
            <ProviderMark provider={key} />
            Continue with {label}
          </button>
        </form>
      ))}
    </div>
  );
};
