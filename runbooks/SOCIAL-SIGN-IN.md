# Social sign-in

"Continue with Google / Microsoft / GitHub", plus one generic OpenID Connect issuer of your own
(Okta, Auth0, Keycloak, a customer's identity provider). Off until a provider's environment
variables are set.

This runbook is for a fork turning providers on. The threat model and the reasoning behind each
rule are in [SECURITY.md §8](SECURITY.md#8-social-sign-in); what is stored is in
[PRIVACY.md §7](PRIVACY.md#social-sign-in-what-a-provider-sends-and-what-is-kept).

---

## 1. What Billet ships

| Route | Methods | Does | With the provider off |
|---|---|---|---|
| `/auth/oauth/:provider` | POST | Starts a sign-in or a connect and redirects to the provider. CSRF-checked | 404 |
| `/auth/oauth/:provider/callback` | GET | Where the provider sends the browser back | 404 |
| `/auth/oauth/confirm` | GET, POST | The emailed confirmation link (§7). GET shows a confirm step, POST spends the token | 404 |
| `/auth/oauth/:provider/disconnect` | POST | Removes the provider from the signed-in account. CSRF-checked | 404 |

`:provider` is one of `google`, `microsoft`, `github`, `oidc`. The routes are registered
unconditionally in `src/server/routes/app.tsx` and each controller calls `render404()` for a
provider that isn't configured — the contract the password-mode and team routes follow.

**A provider is on when all of its variables are set, and off when none are.** There is no
separate flag. With none set there are no buttons, every route above 404s, and the table migration
`010` adds stays empty.

**Half a configuration stops the server at boot.** `GOOGLE_CLIENT_ID` without
`GOOGLE_CLIENT_SECRET` is a typo, not a choice, and the alternative is a missing button with
nothing to say why. `oauthProblems()` in `src/server/utils/env.ts` reports every problem at once.
A blank value (`GOOGLE_CLIENT_ID=`) counts as unset.

**Providers sit alongside either `AUTH_MODE`.** The mode still picks the one credential the app
itself issues — a magic link or a password — and providers are extra ways in to the same accounts.
The buttons render above the form on `/login` and `/signup`, in a fixed order (Google, Microsoft,
GitHub, then the generic one), and `/account` gains a "Sign-in methods" section for connecting and
disconnecting. Everything is a plain form; none of it needs JavaScript.

No dependency was added. Both protocol clients (`src/server/services/oauth/oidc.ts` and
`github.ts`) are written against the specs and call the providers with `fetch`.

---

## 2. The redirect URI

Every provider's console asks for a callback (redirect) URL. It is always:

```
<APP_URL>/auth/oauth/<provider>/callback
```

It is built from `APP_URL`, never from the request, and the provider compares it to the registered
value exactly — scheme, host, port and path. `https://app.example.com` and
`https://www.app.example.com` are different URLs to a provider.

The server logs the URL to register for each enabled provider at boot:

```
[INFO] [oauth] Google sign-in enabled, callback URL: https://app.example.com/auth/oauth/google/callback
```

That is a `log.detail` line, so the pretty dev-terminal format drops it. Run with
`LOG_FORMAT=plain` to see it locally; production and CI logs are plain already.

---

## 3. Google

1. In the Google Cloud console, pick or create a project, then **APIs & Services → Credentials →
   Create credentials → OAuth client ID**. Application type: **Web application**.
2. Under **Authorised redirect URIs** add `<APP_URL>/auth/oauth/google/callback`. Nothing is
   needed under "Authorised JavaScript origins".
3. Configure the consent screen when the console asks. The scopes Billet requests are
   `openid email profile`, none of which is sensitive, so the app needs no Google verification
   review. While the app's publishing status is "Testing", only the test users you list can sign
   in — publish it before launch.
4. Copy the client ID and secret:

   ```bash
   GOOGLE_CLIENT_ID=1234567890-abc123.apps.googleusercontent.com
   GOOGLE_CLIENT_SECRET=GOCSPX-…
   ```

Google is asked with `prompt=select_account`, so someone signed in to several Google accounts
chooses one rather than silently getting the default.

Google's `email_verified` claim decides whether the address is trusted. It is true for Gmail and
Google Workspace addresses; when it is false the sign-in is finished by a confirmation email (§7).

---

## 4. GitHub

1. **Settings → Developer settings → OAuth Apps → New OAuth App** (for an organisation: the
   organisation's settings, same path). It must be an **OAuth app, not a GitHub App** — the client
   asks for scopes, which a GitHub App ignores in favour of its own permissions.
2. **Authorization callback URL**: `<APP_URL>/auth/oauth/github/callback`. An OAuth app holds one
   callback URL, so each environment (local, staging, production) needs its own app.
3. Generate a client secret, then:

   ```bash
   GITHUB_CLIENT_ID=Ov23li…
   GITHUB_CLIENT_SECRET=…
   ```

Scopes are `read:user user:email`. GitHub is OAuth 2 rather than OpenID Connect, so the client
reads the profile from the REST API (`/user` and `/user/emails`) with the access token and then
drops the token.

**The GitHub account needs a verified primary email.** Only the address that is both primary and
verified is used. An account without one is refused — "GitHub didn't share a verified email
address with us. Add a verified primary email on GitHub, or sign in another way." — and no
confirmation email is offered, because there is no address GitHub would vouch for to send it to.
A private (hidden) email is fine: `/user/emails` returns it regardless of the public profile.

GitHub enforces PKCE: checked against a real OAuth app in December 2026, it refused a code redeemed
with a wrong or missing `code_verifier` and accepted the right one.

The identity is keyed on GitHub's numeric user id, never the login, so renaming the GitHub account
changes nothing.

---

## 5. Microsoft

**Not yet run against a real Microsoft account** (as of December 2026). The tests cover the client
with fake responses, and the generic client it shares its code with has been run against Keycloak.
Before you launch with Microsoft, do steps 1, 3, 5 and 7 of §11 against your own registration. What
only a real tenant can show is that the issuer and `oid` arrive as expected, and whether `xms_edov`
is sent at all.

1. In the Microsoft Entra admin centre: **App registrations → New registration**.
2. **Supported account types** has to agree with `MICROSOFT_TENANT` below — the two are the same
   decision made in two places, and a mismatch fails at Microsoft's sign-in page, not at boot.
3. **Redirect URI**: platform **Web**, value `<APP_URL>/auth/oauth/microsoft/callback`. Leave the
   implicit-grant boxes unticked; the client uses the authorization code flow.
4. **Certificates & secrets → New client secret.** Copy the secret's *Value* (not its ID). Entra
   secrets expire — put the date in a calendar, because an expired one fails every Microsoft
   sign-in with "We couldn't reach Microsoft" and `invalid_client` in the log.
5. Add the optional claims (next section).

```bash
MICROSOFT_CLIENT_ID=00000000-0000-0000-0000-000000000000   # Application (client) ID
MICROSOFT_CLIENT_SECRET=…
MICROSOFT_TENANT=organizations
```

### Choosing `MICROSOFT_TENANT`

| Value | Who can sign in | "Supported account types" to match | Pick it when |
|---|---|---|---|
| `organizations` (default) | Work and school accounts from any Entra tenant | Accounts in any organizational directory | A B2B product open to any company |
| `common` | Those, plus personal Microsoft accounts (outlook.com, hotmail.com, Xbox) | Any organizational directory and personal Microsoft accounts | A product for the general public |
| `consumers` | Personal Microsoft accounts only | Personal Microsoft accounts only | Rarely — a consumer product that wants no work accounts |
| A tenant ID (GUID) or domain (`contoso.com`) | That one tenant | Accounts in this organizational directory only | An internal tool, or a deployment for one customer |

Anything else stops the server at boot. Prefer the GUID to the domain for a single tenant: the
GUID is compared against the issuer in Microsoft's discovery document, where a domain can only be
checked for resolving to *a* tenant.

A multi-tenant value admits every tenant, including one somebody created this morning. That is
safe because of how emails are trusted (below), not because tenants are vetted.

The identity is keyed on the token's issuer, which carries the user's own tenant, plus their `oid`
— not `sub`, which is different for every app registration. Re-registering the app, or rotating
its secret, orphans nothing.

### The optional claims `email` and `xms_edov`

Microsoft's `email` claim is whatever the tenant's administrator typed, and anyone can be the
administrator of a tenant. So Billet trusts a Microsoft email only when the token also carries
**`xms_edov: true`** — Entra's statement that the email's domain owner has been verified. It is an
optional claim and is not sent unless the app registration asks for it.

Add both `email` and `xms_edov` to the **ID token**:

- **Token configuration → Add optional claim → Token type: ID**, tick `email` and `xms_edov`.
- **`xms_edov` has been reported missing from that list.** If it isn't there, add it through the
  app's **Manifest** instead, under `optionalClaims.idToken`:

  ```json
  "optionalClaims": {
    "idToken": [
      { "name": "email", "essential": false },
      { "name": "xms_edov", "essential": false }
    ]
  }
  ```

  or set the same `optionalClaims` property on the application through Microsoft Graph.

**Without `xms_edov`, nothing breaks, but every first Microsoft sign-in is finished by a
confirmation email** (§7) — including for your own tenant's users. That is the safe fallback, and
it is also what happens to an individual user whose address is on a domain their tenant hasn't
verified. Once an identity is confirmed, later sign-ins with it go straight through: the email
step happens once per person, not once per sign-in.

To check what a token carries, sign in and look for the confirmation page: if a user on your own
verified domain gets "Check your email", the claim isn't arriving.

**Personal accounts** (`common` or `consumers`) come from Microsoft's own consumer tenant.
Microsoft documents `xms_edov` as issued for them too when it verified the address itself; when
the claim is absent they get the confirmation email like anyone else.

---

## 6. Generic OpenID Connect

One issuer per deployment. Register a **confidential web client** (one with a client secret) using
the authorization code flow, with the redirect URI `<APP_URL>/auth/oauth/oidc/callback`.

```bash
OIDC_ISSUER=https://id.example.com
OIDC_CLIENT_ID=…
OIDC_CLIENT_SECRET=…
OIDC_NAME=Acme SSO
# OIDC_SCOPES=openid email profile
```

- **`OIDC_ISSUER` is compared exactly as written** — against the `issuer` in the discovery
  document and against `iss` in every ID token. If the provider states its issuer with a trailing
  slash (Auth0 does), the variable needs the slash; if it doesn't, it mustn't have one. Get it
  wrong and every sign-in fails with `discovery-issuer-mismatch` in the log. No query string or
  fragment, and it must be `https` in production.
- **Discovery** is read from `<OIDC_ISSUER>/.well-known/openid-configuration` the first time
  someone signs in, never at boot — an identity provider being down is no reason for the app not
  to start. It is cached for the life of the process, so a provider that moves its endpoints needs
  a restart here.
- **An `https` issuer must name `https` endpoints.** A discovery document served over `https` that
  points the authorization or token endpoint at `http` is refused. An `http` issuer is for a local
  identity provider in development only.
- **`OIDC_NAME` is required.** It is the button label — "Continue with Acme SSO" — and what the
  emails and messages call the provider. There is no sensible default.
- **`OIDC_SCOPES` replaces the default** `openid email profile` rather than adding to it, and must
  still include `openid` or the server stops at boot: without it the provider returns no ID token.
- **`email_verified` must be the boolean `true`** for the address to be trusted. Missing, `false`,
  or the string `"true"` all mean the sign-in is finished by a confirmation email (§7). If your
  provider verifies addresses but doesn't say so, configure it to emit the claim.
- **The email** is read from the ID token; the userinfo endpoint is only called when the ID token
  has none.
- **The client authenticates** with `client_secret_basic` when the provider supports it (or
  doesn't say), and `client_secret_post` otherwise. PKCE (S256), `state` and `nonce` are always
  sent, and the provider must echo the `nonce` in the ID token.
- **Redirects are refused.** None of the provider's endpoints may answer with a redirect, and each
  call has a five-second timeout.

**Changing `OIDC_ISSUER` later orphans the existing identities.** They are keyed on
`(issuer, subject)`, so subjects from the old issuer stop matching rather than colliding with the
new issuer's. But an account holds one identity per provider, so the orphan also blocks the new
one: the user is told their account "already signs in with a different Acme SSO account". When you
move issuers, delete the old rows as part of the move:

```sql
DELETE FROM user_identities WHERE provider = 'oidc' AND issuer = '<the old issuer>';
```

Users then sign in through the new issuer and are matched to their account by email, as on a first
sign-in.

---

## 7. How linking works

The rules live in `src/server/services/identities.ts` and nowhere else. In plain terms:

- **An identity is the provider's own id for a person**, stored as `(issuer, subject)`. It is
  never looked up by email. Once connected, it signs in to the same account whatever happens to
  the email address at the provider.
- **First sign-in, and the provider vouches for the email:** the identity joins the account that
  has that address, or creates one (already verified). This is why someone who has always used a
  magic link can click "Continue with Google" and land in their existing account.
- **First sign-in, and the provider doesn't vouch for the email:** nothing is attached. The visitor
  sees "Check your email to finish signing in with …" and gets a link that expires in 15 minutes.
  **The link only signs in the browser the sign-in started in.** Opened on another device it shows a
  six-digit code to enter in the first browser, under "Check your email" or at `/login/code`. Only
  the newest link, or the code it became, works, and one address is sent at most three in 15 minutes.
- **No email at all** (or GitHub without a verified primary): refused, with a message to sign in
  another way.
- **Connecting from `/account`** attaches the provider to the signed-in account whatever email it
  reports — the person at the keyboard has just proven they hold both. The account's address gets
  a "Google was connected to your account" email. It needs a confirmed address: a password-mode
  account that hasn't followed its "confirm your email" link sees no Connect buttons, and the
  server refuses one anyway.
- **A first sign-in that joins an existing account** sends the same notice to that account's
  address.
- **Disconnecting** sends the matching notice. In password mode it is refused when it would leave
  the account with no way in — no password and no other provider that is still turned on — and the page says "Set a
  password before disconnecting Google" in place of the button. In magic-link mode it is always
  allowed, because the email address is always a way in.
- **One identity per provider per account, and an identity never moves between accounts.** To
  switch an account to a different Google account, disconnect the first.
- **`users.email` is never changed by a provider.** It is set when a provider creates the account
  and stays what invites, emails and `/admin` act on. The address shown beside a connected
  provider on `/account` is what the provider reported when it was connected.

One behaviour worth knowing before it surprises a user. If an account exists for an address but
**nobody ever proved they own that address** — typically a password sign-up whose confirmation
email was never followed — then the first provider sign-in that does prove it **removes the
account's password, signs out its sessions and disconnects its providers**. The account might
have been created by someone else waiting for the real owner to arrive. The owner sets a password
again from `/account`. [SECURITY.md §8](SECURITY.md#8-social-sign-in) has the attack this stops.

How this meets the rest of sign-in:

- A magic link still works for every account in magic-link mode, provider-created ones included.
- In password mode a provider-created account has no password. A password sign-in for it is
  answered with the "no password yet" message and a link to `/forgot-password`, which sets a first
  one; `/account` offers the same while signed in.
- Invites compare against `users.email`. Signing in with a provider whose address is the invited
  one works; one with a different address is a different account.

---

## 8. Local development

A provider sends the browser back to one registered URL, and `APP_URL` includes the port. So:

- **Register one fixed local port — the root checkout's**
  (`http://localhost:3000/auth/oauth/<provider>/callback`). Google, GitHub and Microsoft all accept `http` for `localhost`.
- **Worktrees are on their own ports** (3001–3999) and their callback URLs are different strings.
  Google matches the port exactly, so a worktree can't complete a Google sign-in unless its own
  callback URL is registered too. Assume the same of the others. `bun run ws create` gives a
  worktree the same port every time for the same name, so registering one is at least stable.
- **Day-to-day sign-in doesn't need a provider.** `DEV_LOGIN=true` prints sign-in links for the
  seeded accounts at boot, and an agent mints its own session with `scripts/qa-session.ts`. Reach
  for real provider credentials only when the provider flow itself is what you are working on.
- **A worktree copies the root `.env`**, provider variables included, so the buttons render there
  and fail at the provider with a redirect-URI error. Remove the variables from the worktree's
  `.env` if that gets in the way.
- **For the generic client**, a Keycloak or Authentik container on `http://localhost:<port>` is
  enough; an `http` issuer is allowed outside production.

The test suite never sees any of this: `src/server/test-utils/test-env.ts` unsets every provider
variable, and tests that need a provider set the variables per case and hand the client a fake
`fetch`.

---

## 9. When a sign-in fails

The visitor is only ever shown one of a few neutral lines. A provider's own error text is never
shown, and only a standard error code from it is ever logged; the reason is in the server log
under the `oauth` category.

| The visitor sees | What it means | In the log |
|---|---|---|
| "That sign-in attempt expired. Try again." | The state cookie was missing, older than ten minutes, already used, or didn't match — or a connect came back to a different signed-in user | `<provider> callback refused: <reason>` |
| "Sign-in with Google was cancelled." | The provider sent back `error=access_denied`: the visitor said no | `<provider> returned an error: access_denied` |
| "Google couldn't sign you in. Try again, or sign in another way." | The provider sent back any other `error=` — usually a scope, consent or registration problem on its side | `<provider> returned an error: <code>` |
| "We couldn't reach Google. Try again in a moment." | Discovery, the code exchange or the profile call failed: a timeout, a wrong secret, an ID token that failed a check | `<provider> sign-in failed (<reason>): <detail>` — `invalid_client` in the detail points at the client ID or secret |
| "Check your email…" but no email arrives | The address has had three in 15 minutes, or its account already has a different identity from this provider. The page is deliberately the same as a send | Nothing |
| "Your sign-in code" after pressing the button in the email's page | The emailed link was opened in another browser or device. The code finishes the sign-in in the first one | Nothing |
| "This browser didn't start a sign-in…" on `/login/code` | The code is being entered in a browser that didn't ask for the link, or more than 15 minutes later | Nothing |

A redirect URI the provider doesn't recognise never reaches Billet: the provider shows its own
error page and nothing is logged here.

---

## 10. Turning a provider off, or removing the feature

**Unset a provider's variables** and its button, its routes and its row on `/account` go. The
identities stay in `user_identities` and work again if the provider comes back with the same
issuer. In magic-link mode nobody is stranded. In password mode an account that only ever signed
in with that provider has no password — its owner gets one through `/forgot-password`. While it
is off, its identities don't count as a way in, so they never let the owner disconnect the last
provider that still works.

**A fork that will never use social sign-in** can remove it without touching account data.
Migration `010_add_user_identities.ts` creates one table and alters none, for the reason migration
`008` does ([TEAMS.md §9](TEAMS.md#9-removing-the-feature)):

1. Delete `src/server/services/oauth/`, `services/identities.ts`,
   `controllers/auth/oauth.tsx`, `controllers/auth/provider-choices.ts`,
   `components/provider-buttons.tsx`, `src/client/components/provider-buttons.css` (and its
   `@import` in `src/client/style.css`), `templates/identity-confirm-sent.tsx`,
   `test-utils/fake-fetch.ts`, `test-utils/oauth-providers.ts`, and their tests.
2. Drop the four `/auth/oauth` routes from `routes/app.tsx`, the `oauth` export from
   `controllers/auth/index.ts`, `oauthProblems` from `utils/env.ts`, `providerLines` from
   `utils/startup.ts` and `main.ts`, and the `UNSET` list from `test-utils/test-env.ts`.
3. Untangle the references that don't announce themselves:
   - `services/auth.ts` — the `identity_link` and `identity_code` token types and the first's
     lifetime, and the `user_identities` sweep in `cleanupExpired`.
   - `services/sign-in-code.ts` — the `identity_code` branch. The rest of it, `/login/code` and
     migration `011` belong to magic links and stay.
   - `controllers/auth/login-code.tsx` — `enabledProviders()` in `codesInUse`.
   - `services/email.ts` — the three identity emails.
   - `templates/auth-confirm.tsx` — the `identity-link` intent.
   - the login, sign-up and account controllers and templates — the provider buttons and the
     "Sign-in methods" section.
   - `src/client/pages/login.css` and `account.css` — the "or" divider and the sign-in methods
     rows.
   - `DESIGN.md` — the provider brand-marks exemption.
   - `scripts/browser-smoke.test.ts` — the OIDC provider in the smoke server's environment and
     the two provider-button tests.
   - `test-utils/helpers.ts` — `user_identities` in `cleanupTestData`'s `TRUNCATE`.
4. For the schema: if the fork has not run `010`, delete the migration file. If it has, run its
   `down` — one `DROP TABLE` that cannot reach a `users` row.

`bun run check` confirms step 3: every missed reference is an unresolved import or a type error.

---

## 11. How to verify

Against real registrations, on the port you registered. A throwaway Keycloak or Authentik
container covers the generic client. Read emailed links from the console email provider's log.

1. **New user.** Sign in with a provider at an address with no account. You land signed in with
   no "confirm your email" banner, and `/account` shows the provider as connected.
2. **Existing user, matched by email.** Create an account by magic link, sign out, then sign in
   with a provider reporting the same address. Same account, not a second one.
3. **Second sign-in.** Sign out and in again with the provider. No email, no confirmation — the
   identity is matched directly.
4. **An unproven password account is cleared.** With `AUTH_MODE=password`, sign up at an address
   and don't follow the confirmation email. In another browser sign in with a provider that
   verifies that address. The first browser is signed out, the old password no longer works, and
   `/account` offers to set one.
5. **Microsoft without `xms_edov`** (or the generic client without `email_verified`). Sign in:
   "Check your email" and no session. Open the link in the same browser, press "Finish signing
   in", and you are signed in. Sign in again: straight through.
6. **The link is bound to the browser.** Repeat step 5 with a fresh address but open the link in a
   different browser and press the button. It shows a code and signs nobody in. Enter the code under
   "Check your email" in the first browser: signed in there, and still not in the second.
7. **Microsoft with `xms_edov`.** A user on a domain the tenant has verified signs in with no
   email step.
8. **The limit.** Start the unverified sign-in for one address four times inside 15 minutes. Three
   emails arrive; the fourth attempt shows the same page and sends nothing. Only the third link
   works.
9. **Connect and disconnect.** From `/account`, connect a provider whose email differs from the
   account's: it attaches, and the account's address gets the "connected" email. Disconnect it:
   the "disconnected" email arrives.
10. **The last way in.** With `AUTH_MODE=password`, on a provider-created account with no
    password, `/account` shows "Set a password before disconnecting …" instead of the button.
    Post to `/auth/oauth/<provider>/disconnect` with a valid token anyway and confirm the *server*
    refuses. Set a password; now it disconnects.
11. **An identity doesn't move.** Signed in as a second account, connect a provider account that
    is already connected to the first. Refused; the first account still has it.
12. **Cancelling.** Press cancel on the provider's consent page. You are back on `/login` (or
    `/account` for a connect) with "Sign-in with … was cancelled", and nothing was created.
13. **GitHub with no verified primary email.** Refused with the message naming the fix.
14. **Off means off.** Unset the provider's variables and restart: the button is gone,
    `POST /auth/oauth/<provider>` 404s, and `/login` is otherwise unchanged. Set one variable of
    the pair alone: the server refuses to boot and names the missing one.
