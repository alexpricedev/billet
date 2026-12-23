# Security Runbook

Billet ships a defensive HTTP baseline: a single set of security headers on
**every** response, an enforcing Content Security Policy, HSTS in production,
a `/.well-known/security.txt`, and every script served from its own origin. Cookies and CSRF are covered separately in the root
[`SECURITY.md`](../SECURITY.md).

This runbook covers what's applied automatically, the one required config step,
how to extend each piece, the deploy- and DNS-layer steps a host can't do for
you, and how to verify it all in production.

Everything except the DNS/transport items is server-side and needs no client JS.

## 1. What's applied automatically

Every response — HTML pages, JSON APIs, static files, redirects, and error
pages — passes through one checkpoint and leaves with the same security headers.
The single source of truth is
[`src/server/utils/security-headers.ts`](../src/server/utils/security-headers.ts),
wired in [`src/server/main.ts`](../src/server/main.ts) two ways:

- `secureRoutes({...})` wraps every declared route handler.
- `withSecurityHeaders(await handleFallback(req))` wraps the static/asset/404 path.

`withSecurityHeaders` only fills in headers a response hasn't already set, so a
route can still override any single header (e.g. a relaxed CSP for one page).
That includes the HTML caching default: `render(el, { "Cache-Control": "public,
max-age=60" })` relaxes it for one page.

| Header | Value | Notes |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | Stops content-type guessing |
| `X-Frame-Options` | `DENY` | Legacy clickjacking defence (CSP `frame-ancestors` is the modern one) |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Limits URL leakage to other sites |
| `Cross-Origin-Opener-Policy` | `same-origin` | Isolates our browsing context |
| `Permissions-Policy` | deny-all baseline, `fullscreen=(self)` | Turns off camera, mic, geolocation, USB, payment, etc. |
| `X-Robots-Tag` | `noindex, nofollow` | **Only while `ALLOW_INDEXING` is unset** — see [SEO.md §1b](SEO.md). A route that sets its own is left alone |
| `Cache-Control` | `no-store` | **HTML only, and only when the response set none.** HTML is session-aware (nav, flash, single-use CSRF tokens), and a back/forward or bfcache restore would otherwise serve it without a request, so analytics never sees the `page_view`. Assets, JSON and the machine-readable files keep their own |
| `Content-Security-Policy` | see §3 | Source allowlist + clickjacking + https upgrade |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` | **Production only** (see §4) |

HSTS is intentionally withheld outside production (`NODE_ENV !== "production"`)
so local development over plain HTTP doesn't pin `localhost` to HTTPS.

One route sets an extra header of its own: **logout**
([`controllers/auth/logout.tsx`](../src/server/controllers/auth/logout.tsx))
sends `Clear-Site-Data: "cookies", "storage"` so the browser wipes cookies and
client storage on sign-out — defence in depth beyond deleting the session cookie.

**Redirects after sign-in** read a `?next=` path, and
[`src/server/utils/next-path.ts`](../src/server/utils/next-path.ts) is the only
thing that decides whether one is usable. It accepts same-origin paths only:
absolute URLs, `//host`, backslashes (which browsers read as separators) and
control characters are refused, the value is normalised before it reaches a
`Location:` header, and the signed-out pages themselves are refused because
`/login?next=/login` would loop once the visitor is signed in. Sign-in, sign-up,
the magic-link confirm page, the code page (§9), social sign-in (§8) and the signed-in bounce from a
guest page all use it, so a page that wants to send someone back after sign-in does not need its
own validation.

**Dev sign-in links** (`DEV_LOGIN=true`, off by default) are the one route that
signs a browser in without a credential:
[`controllers/auth/dev-login.ts`](../src/server/controllers/auth/dev-login.ts)
answers `/dev/login` for the two seeded accounts named in
[`services/dev-login.ts`](../src/server/services/dev-login.ts) when the link
carries a token derived from `CRYPTO_PEPPER`. It is a 404 unless the flag is on
and `NODE_ENV` is not `production`, and `validateEnv()` refuses to boot with the
flag on in production or against a database that is not on localhost — so a
deploy that inherited the variable does not come up. Leave it out of every
hosted environment's variables regardless.

## 2. Set the security.txt contact (required before launch)

[RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) `security.txt` tells
researchers how to report a vulnerability. Billet serves it dynamically at
`/.well-known/security.txt` from
[`src/server/services/security-txt.ts`](../src/server/services/security-txt.ts)
(controller: [`controllers/app/security-txt.ts`](../src/server/controllers/app/security-txt.ts),
route in [`routes/app.tsx`](../src/server/routes/app.tsx)).

- **`Contact:`** comes from the **`SECURITY_CONTACT`** env var (see
  [`.env.example`](../.env.example)). A bare email is wrapped in `mailto:`; a
  fully-qualified `mailto:` / `https:` / `tel:` URI is used as-is:

  ```bash
  SECURITY_CONTACT=security@yourdomain.com          # → Contact: mailto:security@yourdomain.com
  SECURITY_CONTACT=https://yourdomain.com/security  # → Contact: https://yourdomain.com/security
  ```

  With no env set it falls back to `mailto:security@<the canonical site host>` —
  a placeholder. Set a **monitored** address before you launch.
- **`Expires:`** is computed as one year from process start, so it never lapses;
  it refreshes on every deploy. No action needed.
- **`Canonical:`** is derived from `siteUrl()` in
  [`services/seo.ts`](../src/server/services/seo.ts), which follows `APP_URL`'s
  origin (see [SEO.md](SEO.md) §1). If `APP_URL` is correct, this is correct —
  there is nothing separate to set.

## 3. Content Security Policy

The policy is enforcing and host-allowlist based. Current directives:

```
default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none';
img-src 'self' data:; font-src 'self'; style-src 'self' 'unsafe-inline';
script-src 'self' 'sha256-…';
connect-src 'self'; upgrade-insecure-requests
```

`upgrade-insecure-requests` ships in production only, like HSTS: WebKit (unlike
Chrome) applies the upgrade to `http://localhost` subresources too, which strips
every asset off the page in local dev and under the browser smoke tests.

What it buys today: no other site can frame our pages (`frame-ancestors 'none'`),
no plugins (`object-src 'none'`), no `<base>` injection (`base-uri 'none'`), any
stray `http://` subresource is auto-upgraded to HTTPS, and code/styles/images may
only load from us.

**Adding a new external source.** If you pull a script, style, image, font, or
API from a new origin, add that origin to the matching directive in
`security-headers.ts`:

- external `<script src>` → `script-src`
- external stylesheet or `@font-face` host → `style-src` / `font-src`
- `<img>` from a CDN → `img-src`
- `fetch()`/XHR/WebSocket to an API → `connect-src`

Forget one and the browser blocks the resource with a `Refused to load…` console
error. Test in a real browser after any change (see §6).

**No `'unsafe-inline'` for scripts.** `script-src` is `'self'` plus one
hash: the SHA-256 of the theme bootstrap in
[`layouts.tsx`](../src/server/components/layouts.tsx), the one statement that
reads the `billet-theme` key and sets `data-theme` on `<html>` before the
first paint. `security-headers.ts` computes the hash from the exported
constant at boot, so the two can't drift, and `security-headers.test.ts`
asserts the header carries the hash of the script the layout ships. That is
what makes an injected `<script>` or `onclick=` a non-event: the browser
refuses it even when it reaches the page. The JSON-LD block needs no
allowance — a data block is never executed, so CSP does not apply to it.

A hash rather than a per-request nonce because the script is a constant;
nonces earn their plumbing only when inline scripts vary per response. Two
consequences to keep in mind:

- Any new inline script needs its own hash in `script-src`, and inline event
  handlers (`onclick=`) are refused outright — bind in the bundle instead.
  Forgetting is caught by the browser smoke tests (a blocked script passes
  every unit test), and for the theme script the symptom is a flash of the
  wrong palette, not an error.
- `style-src` still carries `'unsafe-inline'` for the handful of inline
  `style` attributes in templates. An injected style is a far smaller prize
  than a script; move the attributes to classes when it is worth closing.

**No `'unsafe-eval'`, by design.** The client's reactive layer
(`src/client/reactive/`) binds state to markup through `data-*` attributes that
carry *names* of a component's signals and actions, never expressions, so
nothing on the page evaluates a string. Frameworks that put expressions in
attributes (Alpine, petite-vue, in-DOM Vue) need `'unsafe-eval'`; adding one
means widening this policy.

The server holds the same line. `bun run start` passes
`--disallow-code-generation-from-strings`, so `eval` and `new Function` throw
an `EvalError`, in dependencies as well as in this code. It does not cover
`node:vm`. Bun ignores a flag it doesn't recognise without a word, so
`start-script.test.ts` runs the script's own flags to prove they still block. A
host whose start command isn't `bun run start` has to pass the flag itself, and
a dependency that compiles templates or schemas from strings won't run under it.

**The signed-out forms are CSRF-checked too, and need a cookie to be.**
`/login`, `/signup`, `/forgot-password`, `/reset-password` and `/invites/accept`
run `checkCsrf` inside `guardAuthForm`
([`controllers/auth/form-guard.ts`](../src/server/controllers/auth/form-guard.ts)),
between the rate limit and the body parse — `checkCsrf` clones the request to
read the token, so a controller that reads the form first 403s every request.

Not having a session is no reason to skip it: a forged `POST /login` signs the
victim into the *attacker's* account, and they carry on working in it. This is
the same reasoning as `/auth/callback` in [`EMAIL.md`](EMAIL.md) §5. So the `GET`
for each of these pages sets the guest session cookie and mints a token against
it — minting one without sending the cookie renders a token nothing can verify,
which is the bug this replaced. `/login`, `/signup` and `/forgot-password` go
through `guestPageContext`
([`middleware/auth.ts`](../src/server/middleware/auth.ts)), which bounces a
signed-in visitor and otherwise hands back the context to set the cookie from;
`/reset-password` and `/invites/accept` read the context directly, because
spending one of those links while already signed in is legitimate. A visitor
with cookies blocked gets a form that renders and a post that is refused, which
is the intended answer.

Stale-token recovery on these forms returns the visitor to the form with what
they typed; `/reset-password` and `/invites/accept` return to their own link,
because the single-use token is in the form body and a stale CSRF token must not
cost someone a new email.

**Enhanced form posts and CSRF.** `server.submit` (`src/client/reactive/request.ts`)
posts a form with its CSRF token promoted to the `X-CSRF-Token` header, which
`checkCsrf` reads before the body, plus `X-Fragment: 1`. Origin validation
applies to those posts exactly as to plain ones. A token that is stale but
verifies against the session secret is answered with a 403 carrying a fresh
token in the same header, and the client retries once; a forged, missing or
cross-origin token gets no header — `isRecoverableCsrfFailure` is the gate, and
widening it would turn the app into a token vending machine for
attacker-initiated posts. The header names live in `src/shared/protocol.ts`.

## 4. Third-party scripts

Billet loads no third-party script, and vendors none either. The one that used
to be here — the `lottie-web` player behind the marketing hero — left with the
sales site, so `script-src 'self'` now covers a bundle set that is entirely
first-party: `main.js`, `captcha.js` and `main.css`.

If you vendor a package the way that one was vendored (copy it into
`dist/assets` at build time and serve it same-origin), pin it exactly in
`package.json` and note that no SRI hash applies to a same-origin file.

**If you add a CDN script.** Add its origin to `script-src` (§3), pin an exact
version (never a floating range like `@5`), and add an `integrity` hash plus
`crossorigin="anonymous"` so a tampered file is refused:

```bash
curl -sL "<URL>" | openssl dgst -sha384 -binary | openssl base64 -A
```

## 5. Deploy & transport layer (host, not code)

- **HTTPS / TLS.** Provided by the platform. The platform terminates TLS and redirects
  plain HTTP to HTTPS at the edge, so there is no in-app redirect. If you deploy
  elsewhere, confirm the edge does the HTTP→HTTPS redirect.
- **HSTS preload.** The header already advertises `preload`. To get baked into
  browsers, submit the apex domain at [hstspreload.org](https://hstspreload.org)
  **after** confirming every subdomain is HTTPS-only — preload is hard to undo.
- **`TRUST_PROXY=true` behind a reverse proxy.** The rate limiter keys requests by
  client address (`src/server/middleware/client-ip.ts`). Behind a hosting platform (or any
  single proxy that rewrites/appends `x-forwarded-for` itself) set `TRUST_PROXY=true`
  so it reads the last header entry — the hop the proxy added; otherwise every
  visitor shares the proxy's socket address and one busy user 429s everyone.
  Never set it on a deployment reached directly: the header is client-controlled
  there, and trusting it lets an attacker walk past the `/login` limit with a
  fresh value per request.
- **TLS to the database.** A `DATABASE_URL` on another host with no `sslmode`
  is a plaintext connection, and boot warns about it in production. Put
  `?sslmode=verify-full` on the URL (managed Postgres hosts all support it);
  write `sslmode=disable` only when the database shares a private network with
  nothing else on it, so the choice is recorded rather than defaulted into.
- **The session cookie is `__Host-session_id` in production.** The prefix is
  the browser's guarantee the cookie came from this origin over HTTPS with
  `Path=/` and no `Domain`, so a sibling subdomain can't plant one. If you set
  `SESSION_COOKIE_NAME`, keep the prefix — boot warns when it is missing.
- **`CRYPTO_PEPPER` is checked at boot.** Under 32 characters, or the
  `.env.example` placeholder, is fatal in production and a warning elsewhere.

## 6. Verify in production

```bash
# Headers present on a normal page
curl -sI https://yourdomain.com/ | grep -iE \
  'content-security-policy|strict-transport|x-content-type|permissions-policy'

# security.txt serves as text/plain with a real Contact + future Expires
curl -s https://yourdomain.com/.well-known/security.txt

# No X-Robots-Tag on a host that is meant to be indexed (see SEO.md §1b).
# `noindex, nofollow` here means ALLOW_INDEXING is unset on this host.
curl -sI https://yourdomain.com/ | grep -i x-robots-tag
```

- **In a browser:** load the site, open the console, confirm no `Refused to
  load…` / CSP violations, that the hero animation plays, and that on `/todos`
  the filter buttons appear (they stay hidden until the bundle mounts the
  component) and adding a todo updates the list without a page load.
- **Scanners:** [securityheaders.com](https://securityheaders.com),
  [Mozilla Observatory](https://observatory.mozilla.org), and Google's
  [CSP Evaluator](https://csp-evaluator.withgoogle.com) for policy strength.

Note: Chrome logs harmless `Unrecognized feature` warnings for a few
`Permissions-Policy` tokens it hasn't implemented (e.g. `battery`, `web-share`).
They don't affect security; trim those tokens in `security-headers.ts` if you
want a spotless console.

## 7. DNS layer (registrar, not code)

- **CAA records (recommended).** Restrict which certificate authorities may issue
  certs for your domain. Confirm your platform's CA first — a wrong CAA blocks
  renewals. For example, if your platform uses Let's Encrypt:

  ```
  yourdomain.com.  CAA  0 issue "letsencrypt.org"
  ```

- **DNSSEC (optional).** Enable at your registrar to cryptographically sign DNS
  records. One-click at most registrars; verify with
  [dnssec-analyzer.verisignlabs.com](https://dnssec-analyzer.verisignlabs.com).

## 8. Social sign-in

Optional providers (Google, Microsoft, GitHub, one generic OIDC issuer) beside either
`AUTH_MODE`; setup is in [SOCIAL-SIGN-IN.md](SOCIAL-SIGN-IN.md). Adding one makes that provider a
way in to every account whose address it will vouch for, so the whole question is *when a
provider's identity may join an account*. The split in the code follows it: the clients in
[`services/oauth/`](../src/server/services/oauth/) say who someone is at the provider, and
[`services/identities.ts`](../src/server/services/identities.ts) alone says which account that
is. Change the second with this section open.

### The round trip

| Threat | Defence |
|---|---|
| **Login CSRF** — a cross-site page starts a flow, or completes one with the attacker's code, and the victim carries on working in the attacker's account | Starting is a CSRF-checked `POST`, so a cross-site page (or a link prefetcher) can't begin one. Finishing needs the `state` value in the callback URL to match the one in this browser's state cookie |
| **Authorization code interception** | PKCE (S256) on all four providers. The verifier stays in the state cookie until the code exchange, so a stolen code is worth nothing without this browser's cookies |
| **ID token replay** | A per-flow `nonce`, sent to the provider and required back in the ID token |
| **Callback replay** | The state cookie is deleted before anything is checked, so a callback URL works at most once whatever the outcome; the code is single-use at the provider |
| **A connect finishing on the wrong account** | A connect records the signed-in user in the state cookie, and the callback refuses unless the same user is still signed in |
| **Open redirect via `next`** | Through `safeNextPath` (§1) when the cookie is written and again when it is read |

The state cookie is `<session cookie name>_oauth`: `HttpOnly`, `SameSite=Lax`, `Secure` in
production, ten minutes, and it inherits the `__Host-` prefix. It is signed rather than encrypted —
the party a PKCE verifier has to be kept from is whoever intercepts the code, and they don't hold
this browser's cookies. The HMAC covers a context prefix as well as the payload, because flash
cookies are signed with the same pepper and carry text a visitor typed.

**The callback is a `GET` that acts, with no confirm step.** The confirm-step rule
([EMAIL.md §5](EMAIL.md)) exists because mail scanners fetch emailed links. This URL is never
mailed, and the state check above is what stands in for a CSRF token. Don't add a confirm step
to it.

Start and callback share the per-IP `auth` rate-limit bucket at ten a minute — one attempt spends
two requests, so that is the five a minute `/login` allows. The captcha does not apply.

### Talking to the provider

- **The redirect URI is built from `APP_URL`**, never the request's `Host`.
- **The ID token's signature is deliberately not verified.** OpenID Connect Core §3.1.3.7 (step 6)
  allows TLS server validation to stand in for the signature when the token is received directly
  from the token endpoint, and that is the only way
  [`oidc.ts`](../src/server/services/oauth/oidc.ts) receives one. It is what lets this ship with
  no JOSE dependency and no JWKS fetching. The claims are still checked: `iss` against the
  configured issuer, `aud` (and `azp`) against this client, `exp` with sixty seconds of skew, and
  the `nonce`. Two consequences: **do not "harden" this into a package**, and **never run that
  decoder on a token that arrived any other way** — from a browser, a query string, a form post,
  a header. Such a token is a string its sender wrote, and nothing here would notice.
- **Because TLS carries that trust**, a discovery document served over `https` may not name an
  `http` endpoint, `OIDC_ISSUER` must be `https` in production, and the document's `issuer` must
  be the configured one.
- **Redirects are refused** on every call to a provider (`redirect: "error"`). Following one would
  send the client secret or an access token wherever the `Location` pointed. Each call also has a
  five-second timeout.
- **Userinfo is only believed about the same subject.** It is called only when the ID token has no
  email, its `sub` must equal the ID token's, and the email and its verified flag are always read
  from the same document — a verified flag from one never vouches for an address from the other.
- **A provider's error text is never shown and never logged.** The visitor gets one of a few fixed
  lines. The log gets a reason this code wrote, plus the provider's error *code* only when it is
  shaped like one (`invalid_client`); `error_description` and response bodies go nowhere.
- **No provider token is stored.** The access token is used for the profile calls and dropped, the
  ID token is decoded and dropped, and the default scopes ask for no refresh token. Nothing is
  kept that could act at the provider on a user's behalf — see [PRIVACY.md §7](PRIVACY.md).

### Which email is trusted

The linking rules take one boolean from the client, and each provider earns it differently:

| Provider | The email is trusted when | Identity key |
|---|---|---|
| Google | `email_verified` is the boolean `true` | `sub` |
| GitHub | It is the address marked both primary and verified. Any other address is not used at all | The numeric user id — never the login, which can be renamed and re-registered by someone else |
| Microsoft | The optional claim `xms_edov` is `true`. Without it the `email` claim is whatever a tenant administrator typed, and anyone can create a tenant | The token's `iss` (which carries the tenant) and `oid` |
| Generic OIDC | `email_verified` is the boolean `true` — not the string | `sub` |

### The linking rules

Checked in order on every callback, inside one transaction. Each step that can race is a single
statement that claims its row or gets nothing back, so two simultaneous callbacks end with one row
and two ordinary answers.

- **A. A confirmed identity with this `(issuer, subject)` exists** — that is the account. An
  identity is found this way and **never by email**; a later change of address at the provider
  changes nothing.
- **B. Connecting from `/account`** — attach it to the signed-in user, whatever email the provider
  reports. They have just authenticated at both ends. Refused while the account's own address has
  never been proven (see "Pre-account takeover").
- **C. Signing in, and the provider vouches for the email** — attach to the account with that
  address, creating it (verified) if there is none. This is the same proof a followed magic link
  gives.
- **D. Signing in, and the provider does not vouch** — prove the address by email first. A
  *pending* row is written and nothing is attached until the emailed link is followed.

Around those:

- **Pending rows sign nobody in.** Every lookup filters on `confirmed_at IS NOT NULL`, `/account`
  lists confirmed identities only, and the hourly sweep deletes pending rows older than the link's
  lifetime.
- **An identity is never moved between accounts.** Connecting one that is confirmed on another
  account is refused, whoever asks.
- **One identity per provider per account.** A second from the same provider is refused; on a
  sign-in that refusal names a fact about the account, but only to someone the provider has just
  vouched for as the owner of its address.
- **No email, no account.** A provider that reports no address — or one too long to be an
  account's, or anything but one bare `local@domain` (a display name, a list, whitespace, quotes)
  — is refused on sign-in. GitHub without a verified primary address lands here rather than in rule
  D, since there is no address GitHub would stand behind to mail.

### Pre-account takeover

An account whose `email_verified_at` is null was created by someone who never showed they own the
address — in password mode, anyone who typed it into `/signup`. If that was not the owner, they
are waiting: the owner arrives later, clicks "Continue with Google", rule C joins them to the
existing account, and the attacker still holds a password to it.

Two rules answer it:

- **An unproven account cannot connect a provider.** Rule B refuses while `email_verified_at` is
  null, under a row lock so a proof can't land in between. Without that, the planted account's
  own session connects the attacker's provider, and the identity outlives every way the owner
  later proves the address — a password reset, the verify link, a magic link — none of which
  touch identities. With it, an account holding a confirmed identity always has a proven address,
  because rules C and D prove it as they attach one.
- **The moment an address is first proven through a provider** — rule C, or following rule D's
  link — an account that had never been proven loses every way in that predates the proof: **the
  password, every session, and every confirmed provider identity**. The identities are cleared as
  defence in depth behind the rule above.

The whole condition is `AND email_verified_at IS NULL` in one `UPDATE`; an account that was
already proven matches nothing and keeps everything. The cost falls on an honest owner who signed
up with a password, never confirmed, and then uses a provider: they are signed out elsewhere and
set a password again from `/account`.

### Rule D: the confirmation email

Rule D is the path an attacker can aim at a stranger, because the provider there will say whatever
address it is told to. Three things hold it:

- **The link confirms nothing outside the browser that started the sign-in.** Without that, an
  attacker has a genuine confirmation email sent to a victim, and one click from the victim attaches
  the attacker's identity to the victim's account. In any other browser the link turns into a code
  that works only where the sign-in began: §9, including what is left to a persuasive attacker.
- **A live token or code always belongs to the pending row written with it.** Confirming finds the
  pending row from the account, so without this an attacker could swap their own subject into the row
  while the owner's link was still good. An account holds at most one pending identity; writing one
  deletes the others and spends every earlier `identity_link` token and the `identity_code` it may
  have become. Only the newest link works.
- **The answer is the same whatever happened.** "Check your email" is shown whether a link was
  sent, the address was at its limit, or the account already has a different identity from that
  provider — same status, same page with the same code form, and the browser cookie set every time. It
  carries no address and signs nobody in. One difference remains: when a link is minted the email is
  sent before the page is answered, so the response is slower by a mail round trip. `/login`'s magic
  link makes the same trade.

`/auth/oauth/confirm` otherwise follows the emailed-link rule: a confirm step on `GET`, a
CSRF-checked `POST`, a single-use token with a 15-minute life. Nothing the form says about the
identity is read beyond the provider's name.

### The per-address limit, and what it costs

Someone holding a tenant or an identity provider of their own can put any address in the `email`
claim, which would make the confirmation email a way to send mail to a stranger on demand. So an
address is sent **at most three confirmation emails per 15 minutes**. The count is over
`user_tokens` rather than the in-memory IP limiter — it survives a restart and doesn't care where
the requests came from — and it counts spent tokens as well as live ones, because superseding
spends them. At the limit nothing is written: no row replaced, no token spent.

**The accepted trade-off is a denial of service against that one path.** An attacker who keeps an
address at its limit stops the owner's own rule D sign-in from sending anything, and each attempt
below the limit kills the owner's outstanding link. The owner can still sign in by magic link, by
password, or with a provider that vouches for the address; an identity that is already confirmed
is untouched, because rule A never reaches rule D. Blocking one optional path for one address was
judged better than mailing strangers without bound.

### Connecting and disconnecting

- **Both send a notice to the account's own address** — not the provider's. So does a rule C
  sign-in that joins an account which already existed, in case the provider's vouching was
  wrong. Connecting is the
  move a stolen session would make to keep a way back in, and the notice is how the owner hears
  about it. A failed send does not undo the change.
- **Disconnect keeps a way in.** In password mode the account needs a password or another
  confirmed identity from a provider that is still enabled — one whose provider has been switched
  off signs nobody in, so it doesn't count. The rule is the `DELETE`'s own `WHERE`, behind a `FOR UPDATE` lock on the
  account's confirmed identities so two simultaneous disconnects of the last two cannot both
  pass. The hidden button is cosmetic. In magic-link mode the email address is always a way in.
- **Disconnecting does not sign anyone out.** A session that began with the provider outlives the
  identity. Core has no "sign out everywhere" control: in password mode changing the password
  ends the other sessions, and in magic-link mode nothing does short of their expiry.

### What this does not defend against

A provider that is itself compromised, or that vouches for an address it should not, is a way in
to the matching account — that is what trusting it means, and why Microsoft and generic OIDC are
only trusted on an explicit claim. Someone who controls a person's mailbox can already take the
account through the magic link or a password reset; social sign-in neither adds to nor removes
that.

Known gaps, each a decision rather than an oversight:

- **A verify link the owner clicks proves an account they didn't create.** In password mode an
  attacker signs up with the owner's address; the "confirm your email" mail goes to the owner,
  and `/auth/verify` is deliberately session-free, so the owner's click marks the account proven.
  The attacker's password survives it — that is true without social sign-in — but a later
  "Continue with Google" from the owner now joins that account rather than claiming it, and the
  owner is signed in to an account whose password someone else knows.
- **Rule D creates the `users` row before the limit check, and nothing removes it.** Someone with
  a tenant can pre-create password-less rows for addresses they don't own. In password mode the
  owner then meets "email already exists" on `/signup` and has to set a password through
  `/forgot-password`. The per-address limit is per row, so sub-addressing (`a+1@`, `a+2@`) gets
  a fresh quota each time, bounded only by the IP limiter.
- **An identity whose provider is switched off can't be disconnected,** because its routes 404.
  It isn't listed, doesn't count as a way in, and signs in again if the provider comes back.
- **Claiming a planted account clears credentials, not other state.** An organisation membership
  the planter set up survives the claim.

## 9. Sign-in links and the browser that asked

A sign-in link — a magic link, or rule D's confirmation — is worth a session **only in the browser
that requested it**. In any other it is worth a six-digit code, shown on the page, that finishes the
sign-in in the first browser at `/login/code`. The code is in
[`services/sign-in-browser.ts`](../src/server/services/sign-in-browser.ts) (which browser),
[`services/auth.ts`](../src/server/services/auth.ts) (`spendSignInLink`, `createSignInCode`,
`spendSignInCode`) and [`services/sign-in-code.ts`](../src/server/services/sign-in-code.ts) (what a
code finishes).

**What it stops.** Without it a link signs in whichever browser opens it, so anyone can request one
for *their own* address, send it to someone else, and have that person working in the sender's
account: login CSRF by email. The confirm page can't warn them, because naming the account would mean
looking the token up on a `GET`. It is also what makes rule D safe (§8). The everyday case gains too:
a link tapped in a phone's mail app no longer leaves the session there and the laptop waiting.

**How it holds:**

- **The browser is a cookie.** `<session cookie name>_signin` holds a 32-byte secret, `HttpOnly`,
  `SameSite=Lax`, 15 minutes, refreshed on each request for a link and kept if already there. A new
  one is an HMAC of the visitor's session ID, so a double-clicked button can't leave a link tied to a
  cookie the browser didn't keep. The token's row stores an HMAC of the value, never the value.
- **The link is spent either way,** by the same `UPDATE` that says whose browser it was, in one
  transaction with the code it turns into. A crash between the two leaves the link good.
- **The code is hashed together with the browser it is for,** so typed anywhere else it matches no
  row and costs its owner no tries. It lives exactly as long as the link had left.
- **Five wrong tries kill it.** The browser's live codes are locked before a guess is compared, so
  a burst sent at once gets five tries too. The per-IP limit on the route is a second, looser one,
  counted apart from `/login`'s so that running out of tries doesn't block asking for a new link.
- **The answers don't say what exists.** `/login/code` looks the same whether or not the link has
  been opened, a wrong code reads the same as having none (except the fifth, which says the code is dead,
  because someone has to be told to start again), and the cookie is set on every "check your
  email", the honeypot's and the over-limit one included.
- **There is no "sign in here instead".** That button would put back both problems above.

**The trade-off: a code can be talked out of someone.** An attacker types the victim's address into
`/login`, waits for the victim to open the genuine email on their own device, and persuades them to
read the code out. The attacker's browser is the one that asked, so the code signs it in. A bare link
has no such failure, because there is nothing to read out. What stands against it: the code is never
in the email, only on a page that says what asked ("Chrome on Windows, 2 minutes ago") and never to
give it to anyone; there are fifteen minutes and one code per link. For rule D the cost of falling for
it is higher, because the code confirms the attacker's identity on the account, which outlasts the
session. The owner finds it on `/account` and can disconnect it there.

This was accepted as the lesser risk. A fork that weighs it differently can refuse outright in the
other browser, by returning no code where `verifyMagicLink` and `confirmIdentity` call
`createSignInCode`. The person then has to open the link where they asked for it.

**What it doesn't cover.** `/auth/verify` creates no session and `/reset-password` asks for a new
password, so both work in any browser, on purpose. `/invites/accept` in magic-link mode also signs in
whichever browser opens it: the invite was sent by someone else, so no browser asked for it. A magic
link sent before the upgrade has no browser recorded and works anywhere until it expires.

## 10. Deliberately not implemented (yet)

- **Breached-password checks** — password mode (`AUTH_MODE=password`) enforces
  length only, per NIST SP 800-63B. Screening new passwords against a breach
  corpus is the one composition-adjacent check that measurably helps; it needs a
  k-anonymity lookup against Have I Been Pwned (or a local corpus) and an
  outbound call on the sign-up path, so it is left to the fork.
- **Multi-factor authentication** — no TOTP, WebAuthn, or emailed second factor.
  A magic link is already single-factor-by-email; passwords are single-factor by
  knowledge. Adding a second factor means new schema, recovery codes, and a
  re-authentication flow.
- **Password expiry / reuse history** — not implemented, and not recommended.
  Forced rotation drives predictable mutations; reuse history means retaining old
  hashes indefinitely.
- **Reporting API (`Reporting-Endpoints` + CSP `report-to`)** — needs a collector
  endpoint to receive violation reports. Add one to observe CSP breakage in the
  wild before tightening the policy.
- **COEP / CORP** — `Cross-Origin-Embedder-Policy` would block any future
  cross-origin script or image that doesn't send CORP/CORS headers, and a strict `Cross-Origin-Resource-Policy` would block social scrapers
  from fetching the OG image. Only `Cross-Origin-Opener-Policy` is set. Revisit
  COEP if you ever need cross-origin isolation (e.g. `SharedArrayBuffer`).
- **Trusted Types** (`require-trusted-types-for 'script'`) — the next step
  past the hash-based `script-src` in §3; needs every DOM sink in the client
  bundle to go through a policy.
- **Digest Fields (`Content-Digest`)** — transit-integrity hashes, optional and
  niche for a site behind HTTPS.
