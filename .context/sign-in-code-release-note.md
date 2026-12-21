# Release note (for the release PR): sign-in links tied to the browser that asked

Changed

- A sign-in link only signs in the browser that asked for it. Opened anywhere else it shows a
  six-digit code to enter in the first browser, under "Check your email" or at `/login/code`. This
  covers magic links and social sign-in's confirmation email. A code lasts as long as the link had
  left, works once, and dies after five wrong tries. runbooks/SECURITY.md §9.
- Migration `011` adds `browser_hash`, `requested_from` and `failed_attempts` to `user_tokens`.
  Links sent before the upgrade keep working anywhere until they expire.
- A new strictly necessary cookie, `<session cookie name>_signin`, lasts 15 minutes. Add it to your
  cookie list. runbooks/PRIVACY.md §7.

Breaking changes

- `createMagicLink(email, browser)`, `verifyMagicLink(token, browserHash, previousSessionId?)` and
  `resolveIdentity(profile, intent, browser, currentUserId?)` each take the requesting browser, from
  `services/sign-in-browser.ts`. `verifyMagicLink` can also answer with a code instead of a session.
- `consumeUserToken` no longer accepts `magic_link` or `identity_link`; use `spendSignInLink`.
  Nor does `createUserToken`, which also lost its `sql` parameter; use `createSignInLink`.
- A test that redeems a magic link has to send the cookie the request for it left.
