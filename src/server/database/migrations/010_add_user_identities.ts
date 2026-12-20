/**
 * Provider identities for social sign-in (Google, GitHub, Microsoft, OIDC).
 *
 * Runs in every fork whether or not a provider is configured — migrations are
 * not conditional and must not be. Nothing is backfilled: a row is written only
 * when someone signs in with, or connects, a provider, so with none configured
 * the table stays empty.
 *
 * The table is its own and this alters nothing, following migration 008 and
 * for the same reason. A fork that doesn't want social sign-in deletes this
 * file along with the code, or runs the `down` below — a single DROP TABLE that
 * cannot reach an account row. `users.email` stays NOT NULL and stays the
 * account's address; nothing here replaces it.
 *
 * `email` is what the provider reported when the identity was linked, kept for
 * display ("Connected as …") only. Nothing matches on it — an identity is found
 * by `(issuer, subject)` and never by address.
 *
 * `confirmed_at` NULL is a pending row: the provider didn't vouch for the
 * address, so a confirmation email has to be followed before the identity
 * signs anyone in. Every lookup filters on it, and `cleanupExpired` sweeps the
 * pending rows nobody confirmed.
 */
import type { SQL } from "bun";

export const up = async (db: SQL): Promise<void> => {
  // The key is (issuer, subject), not (provider, subject). A Microsoft subject
  // is only unique within its tenant, and the issuer carries the tenant; a fork
  // that changes OIDC_ISSUER gets old subjects that stop matching rather than
  // ones that collide with the new issuer's.
  //
  // UNIQUE (user_id, provider) is one identity per provider per account, which
  // is what keeps the account page and the disconnect rule simple.
  await db`
    CREATE TABLE user_identities (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      provider VARCHAR(32) NOT NULL,
      issuer TEXT NOT NULL,
      subject TEXT NOT NULL,
      email TEXT NULL,
      confirmed_at TIMESTAMPTZ NULL,
      last_used_at TIMESTAMPTZ NULL,
      created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (issuer, subject),
      UNIQUE (user_id, provider)
    )
  `;

  await db`
    CREATE INDEX idx_user_identities_user_id ON user_identities(user_id)
  `;
};

// Reversible without touching `users`, which is the whole reason identities are
// a table. A fork dropping the feature runs this and is back to a stock schema.
export const down = async (db: SQL): Promise<void> => {
  await db`DROP TABLE IF EXISTS user_identities`;
};
