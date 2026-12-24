/**
 * Tie an emailed sign-in link to the browser that asked for it.
 *
 * `browser_hash` is an HMAC of that browser's cookie (services/sign-in-browser.ts).
 * A link opened anywhere else shows a 6-digit code instead of signing in, and
 * the code is a row here too, carrying the same hash.
 *
 * `requested_from` is "Chrome on macOS", shown beside the code so whoever is
 * looking at it can tell whether the request was theirs. It is personal data of
 * a small kind and goes when the row does, with the hourly sweep.
 *
 * `failed_attempts` counts wrong codes, and only means anything on a code's row.
 *
 * Nothing is backfilled. A magic link sent before this ran has no hash and
 * works in any browser, as it did when it was sent, for what is left of its 15
 * minutes.
 */
import type { SQL } from "bun";

export const up = async (db: SQL): Promise<void> => {
  await db`
    ALTER TABLE user_tokens
      ADD COLUMN browser_hash TEXT NULL,
      ADD COLUMN requested_from TEXT NULL,
      ADD COLUMN failed_attempts SMALLINT NOT NULL DEFAULT 0
  `;
};

export const down = async (db: SQL): Promise<void> => {
  await db`
    ALTER TABLE user_tokens
      DROP COLUMN IF EXISTS failed_attempts,
      DROP COLUMN IF EXISTS requested_from,
      DROP COLUMN IF EXISTS browser_hash
  `;
};
