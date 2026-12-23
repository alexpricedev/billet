/**
 * Binding helpers for the Bun.SQL shapes that don't do what they look like.
 * `utils/database.ts` is the reading half (`hasAffectedRows`); this is the
 * writing half.
 *
 * `services/database.ts` guards every query, so a mistake here is a throw
 * rather than a corrupted row — but the guard can only say what is wrong. These
 * are the right answers, and `.claude/rules/database.md` has the reasoning.
 */

import { db } from "../services/database";
import { registerJsonbValue } from "./sql-guard";

export { isJsonbValue } from "./sql-guard";

/**
 * Declare a value destined for a `jsonb` column.
 *
 * Bun encodes a bound object or array into jsonb itself, so the value is what
 * the driver wants — this returns it untouched. For an array it also records
 * the intent, which is what lets it past the pool guard.
 *
 * The signature is the protection for both: it does not accept a
 * string, so `jsonbValue(JSON.stringify(prefs))` fails typecheck rather than
 * storing a jsonb *string* — one long scalar that reads back as text and
 * matches no query, with no error at any layer.
 */
export const jsonbValue = <T extends object | unknown[] | null>(
  value: T,
): T => {
  if (value !== null) registerJsonbValue(value);
  return value;
};

/**
 * An `IN` list: `WHERE id IN ${inList(ids)}`.
 *
 * Bun turns an array passed to `db()` into a parameter list. `= ANY(${ids})`
 * matches the same rows, and takes an empty set.
 *
 * Empty throws rather than degrading, because Bun renders an empty list that
 * matches nothing under `IN` and `NOT IN` alike, and `NOT IN` an empty set
 * should match every row. The caller knows what an empty set means; this
 * doesn't.
 */
export const inList = (values: readonly unknown[]) => {
  if (values.length === 0) {
    throw new TypeError(
      "inList() was given an empty array, which would match no rows even under NOT IN. Short-circuit the query instead, or use `= ANY(values)` / `<> ALL(values)`, which handle an empty set.",
    );
  }
  return db(values as unknown[]);
};

/**
 * A literal for a `text[]` column, bound as an ordinary string and cast:
 * `${textArrayLiteral(tags)}::text[]`.
 *
 * @deprecated Bun encodes the array itself — write `${tags}::text[]`. Kept for
 * the forks that call it.
 */
export const textArrayLiteral = (values: readonly string[]): string =>
  `{${values.map((value) => `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(",")}}`;
