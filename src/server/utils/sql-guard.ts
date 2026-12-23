/**
 * The parameter guard `services/database.ts` wraps its pool with, and the
 * registry `jsonbValue()` writes to.
 *
 * A leaf on purpose: it imports nothing. `utils/sql.ts` needs `db` to build an
 * `IN` fragment and `db` needs the guard, so the two would form a cycle if the
 * guard lived beside the helpers. Everything a caller should reach for is
 * re-exported from `utils/sql.ts`; this module is the seam.
 */

import type { SQL } from "bun";

/**
 * Values the caller has declared destined for a `jsonb` column.
 *
 * Registered rather than wrapped, so the driver gets the value itself. Weak, so
 * declaring a value costs no retention.
 */
const jsonbValues = new WeakSet<object>();

export const registerJsonbValue = (value: object): void => {
  jsonbValues.add(value);
};

export const isJsonbValue = (value: object): boolean => jsonbValues.has(value);

/**
 * A tagged-template call has a strings array carrying `raw`; every other call
 * shape — `db(array)` for an `IN` list, `db(object)` for an insert helper — is
 * Bun building a fragment, and its argument is the fragment's contents rather
 * than a bound parameter. Only the first form has parameters to check.
 */
export const isTaggedTemplate = (
  first: unknown,
): first is TemplateStringsArray => Array.isArray(first) && "raw" in first;

// The two places the SQL itself says a parameter is an array: `= ANY(${ids})`,
// and an array cast such as `${tags}::text[]`. Type names containing a space
// are listed, because matching any run of words would read past the cast.
const BEFORE_ARRAY = /\b(?:ANY|ALL)\s*\(\s*$/i;
const ARRAY_CAST =
  /^\s*::\s*(?:double precision|character varying|timestamp with(?:out)? time zone|[\w."]+)\s*(?:\([\d\s,]+\))?\s*\[/i;

/**
 * Why a bound value can't be trusted to Bun unexamined.
 *
 * Bun binds an array correctly wherever Postgres expects one. Where Postgres
 * expects text it joins the elements instead, with no error: `["a", "b"]`
 * arrives as `a,b`, so `WHERE name = ${names}` can match the wrong row and an
 * insert stores the wrong string. Postgres knows which it expects and this
 * doesn't, so an array passes only where the query's own text says array, or
 * where the caller has declared it through `jsonbValue()`.
 *
 * Objects need no check: Bun writes one as JSON, and Postgres refuses it for a
 * type that can't hold that.
 *
 * `before` and `after` are the SQL either side of the parameter. Returns the
 * reason a value is unsafe, or null when it is fine.
 */
export const bindingFault = (
  value: unknown,
  before: string,
  after: string,
): string | null => {
  if (!Array.isArray(value) || isJsonbValue(value)) return null;
  if (BEFORE_ARRAY.test(before) || ARRAY_CAST.test(after)) return null;
  return "an array binds as a comma-joined string where Postgres expects text. Match a set with `= ANY(values)` or `inList(values)`, cast it for an array column (`::text[]`), or wrap it in `jsonbValue(values)` from utils/sql.ts for jsonb";
};

/**
 * Throw on the first unsafe parameter, naming its position the way Postgres
 * numbers placeholders so the message lines up with the query being debugged.
 */
export const assertSafeBindings = (
  strings: readonly string[],
  values: unknown[],
): void => {
  for (const [index, value] of values.entries()) {
    const fault = bindingFault(value, strings[index], strings[index + 1]);
    if (fault) {
      throw new TypeError(`Unsafe SQL parameter $${index + 1}: ${fault}`);
    }
  }
};

type AnyFunction = (...args: unknown[]) => unknown;

// The methods that hand their callback a client of its own.
const TRANSACTION_METHODS = new Set<PropertyKey>([
  "begin",
  "transaction",
  "beginDistributed",
  "distributed",
  "savepoint",
]);

/**
 * Wrap a pool so every tagged template it runs has its parameters checked.
 *
 * A `Proxy` rather than a hand-written tag: Bun overloads the call — a tagged
 * template, `db(array)` for an `IN` list, `db(object)` for an insert helper —
 * and the `apply` trap forwards all three untouched. Nothing has to import a
 * different name to be covered.
 *
 * A transaction, a savepoint and a reserved connection each run on a client Bun
 * creates rather than on this proxy, so the `get` trap guards those as they are
 * handed over. The rest of the surface is exactly as it was.
 *
 * `test-utils/database.ts` wraps its pools the same way, so a query that throws
 * in production throws in a test rather than passing there and failing live.
 */
export const guardPool = <T extends SQL>(pool: T): T =>
  new Proxy(pool, {
    apply(target, _thisArg, args: unknown[]) {
      const [first, ...values] = args;
      if (isTaggedTemplate(first)) assertSafeBindings(first, values);
      return (target as unknown as AnyFunction)(...args);
    },
    get(target, property) {
      const member = Reflect.get(target, property);

      if (TRANSACTION_METHODS.has(property) && typeof member === "function") {
        return (...args: unknown[]) =>
          member.apply(
            target,
            args.map((arg) =>
              typeof arg === "function"
                ? (client: SQL) => arg(guardPool(client))
                : arg,
            ),
          );
      }

      if (property === "reserve" && typeof member === "function") {
        return async (...args: unknown[]) =>
          guardPool(await member.apply(target, args));
      }

      return member;
    },
  });
