---
paths:
  - "src/server/services/**"
  - "src/server/database/**"
  - "src/server/utils/sql.ts"
  - "src/server/utils/sql-guard.ts"
---

# Writing SQL against Bun's driver

Loaded when you open a file that queries Postgres. The always-on rules — one guarded pool, one tag
— are in CLAUDE.md; this is what the guard catches, what it can't, and what to write instead.

## Three bindings that don't do what they look like

Bun's `SQL` tagged template binds JavaScript values as Postgres parameters. Three shapes go wrong,
all with no error at any layer:

| written | what happens |
|---|---|
| `${["a", "b"]}` where Postgres expects text | arrives as the string `"a,b"`, so `WHERE x = ${names}` can match the wrong row |
| `${JSON.stringify(obj)}` at a `jsonb` column | stores a jsonb *string* — one long scalar that reads back as text and matches no query |
| `NOT IN ${db([])}` | matches no rows, where an empty set should exclude none |

These were measured on Bun 1.5. Older notes and forks may warn about `= ANY(${ids})`, `sql.array()`,
objects arriving as `"[object Object]"` and `expect(db`…`).rejects` hanging; all four work now.

## The guard

`guardPool` in `src/server/utils/sql-guard.ts` wraps a pool in a `Proxy` whose `apply` trap checks
every bound parameter, and both pools use it — `db` in `services/database.ts` and `testDatabase()`
in `test-utils/`. So a query that throws in production throws in a test, rather than passing there
and failing against live data. Its `get` trap guards the client that `begin`, `savepoint` and
`reserve` hand over, so there is nothing to wrap by hand.

It rejects an array unless one of these says an array is meant:

- it sits directly inside `ANY(…)` or `ALL(…)`
- an array cast follows it, such as `${tags}::text[]`
- it was declared with `jsonbValue()`

The guard reads the query's text and not the schema, so an insert into a `text[]` column needs the
cast even though Bun would bind it correctly without. Everything else passes untouched, objects
included: Bun writes one as JSON, and Postgres refuses it for a type that can't hold that. The trap
only inspects the tagged-template call form, which carries `raw` on its first argument; `db(array)`
and `db(object)` are Bun building a fragment and pass straight through, which is what `inList` is
built on.

A `Proxy` rather than a new tag every service must remember to import: `db` is already the only tag
in the codebase, so guarding it covers all of it without a call site changing.

It throws in production too. A 500 is recoverable and a column full of comma-joined arrays is not.

## The helpers

`src/server/utils/sql.ts` is the writing half of `utils/database.ts` (which holds
`hasAffectedRows`, the reading half):

- **`jsonbValue(value)`** — declares a value destined for a `jsonb` column and returns it unchanged.
  An array needs it to pass the guard. For an object it is the signature that helps: it does not
  accept a `string`, so `jsonbValue(JSON.stringify(prefs))` fails `bun run typecheck`.
- **`inList(values)`** — `WHERE id IN ${inList(ids)}`. Throws on an empty array, because of the
  `NOT IN` row above. `= ANY(${ids})` and `<> ALL(${ids})` do the same job and handle an empty set.
- **`textArrayLiteral(values)`** — deprecated, kept for forks. Write `${tags}::text[]`.
- **`expectQueryToReject(run, expected?)`** — in `test-utils/helpers.ts`, for asserting a query
  fails. It also catches the guard, which throws before there is a query to call `.rejects` on.

## The fence

`src/server/database/driver-safety.test.ts` fails the suite on the mistakes a running query can't
catch — `JSON.stringify` inside a query body, and a pool built outside the two that exist. Those
only fail where they are written, so that is where they fail. It is a `Rule[]` table in the same
shape as `src/client/boundaries.test.ts`; add an exemption only with the reason written next to it.

`src/server/test-utils/database.test.ts` is a different concern — pool *size* in test files, and
why it is capped at three. CLAUDE.md has the arithmetic.
