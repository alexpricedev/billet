import { describe, expect, mock, test } from "bun:test";
import { testDatabase } from "../test-utils/database";
import { expectQueryToReject } from "../test-utils/helpers";

const testDb = testDatabase();
mock.module("../services/database", () => ({ db: testDb }));

// Imports below the mock on purpose: `sql.ts` captures `db` at import time, so
// the mock has to be registered first. See CLAUDE.md, "Service tests mock the
// DB module before importing the service".
const { inList, jsonbValue, textArrayLiteral } = await import("./sql");

describe("the pool guard", () => {
  test("rejects an array bound as a parameter", async () => {
    // Unguarded this returns the string "a,b" and no error at any layer.
    await expectQueryToReject(
      () => testDb`SELECT ${["a", "b"]}::text AS v`,
      /Unsafe SQL parameter \$1: an array binds as a comma-joined string/,
    );
  });

  test("rejects an array compared with a single value", async () => {
    // Unguarded this matches the row holding the string "a,b".
    await expectQueryToReject(
      () =>
        testDb`SELECT x FROM (VALUES ('a'), ('a,b')) v(x) WHERE x = ${["a", "b"]}`,
      /Unsafe SQL parameter/,
    );
  });

  test("names the parameter's position", async () => {
    await expectQueryToReject(
      () => testDb`SELECT ${"fine"}::text, ${["a"]}::text`,
      /parameter \$2/,
    );
  });

  test("passes an array inside ANY() and ALL()", async () => {
    const rows = await testDb`
      SELECT x FROM generate_series(1, 5) x
      WHERE x = ANY(${[1, 2, 3]}) AND x <> ALL( ${[2]} )
    `;
    expect(rows.map((row: { x: number }) => row.x)).toEqual([1, 3]);
  });

  test("an empty array matches nothing in ANY() and everything in ALL()", async () => {
    expect(await testDb`SELECT 1 WHERE 1 = ANY(${[]})`).toHaveLength(0);
    expect(await testDb`SELECT 1 WHERE 1 <> ALL(${[]})`).toHaveLength(1);
  });

  test("passes an array with an array cast", async () => {
    const values = ['a"b', "c,d", "{e}", "back\\slash", "", "NULL"];
    const [row] = await testDb`
      SELECT ${values}::text[] AS a, ${["b"]}::varchar(20)[] AS b,
             ${["c"]}::character varying[] AS c, ${[]}::text[] AS none
    `;
    expect(row).toEqual({ a: values, b: ["b"], c: ["c"], none: [] });
  });

  test("a scalar cast followed by a later array cast is still rejected", async () => {
    await expectQueryToReject(
      () => testDb`SELECT ${["a"]}::text, ${["b"]}::text[]`,
      /parameter \$1/,
    );
  });

  test("passes a plain object, which Bun writes as JSON", async () => {
    const [row] =
      await testDb`SELECT ${{ a: 1 }}::jsonb AS v, ${{ a: 1 }}::text AS s`;
    expect(row).toEqual({ v: { a: 1 }, s: '{"a":1}' });
  });

  test("covers transactions and savepoints", async () => {
    await expectQueryToReject(
      () => testDb.begin((tx) => tx`SELECT ${["a"]}::text`),
      /Unsafe SQL parameter/,
    );
    await expectQueryToReject(
      () =>
        testDb.begin("read only", (tx) =>
          tx.savepoint((sp) => sp`SELECT ${["a"]}::text`),
        ),
      /Unsafe SQL parameter/,
    );
  });

  test("a transaction still commits and returns its value", async () => {
    const value = await testDb.begin(async (tx) => {
      const [row] = await tx`SELECT ${7}::int AS n`;
      return row.n;
    });
    expect(value).toBe(7);
  });

  test("covers a reserved connection", async () => {
    const reserved = await testDb.reserve();
    try {
      await expectQueryToReject(
        () => reserved`SELECT ${["a"]}::text`,
        /Unsafe SQL parameter/,
      );
      expect(await reserved`SELECT 1 AS n`).toHaveLength(1);
    } finally {
      await reserved.release();
    }
  });

  test("passes the values Bun encodes correctly", async () => {
    const when = new Date("2020-01-01T00:00:00Z");
    const [row] = await testDb`
      SELECT ${"text"}::text AS s, ${7}::int AS n, ${true}::boolean AS b,
             ${null}::text AS nothing, ${when}::timestamptz AS t
    `;
    expect(row).toEqual({
      s: "text",
      n: 7,
      b: true,
      nothing: null,
      t: when,
    });
  });

  test("leaves the fragment call form alone", async () => {
    // `db(array)` builds a parameter list rather than binding a value, so it
    // must reach Bun untouched — this is what `inList` is built on.
    const rows = await testDb`
      SELECT x FROM (VALUES ('a'), ('b'), ('c')) v(x) WHERE x IN ${testDb(["a", "c"])}
    `;
    expect(rows.map((row: { x: string }) => row.x).sort()).toEqual(["a", "c"]);
  });
});

describe("jsonbValue", () => {
  test("round-trips an object through a jsonb column", async () => {
    const [row] =
      await testDb`SELECT ${jsonbValue({ a: 1, nested: { b: [2, 3] } })}::jsonb AS v`;
    expect(row.v).toEqual({ a: 1, nested: { b: [2, 3] } });
  });

  test("round-trips an array, which the guard rejects undeclared", async () => {
    const [row] = await testDb`SELECT ${jsonbValue([1, { a: 2 }])}::jsonb AS v`;
    expect(row.v).toEqual([1, { a: 2 }]);

    await expectQueryToReject(
      () => testDb`SELECT ${[1, { a: 2 }]}::jsonb AS v`,
      /jsonbValue/,
    );
  });

  test("a stringified object stores a jsonb scalar instead", async () => {
    // The hazard the signature exists to prevent: legal SQL, no error, and the
    // column holds one long string that matches no query.
    const [row] =
      await testDb`SELECT jsonb_typeof(${JSON.stringify({ a: 1 })}::jsonb) AS kind`;
    expect(row.kind).toBe("string");

    const [correct] =
      await testDb`SELECT jsonb_typeof(${jsonbValue({ a: 1 })}::jsonb) AS kind`;
    expect(correct.kind).toBe("object");
  });

  test("returns the value it was given", () => {
    const value = { a: 1 };
    expect(jsonbValue(value)).toBe(value);
  });

  test("accepts null", () => {
    expect(jsonbValue(null)).toBeNull();
  });

  test("declaring one array does not clear another", async () => {
    jsonbValue([1]);
    await expectQueryToReject(() => testDb`SELECT ${[1]}::jsonb`);
  });
});

describe("inList", () => {
  test("matches a set", async () => {
    const rows = await testDb`
      SELECT x FROM (VALUES ('a'), ('b'), ('c')) v(x) WHERE x IN ${inList(["b", "c"])}
    `;
    expect(rows.map((row: { x: string }) => row.x).sort()).toEqual(["b", "c"]);
  });

  test("throws on an empty set, which would match nothing under NOT IN", () => {
    expect(() => inList([])).toThrow(/Short-circuit the query instead/);
  });
});

describe("textArrayLiteral", () => {
  test("round-trips through a text[] cast", async () => {
    const [row] =
      await testDb`SELECT ${textArrayLiteral(["a", "b"])}::text[] AS v`;
    expect(row.v).toEqual(["a", "b"]);
  });

  test("survives the characters array syntax uses", async () => {
    const values = ['a"b', "c,d", "{e}", "back\\slash", ""];
    const [row] = await testDb`SELECT ${textArrayLiteral(values)}::text[] AS v`;
    expect(row.v).toEqual(values);
  });

  test("renders an empty array", async () => {
    const [row] = await testDb`SELECT ${textArrayLiteral([])}::text[] AS v`;
    expect(row.v).toEqual([]);
  });
});
