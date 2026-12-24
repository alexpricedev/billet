import { describe, expect, test } from "bun:test";
import {
  databaseName,
  envValue,
  isWorkerDatabase,
  PORT_MAX,
  PORT_MIN,
  parseWorktreeList,
  pickPort,
  preferredPort,
  resolveWorktreeDir,
  setEnvValue,
  slugFault,
  slugify,
  withDatabase,
} from "./workspace-lib";

describe("slugify", () => {
  test("keeps only lowercase letters, digits and single dashes", () => {
    expect(slugify("Fix  Login_Bug!")).toBe("fix-login-bug");
    expect(slugify("--edge--")).toBe("edge");
  });

  test("returns empty for a name with nothing usable", () => {
    expect(slugify("!!!")).toBe("");
  });
});

describe("database names", () => {
  test("refuses a slug whose databases would be another worktree's", () => {
    for (const slug of ["", "test", "foo-test", "foo-w2", "w2"]) {
      expect(slugFault("billet", slug)).toBeDefined();
    }
    for (const slug of ["foo", "latest", "test-runner", "foo-widget"]) {
      expect(slugFault("billet", slug)).toBeUndefined();
    }
  });

  test("refuses a slug Postgres would cut short", () => {
    const longest = "a".repeat(63 - "billet--test-w999".length);
    expect(slugFault("billet", longest)).toBeUndefined();
    expect(slugFault("billet", `${longest}a`)).toBeDefined();
  });

  test("a worker database is the parent plus -wN, not another worktree", () => {
    expect(isWorkerDatabase("billet-login-w2", "billet-login")).toBe(true);
    expect(isWorkerDatabase("billet-login-widget", "billet-login")).toBe(false);
    expect(isWorkerDatabase("billet-login", "billet-login")).toBe(false);
  });
});

describe("env text", () => {
  const text = "# PORT=1\nPORT=3000\nAPP_URL=http://localhost:3000\n";

  test("reads an uncommented value", () => {
    expect(envValue(text, "PORT")).toBe("3000");
    expect(envValue(text, "MISSING")).toBeUndefined();
  });

  test("rewrites in place and leaves the comment alone", () => {
    expect(setEnvValue(text, "PORT", "3456")).toBe(
      "# PORT=1\nPORT=3456\nAPP_URL=http://localhost:3000\n",
    );
  });

  test("appends a missing key", () => {
    expect(setEnvValue("A=1", "B", "2")).toBe("A=1\nB=2\n");
  });

  test("swaps the database name and keeps credentials", () => {
    const url = withDatabase(
      "postgresql://u:p@localhost:5432/billet",
      "billet-x",
    );
    expect(url).toBe("postgresql://u:p@localhost:5432/billet-x");
    expect(databaseName(url)).toBe("billet-x");
  });
});

describe("ports", () => {
  test("the preferred port is stable and in range", () => {
    const port = preferredPort("fix-login");
    expect(preferredPort("fix-login")).toBe(port);
    expect(port).toBeGreaterThanOrEqual(PORT_MIN);
    expect(port).toBeLessThanOrEqual(PORT_MAX);
  });

  test("takes the preferred port when nothing is in the way", async () => {
    expect(await pickPort("a", new Set(), () => true)).toBe(preferredPort("a"));
  });

  test("skips claimed and busy ports", async () => {
    const preferred = preferredPort("a");
    const next = preferred === PORT_MAX ? PORT_MIN : preferred + 1;
    const after = next === PORT_MAX ? PORT_MIN : next + 1;
    const port = await pickPort("a", new Set([preferred]), (p) => p !== next);
    expect(port).toBe(after);
  });

  test("wraps past the top of the range", async () => {
    const claimed = new Set<number>();
    for (let p = preferredPort("a"); p <= PORT_MAX; p++) claimed.add(p);
    expect(await pickPort("a", claimed, () => true)).toBe(PORT_MIN);
  });

  test("throws when every port is taken", async () => {
    await expect(pickPort("a", new Set(), () => false)).rejects.toThrow(
      /no free port/,
    );
  });
});

describe("parseWorktreeList", () => {
  test("reads branches, detached heads and bare entries", () => {
    const porcelain = [
      "worktree /repo",
      "HEAD abc",
      "branch refs/heads/main",
      "",
      "worktree /trees/feature",
      "HEAD def",
      "branch refs/heads/me/feature",
      "",
      "worktree /trees/detached",
      "HEAD 123",
      "detached",
      "",
    ].join("\n");
    expect(parseWorktreeList(porcelain)).toEqual([
      { path: "/repo", head: "abc", branch: "main", bare: false },
      {
        path: "/trees/feature",
        head: "def",
        branch: "me/feature",
        bare: false,
      },
      { path: "/trees/detached", head: "123", bare: false },
    ]);
  });
});

describe("resolveWorktreeDir", () => {
  test("defaults to .worktrees under the root", () => {
    expect(resolveWorktreeDir(undefined, "/repo", "/home")).toBe(
      "/repo/.worktrees",
    );
    expect(resolveWorktreeDir("  ", "/repo", "/home")).toBe("/repo/.worktrees");
  });

  test("expands ~ and keeps absolute paths", () => {
    expect(resolveWorktreeDir("~/trees/billet", "/repo", "/home")).toBe(
      "/home/trees/billet",
    );
    expect(resolveWorktreeDir("/abs", "/repo", "/home")).toBe("/abs");
  });

  test("resolves a relative path against the root", () => {
    expect(resolveWorktreeDir("../trees", "/repo", "/home")).toBe("/trees");
  });
});
