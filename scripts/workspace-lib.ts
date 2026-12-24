/**
 * The pure parts of `scripts/workspace.ts`: names, env-file text, ports, and
 * `git worktree list` parsing. Nothing here touches the disk, git, or Postgres,
 * so `workspace-lib.test.ts` can cover it without a database.
 */

import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/**
 * A Postgres database name, a cookie name, a branch name and a folder name all
 * end up carrying this, so it is reduced to the characters that are
 * unambiguous in each.
 */
export const slugify = (name: string): string =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

// Postgres cuts a longer identifier short without an error.
const MAX_DATABASE_NAME = 63;

/**
 * Why a worktree can't have this slug, or undefined when it can.
 *
 * Its databases are `<base>-<slug>`, `<base>-<slug>-test` and that one's `-wN`
 * children. A slug that ends like one of those names another worktree's
 * database, and one too long has its own suffixes cut off, which leaves the dev
 * and test databases the same one.
 */
export const slugFault = (base: string, slug: string): string | undefined => {
  if (!slug) return "it has no usable characters";
  if (/(?:^|-)(?:test|w\d+)$/.test(slug)) {
    return "a name ending in test, or in w and a number, is how another worktree's test databases are named";
  }
  const room = MAX_DATABASE_NAME - `${base}--test-w999`.length;
  if (slug.length > room) return `it is longer than ${room} characters`;
  return undefined;
};

/** Whether `name` is a parallel-test child of `parent`: the same name plus `-wN`. */
export const isWorkerDatabase = (name: string, parent: string): boolean =>
  name.startsWith(parent) && /^-w\d+$/.test(name.slice(parent.length));

// ---------------------------------------------------------------------------
// Env files
// ---------------------------------------------------------------------------

/** Read a variable out of env-file *text*, ignoring commented-out lines. */
export const envValue = (text: string, key: string): string | undefined => {
  const match = text.match(new RegExp(`^${key}=(.*)$`, "m"));
  return match?.[1];
};

/**
 * Replace `key`'s value in place, keeping the comment that explains it. Only an
 * uncommented assignment is rewritten; if there is none the variable is
 * appended, so a fork that deleted the line still gets a working file.
 */
export const setEnvValue = (
  text: string,
  key: string,
  value: string,
): string => {
  const line = new RegExp(`^${key}=.*$`, "m");
  if (line.test(text)) return text.replace(line, `${key}=${value}`);
  return `${text.replace(/\n*$/, "\n")}${key}=${value}\n`;
};

/** Swap the database name in a connection string, keeping credentials and host. */
export const withDatabase = (
  connectionString: string,
  database: string,
): string => {
  const url = new URL(connectionString);
  url.pathname = `/${database}`;
  return url.toString();
};

export const databaseName = (connectionString: string): string =>
  new URL(connectionString).pathname.replace(/^\//, "");

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

/** Workspace ports. 3000 stays the root checkout's, and the tests' pinned port. */
export const PORT_MIN = 3001;
export const PORT_MAX = 3999;

/**
 * Where the search for a free port starts: a hash of the slug, so the same name
 * lands on the same port every time it is created, and a bookmark or an OAuth
 * redirect registered against it keeps working.
 */
export const preferredPort = (slug: string): number => {
  let hash = 0;
  for (const char of slug) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return PORT_MIN + (hash % (PORT_MAX - PORT_MIN + 1));
};

/**
 * The first port from `preferredPort(slug)` upwards (wrapping) that no other
 * worktree claims and that `isFree` accepts. `claimed` is every port written in
 * another worktree's `.env`, running or not — a stopped workspace still owns
 * its port, or starting it again would collide.
 */
export const pickPort = async (
  slug: string,
  claimed: ReadonlySet<number>,
  isFree: (port: number) => boolean | Promise<boolean>,
): Promise<number> => {
  const span = PORT_MAX - PORT_MIN + 1;
  const start = preferredPort(slug) - PORT_MIN;
  for (let i = 0; i < span; i++) {
    const port = PORT_MIN + ((start + i) % span);
    if (claimed.has(port)) continue;
    if (await isFree(port)) return port;
  }
  throw new Error(`no free port between ${PORT_MIN} and ${PORT_MAX}`);
};

// ---------------------------------------------------------------------------
// git worktree list --porcelain
// ---------------------------------------------------------------------------

export type Worktree = {
  path: string;
  /** Short branch name, or undefined when detached. */
  branch?: string;
  head?: string;
  bare: boolean;
};

export const parseWorktreeList = (porcelain: string): Worktree[] =>
  porcelain
    .split(/\n\n+/)
    .map((block) => block.trim())
    .filter(Boolean)
    .map((block) => {
      const tree: Worktree = { path: "", bare: false };
      for (const line of block.split("\n")) {
        const [key, ...rest] = line.split(" ");
        const value = rest.join(" ");
        if (key === "worktree") tree.path = value;
        else if (key === "HEAD") tree.head = value;
        else if (key === "branch")
          tree.branch = value.replace(/^refs\/heads\//, "");
        else if (key === "bare") tree.bare = true;
      }
      return tree;
    })
    .filter((tree) => tree.path !== "");

// ---------------------------------------------------------------------------
// Where worktrees go
// ---------------------------------------------------------------------------

/** Used when the root `.env` sets no `WORKTREE_DIR`. Already in `.gitignore`. */
export const DEFAULT_WORKTREE_DIR = ".worktrees";

/**
 * `WORKTREE_DIR` from the root `.env`: absolute, `~/`-relative, or relative to
 * the root checkout.
 */
export const resolveWorktreeDir = (
  value: string | undefined,
  root: string,
  home: string = homedir(),
): string => {
  const dir = value?.trim() || DEFAULT_WORKTREE_DIR;
  if (dir === "~") return home;
  if (dir.startsWith("~/")) return join(home, dir.slice(2));
  return isAbsolute(dir) ? dir : resolve(root, dir);
};
