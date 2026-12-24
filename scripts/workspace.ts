#!/usr/bin/env bun

/**
 * Worktrees that each own a port, a dev database and a test database.
 *
 * Every worktree of this repo shares one `.git`, and a copied `.env` would make
 * them share everything else too: one dev database, one test database, port
 * 3000, and one session cookie name. The test database is the dangerous one:
 * `cleanupTestData` truncates every table, so two suites running at once fail
 * in ways neither agent can reproduce.
 *
 *   bun run ws create <name> [--base=<ref>]   worktree + branch + env + databases
 *   bun run ws remove <name|path> [--force]   drop the databases, remove the worktree
 *   bun run ws list                           every worktree, its port and database
 *   bun run ws provision [--name=<name>]      (re)write this worktree's env, create its databases
 *   bun run ws destroy [--name=<name>]        drop this worktree's databases
 *
 * Claude Code runs `hook-create` and `hook-remove` from its WorktreeCreate and
 * WorktreeRemove hooks (`.claude/settings.json`), so `claude --worktree <name>`
 * and subagents with `isolation: "worktree"` get the same setup. A hook replaces
 * Claude Code's own `git worktree add` entirely and reads the worktree path from
 * the last line of stdout — which is why everything else here logs to stderr.
 *
 * Where worktrees go and what their branches are called come from the root
 * checkout's `.env`: `WORKTREE_DIR` (default `.worktrees`) and `BRANCH_PREFIX`
 * (default none). Conductor still works: its setup script runs `provision`, and
 * `CONDUCTOR_PORT` / `CONDUCTOR_ROOT_PATH` win when set.
 */

import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { SQL } from "bun";
import {
  databaseName,
  envValue,
  isWorkerDatabase,
  PORT_MAX,
  PORT_MIN,
  parseWorktreeList,
  pickPort,
  resolveWorktreeDir,
  setEnvValue,
  slugFault,
  slugify,
  type Worktree,
  withDatabase,
} from "./workspace-lib";

const DEV_ENV = ".env";
const TEST_ENV = ".env.test";

/** Copied from the root checkout into every new worktree. Both are gitignored. */
const COPIED_FILES = [DEV_ENV, TEST_ENV];

/** stdout is reserved for what a caller reads: the hook's path, `list`'s table. */
const log = (message: string): void => {
  console.error(message);
};

// ---------------------------------------------------------------------------
// git
// ---------------------------------------------------------------------------

const run = (
  cmd: string[],
  cwd: string,
): { ok: boolean; out: string; err: string } => {
  const proc = Bun.spawnSync(cmd, { cwd, stdout: "pipe", stderr: "pipe" });
  return {
    ok: proc.exitCode === 0,
    out: proc.stdout.toString().trim(),
    err: proc.stderr.toString().trim(),
  };
};

const git = (args: string[], cwd: string): string => {
  const result = run(["git", ...args], cwd);
  if (!result.ok) {
    throw new Error(`git ${args.join(" ")}: ${result.err || result.out}`);
  }
  return result.out;
};

/** The main checkout, whose env files are the template every worktree copies. */
const repoRoot = (cwd: string): string => {
  if (process.env.CONDUCTOR_ROOT_PATH) return process.env.CONDUCTOR_ROOT_PATH;
  return dirname(
    git(["rev-parse", "--path-format=absolute", "--git-common-dir"], cwd),
  );
};

const toplevel = (cwd: string): string =>
  git(["rev-parse", "--show-toplevel"], cwd);

const samePath = (a: string, b: string): boolean => {
  try {
    return realpathSync(a) === realpathSync(b);
  } catch {
    return resolve(a) === resolve(b);
  }
};

const listWorktrees = (root: string): Worktree[] =>
  parseWorktreeList(git(["worktree", "list", "--porcelain"], root)).filter(
    (tree) => !tree.bare,
  );

// ---------------------------------------------------------------------------
// Env files
// ---------------------------------------------------------------------------

const readEnv = async (path: string): Promise<string> => {
  const file = Bun.file(path);
  if (!(await file.exists())) {
    throw new Error(
      `${path} not found — a worktree's env files are copied from the root checkout's`,
    );
  }
  return file.text();
};

const readEnvIfExists = async (path: string): Promise<string | undefined> => {
  const file = Bun.file(path);
  return (await file.exists()) ? file.text() : undefined;
};

const envPort = (text: string | undefined): number | undefined => {
  const value = text && envValue(text, "PORT");
  const port = value ? Number.parseInt(value, 10) : Number.NaN;
  return Number.isSafeInteger(port) ? port : undefined;
};

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

/** Free means nothing is listening on any interface, which is what `Bun.serve` binds. */
const isPortFree = (port: number): boolean => {
  try {
    const listener = Bun.listen({
      hostname: "0.0.0.0",
      port,
      socket: { data() {} },
    });
    listener.stop(true);
    return true;
  } catch {
    return false;
  }
};

/** Every port written in another worktree's `.env`, the root's 3000 included. */
const claimedPorts = async (
  root: string,
  self: string,
): Promise<Set<number>> => {
  const claimed = new Set<number>();
  for (const tree of listWorktrees(root)) {
    if (samePath(tree.path, self)) continue;
    const port = envPort(await readEnvIfExists(join(tree.path, DEV_ENV)));
    if (port !== undefined) claimed.add(port);
  }
  return claimed;
};

/**
 * Keep the port this worktree already has, so re-running `provision` never
 * moves a server someone has a tab open on. Otherwise pick a new one.
 */
const choosePort = async (
  root: string,
  dir: string,
  slug: string,
  current: string,
): Promise<number> => {
  const fromConductor = Number.parseInt(process.env.CONDUCTOR_PORT ?? "", 10);
  if (Number.isSafeInteger(fromConductor)) return fromConductor;

  const claimed = await claimedPorts(root, dir);
  const existing = envPort(current);
  if (
    existing !== undefined &&
    existing >= PORT_MIN &&
    existing <= PORT_MAX &&
    !claimed.has(existing)
  ) {
    return existing;
  }
  return pickPort(slug, claimed, isPortFree);
};

// ---------------------------------------------------------------------------
// Postgres
// ---------------------------------------------------------------------------

/** `CREATE DATABASE` takes no parameters, so the name is quoted rather than bound. */
const quoteIdent = (name: string): string => `"${name.replace(/"/g, '""')}"`;

/** A connection to the maintenance database on the same server. */
const maintenance = (connectionString: string): SQL =>
  new SQL(withDatabase(connectionString, "postgres"), { max: 1 });

const createDatabase = async (admin: SQL, name: string): Promise<void> => {
  const existing =
    await admin`SELECT 1 FROM pg_database WHERE datname = ${name}`;
  if (existing.length > 0) {
    log(`  ${name} — already exists`);
    return;
  }
  await admin.unsafe(`CREATE DATABASE ${quoteIdent(name)}`);
  log(`  ${name} — created`);
};

const dropDatabase = async (admin: SQL, name: string): Promise<void> => {
  // FORCE terminates whatever is still connected. A dev server left running in
  // a removed worktree would otherwise hold the drop open indefinitely.
  await admin.unsafe(
    `DROP DATABASE IF EXISTS ${quoteIdent(name)} WITH (FORCE)`,
  );
  log(`  ${name} — dropped`);
};

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

type Workspace = { root: string; dir: string; name: string; slug: string };

/**
 * The worktree at `cwd`, or undefined for the root checkout: its env files are
 * the template, and rewriting them would hand every later worktree this one's
 * port and databases. A Conductor cloud workspace is a single checkout and lands
 * here too, which is right — there is nothing to collide with.
 */
const workspaceAt = (cwd: string, name?: string): Workspace | undefined => {
  const root = repoRoot(cwd);
  const dir = toplevel(cwd);
  if (samePath(dir, root)) return undefined;

  const chosen =
    name ??
    process.env.WORKSPACE_NAME ??
    process.env.CONDUCTOR_WORKSPACE_NAME ??
    basename(dir);
  const slug = slugify(chosen);
  if (!slug) {
    throw new Error(`workspace name "${chosen}" has no usable characters`);
  }
  return { root, dir, name: chosen, slug };
};

const assertSlug = (base: string, slug: string, name: string): void => {
  const fault = slugFault(base, slug);
  if (fault) throw new Error(`can't use the worktree name "${name}": ${fault}`);
};

// ---------------------------------------------------------------------------
// provision
// ---------------------------------------------------------------------------

async function provision(cwd: string, name?: string): Promise<void> {
  const workspace = workspaceAt(cwd, name);
  if (!workspace) {
    log(
      "workspace: this is the root checkout — its env files are the template, leaving them alone.",
    );
    return;
  }
  const { root, dir, slug } = workspace;

  // The root checkout's env files are the template. Deriving the base name from
  // *this* worktree's files instead would compound the suffix on a re-run.
  const rootDev = await readEnv(join(root, DEV_ENV));
  const rootTest = await readEnv(join(root, TEST_ENV));
  const rootDevUrl = envValue(rootDev, "DATABASE_URL");
  const rootTestUrl = envValue(rootTest, "DATABASE_URL");
  if (!(rootDevUrl && rootTestUrl)) {
    throw new Error(
      `DATABASE_URL is missing from ${root}/${DEV_ENV} or ${root}/${TEST_ENV}`,
    );
  }

  const base = databaseName(rootDevUrl);
  assertSlug(base, slug, workspace.name);
  const devDb = `${base}-${slug}`;
  const testDb = `${base}-${slug}-test`;

  let dev = await readEnv(join(dir, DEV_ENV));
  const port = String(await choosePort(root, dir, slug, dev));
  dev = setEnvValue(dev, "DATABASE_URL", withDatabase(rootDevUrl, devDb));
  dev = setEnvValue(dev, "PORT", port);
  dev = setEnvValue(dev, "APP_URL", `http://localhost:${port}`);
  // Cookies are not scoped by port, so two worktrees on localhost overwrite
  // each other's session unless the name differs.
  dev = setEnvValue(
    dev,
    "SESSION_COOKIE_NAME",
    `${base}_${slug}_session`.replace(/-/g, "_"),
  );
  await Bun.write(join(dir, DEV_ENV), dev);

  // DATABASE_URL is the only key .env.test carries, and the only one a
  // worktree changes: the rest of the suite's environment is pinned by
  // src/server/test-utils/test-env.ts. A worktree port must never reach the
  // tests — they hardcode `http://localhost:3000` in request URLs and
  // csrf.test.ts builds its Origin from APP_URL — and the pin is what
  // guarantees that whatever ends up in this file.
  let test = await readEnv(join(dir, TEST_ENV));
  test = setEnvValue(test, "DATABASE_URL", withDatabase(rootTestUrl, testDb));
  await Bun.write(join(dir, TEST_ENV), test);

  log(`workspace: provisioning "${workspace.name}" (slug ${slug})`);
  const admin = maintenance(rootDevUrl);
  try {
    await createDatabase(admin, devDb);
    await createDatabase(admin, testDb);
  } finally {
    await admin.end();
  }

  log(`  port ${port} — dev server, APP_URL http://localhost:${port}`);
  log("  migrations and seed data are applied on first boot by main.ts");
}

// ---------------------------------------------------------------------------
// destroy
// ---------------------------------------------------------------------------

/**
 * Work out which databases are this worktree's, returning the step that drops
 * them. Two steps because the names are in the worktree's env files, which
 * `remove` deletes before it drops anything.
 */
async function planDestroy(
  cwd: string,
  name?: string,
): Promise<() => Promise<void>> {
  const nothing = async (): Promise<void> => {};
  const workspace = workspaceAt(cwd, name);
  if (!workspace) {
    log(
      "workspace: this is the root checkout — its databases are never dropped from here.",
    );
    return nothing;
  }
  const { dir, slug } = workspace;

  const devUrl = envValue(await readEnv(join(dir, DEV_ENV)), "DATABASE_URL");
  const testUrl = envValue(await readEnv(join(dir, TEST_ENV)), "DATABASE_URL");
  if (!(devUrl && testUrl)) {
    throw new Error(
      `DATABASE_URL is missing from ${dir}/${DEV_ENV} or ${TEST_ENV}`,
    );
  }

  // The guard, and the reason this is safe to wire into a removal hook: a name
  // is only dropped if it carries this worktree's slug. A worktree that was
  // never provisioned still points at the shared `billet` / `billet-test`, and
  // those fail the check rather than being dropped out from under every other
  // agent on the machine.
  const targets = [
    { name: databaseName(devUrl), expected: `-${slug}` },
    { name: databaseName(testUrl), expected: `-${slug}-test` },
  ];
  const owned = targets.filter(({ name, expected }) => {
    if (name.endsWith(expected)) return true;
    log(
      `workspace: refusing to drop "${name}" — not owned by ${workspace.name}`,
    );
    return false;
  });
  if (owned.length === 0) return nothing;

  return () =>
    dropOwned(
      workspace.name,
      devUrl,
      owned.map((target) => target.name),
    );
}

async function dropOwned(
  workspace: string,
  devUrl: string,
  owned: string[],
): Promise<void> {
  log(`workspace: tearing down "${workspace}"`);
  const admin = maintenance(devUrl);
  try {
    // The parallel test runner gives each worker its own database — the base
    // name plus `-w2`, `-w3`, … (see src/server/test-utils/worker-database.ts).
    // How many exist depends on the core count of whatever machine last ran the
    // suite, so ask Postgres rather than guessing. These are only ever children
    // of a name that already passed the ownership guard above, so they inherit
    // it: nothing is dropped here that wasn't already this worktree's to drop.
    const names: string[] = [];
    for (const name of owned) {
      names.push(name);
      const workers =
        await admin`SELECT datname FROM pg_database WHERE datname LIKE ${`${name}-w%`}`;
      // LIKE is only the first cut: it also matches the databases of a worktree
      // called `<this one>-widget`.
      for (const { datname } of workers as { datname: string }[])
        if (isWorkerDatabase(datname, name)) names.push(datname);
    }
    for (const name of names) await dropDatabase(admin, name);
  } catch (error) {
    // After `remove` the env files that named these are gone, so say which.
    throw new Error(
      `couldn't drop every database of "${workspace}" — drop what is left of ${owned.join(", ")} and their -wN children by hand: ${error instanceof Error ? error.message : String(error)}`,
    );
  } finally {
    await admin.end();
  }
}

const destroy = async (cwd: string, name?: string): Promise<void> =>
  (await planDestroy(cwd, name))();

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

const defaultBase = (root: string): string => {
  run(["git", "fetch", "--quiet", "origin"], root);
  const originHead = run(
    ["git", "rev-parse", "--abbrev-ref", "origin/HEAD"],
    root,
  );
  return originHead.ok && originHead.out ? originHead.out : "HEAD";
};

/** Returns the new worktree's path. */
async function create(
  cwd: string,
  name: string,
  base?: string,
): Promise<string> {
  const slug = slugify(name);
  const root = repoRoot(cwd);
  const rootDev = await readEnv(join(root, DEV_ENV));
  assertSlug(
    databaseName(envValue(rootDev, "DATABASE_URL") ?? "postgres:///"),
    slug,
    name,
  );
  const dir = join(
    resolveWorktreeDir(envValue(rootDev, "WORKTREE_DIR"), root),
    slug,
  );
  const branch = `${envValue(rootDev, "BRANCH_PREFIX")?.trim() ?? ""}${slug}`;

  if (listWorktrees(root).some((tree) => samePath(tree.path, dir))) {
    log(`workspace: ${dir} is already a worktree — re-provisioning it`);
  } else {
    if (existsSync(dir)) {
      throw new Error(`${dir} exists and is not a worktree of this repo`);
    }
    const branchExists = run(
      ["git", "show-ref", "--verify", "--quiet", `refs/heads/${branch}`],
      root,
    ).ok;
    // --no-track: a branch cut from origin/main would otherwise track it, and a
    // bare `git push` from the worktree would aim at main.
    const args = branchExists
      ? ["worktree", "add", dir, branch]
      : [
          "worktree",
          "add",
          "--no-track",
          "-b",
          branch,
          dir,
          base ?? defaultBase(root),
        ];
    log(git(args, root) || `workspace: worktree ${dir} on ${branch}`);
  }

  for (const file of COPIED_FILES) {
    const target = join(dir, file);
    if (!existsSync(target))
      await Bun.write(target, Bun.file(join(root, file)));
  }

  log("workspace: bun install");
  const install = run(["bun", "install"], dir);
  if (!install.ok)
    throw new Error(`bun install failed: ${install.err || install.out}`);

  await provision(dir, slug);
  log(`workspace: ready — cd ${dir}`);
  return dir;
}

// ---------------------------------------------------------------------------
// remove
// ---------------------------------------------------------------------------

const findWorktree = (root: string, target: string): Worktree => {
  const trees = listWorktrees(root).filter(
    (tree) => !samePath(tree.path, root),
  );
  const byPath = trees.find((tree) => samePath(tree.path, resolve(target)));
  if (byPath) return byPath;
  const slug = slugify(target);
  const byName = trees.filter((tree) => basename(tree.path) === slug);
  if (byName.length === 1 && byName[0]) return byName[0];
  if (byName.length > 1) {
    throw new Error(
      `"${target}" matches ${byName.length} worktrees — pass the path:\n${byName.map((t) => `  ${t.path}`).join("\n")}`,
    );
  }
  throw new Error(`no worktree named "${target}" (see bun run ws list)`);
};

/**
 * Only work that exists nowhere else blocks removal. The branch is kept, so
 * commits on it survive; uncommitted changes, `bun run wip` snapshots (their
 * ref is the worktree's own and goes with it), and commits on a detached HEAD
 * that no branch or remote reaches, do not.
 */
const unsavedWork = (tree: Worktree): string | undefined => {
  const status = git(["status", "--porcelain"], tree.path);
  if (status) return `uncommitted changes:\n${status}`;
  // The ref decides, not its reflog: git expires reflog entries, and the newest
  // snapshot outlives them.
  const wip = run(
    ["git", "rev-parse", "--verify", "--short", "refs/worktree/wip"],
    tree.path,
  );
  if (wip.ok) {
    const history = run(
      ["git", "reflog", "refs/worktree/wip", "--format=%h  %gs"],
      tree.path,
    );
    return `bun run wip snapshots:\n${history.out || wip.out}`;
  }
  if (!tree.branch) {
    const orphaned = git(
      ["rev-list", "--oneline", "HEAD", "--not", "--branches", "--remotes"],
      tree.path,
    );
    if (orphaned)
      return `commits on a detached HEAD that no branch holds:\n${orphaned}`;
  }
  return undefined;
};

async function remove(
  cwd: string,
  target: string,
  force: boolean,
): Promise<void> {
  const root = repoRoot(cwd);
  const tree = findWorktree(root, target);

  if (!force) {
    const unsaved = unsavedWork(tree);
    if (unsaved) {
      throw new Error(
        `refusing to remove ${tree.path} — ${unsaved}\nCommit it (restore a snapshot first), or pass --force to discard it.`,
      );
    }
  }

  // Named from the folder, not the caller's environment: a WORKSPACE_NAME or
  // CONDUCTOR_WORKSPACE_NAME set in this shell belongs to some other worktree.
  const drop = await planDestroy(tree.path, basename(tree.path));
  // Git first: it can still refuse (a locked worktree), and one that stays
  // needs its databases.
  git(["worktree", "remove", ...(force ? ["--force"] : []), tree.path], root);
  log(`workspace: removed ${tree.path}`);
  await drop();
  if (tree.branch)
    log(
      `  branch ${tree.branch} kept — delete it with git branch -D when you're done with it`,
    );
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

async function list(cwd: string): Promise<void> {
  const root = repoRoot(cwd);
  const rows = [["NAME", "BRANCH", "PORT", "DATABASE", "SERVER", "PATH"]];
  for (const tree of listWorktrees(root)) {
    const env = await readEnvIfExists(join(tree.path, DEV_ENV));
    const port = envPort(env);
    const url = env && envValue(env, "DATABASE_URL");
    let db = "-";
    try {
      if (url) db = databaseName(url);
    } catch {}
    rows.push([
      samePath(tree.path, root) ? "(root)" : basename(tree.path),
      tree.branch ?? "(detached)",
      port === undefined ? "-" : String(port),
      db,
      port === undefined ? "-" : isPortFree(port) ? "stopped" : "running",
      tree.path,
    ]);
  }
  const widths =
    rows[0]?.map((_, i) =>
      Math.max(...rows.map((row) => row[i]?.length ?? 0)),
    ) ?? [];
  for (const row of rows) {
    console.log(
      row
        .map((cell, i) => cell.padEnd(widths[i] ?? 0))
        .join("  ")
        .trimEnd(),
    );
  }
}

// ---------------------------------------------------------------------------
// Claude Code hooks
// ---------------------------------------------------------------------------

type HookInput = { name?: string; worktree_path?: string; cwd?: string };

const readHookInput = async (): Promise<HookInput> =>
  JSON.parse(await Bun.stdin.text()) as HookInput;

async function hookCreate(): Promise<void> {
  const input = await readHookInput();
  if (!input.name) throw new Error("WorktreeCreate hook input has no name");
  const dir = await create(input.cwd ?? process.cwd(), input.name);
  // The last line of stdout is the path Claude Code opens.
  console.log(dir);
}

async function hookRemove(): Promise<void> {
  const input = await readHookInput();
  if (!input.worktree_path)
    throw new Error("WorktreeRemove hook input has no worktree_path");
  // Never forced: a non-zero exit leaves the worktree on disk, which is the
  // right outcome for uncommitted work. `bun run ws remove --force` is the
  // deliberate way to discard it.
  await remove(input.cwd ?? process.cwd(), input.worktree_path, false);
}

// ---------------------------------------------------------------------------

const USAGE = `Usage: bun run ws <command>

  create <name> [--base=<ref>]   new worktree + branch, its own port and databases
  remove <name|path> [--force]   drop its databases, remove the worktree (branch kept)
  list                           every worktree with its port, database and server state
  provision [--name=<name>]      (re)write this worktree's env and create its databases
  destroy [--name=<name>]        drop this worktree's databases`;

const [command, ...rest] = process.argv.slice(2);
const flag = (key: string): string | undefined =>
  rest.find((arg) => arg.startsWith(`--${key}=`))?.slice(key.length + 3);
const positional = rest.find((arg) => !arg.startsWith("--"));
const cwd = process.cwd();

try {
  switch (command) {
    case "create":
      if (!positional) throw new Error("create needs a name");
      await create(cwd, positional, flag("base"));
      break;
    case "remove":
      if (!positional) throw new Error("remove needs a name or path");
      await remove(cwd, positional, rest.includes("--force"));
      break;
    case "list":
      await list(cwd);
      break;
    case "provision":
      await provision(cwd, flag("name"));
      break;
    case "destroy":
      await destroy(cwd, flag("name"));
      break;
    case "hook-create":
      await hookCreate();
      break;
    case "hook-remove":
      await hookRemove();
      break;
    default:
      log(USAGE);
      process.exit(command ? 1 : 0);
  }
} catch (error) {
  log(`workspace: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
