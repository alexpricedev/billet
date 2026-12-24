---
name: worktrees
description: Creating, listing and removing git worktrees of this repo, each with its own port, dev database, test database and session cookie. Use when starting parallel work in a new worktree, when a worktree's dev server or tests collide with another's, when cleaning up old worktrees, or before running `git worktree add` or `git worktree remove` by hand.
---

# Worktrees

Every worktree shares one `.git`. A plain `git worktree add` plus a copied `.env` would also
share port 3000, the `billet` dev database, the `billet-test` test database, and the session
cookie — and `cleanupTestData` truncates every table, so two test runs on one database fail
each other at random. `scripts/workspace.ts` (`bun run ws`) gives each worktree its own.

## Commands

```bash
bun run ws create <name>              # worktree + branch + .env/.env.test + bun install + databases
bun run ws create <name> --base=<ref> # cut from something other than origin's default branch
bun run ws list                       # every worktree: branch, port, database, running or not
bun run ws remove <name>              # drop its databases, remove the worktree; branch kept
bun run ws remove <name> --force      # same, discarding uncommitted changes and wip snapshots
bun run ws provision                  # re-run in the current worktree (idempotent)
```

Never use `git worktree add` or `git worktree remove` directly in this repo: the first leaves
the new tree on the shared port and databases, the second leaves its databases behind.

## What `create` does

- **Folder:** `WORKTREE_DIR/<slug>`, where `WORKTREE_DIR` is read from the root checkout's
  `.env` (absolute, `~/…`, or relative to the root; default `.worktrees`).
- **Branch:** `BRANCH_PREFIX<slug>` (prefix from the same `.env`, default none). An existing
  branch of that name is checked out rather than recreated. A new one is cut from
  `origin/HEAD` with `--no-track`, so a bare `git push` can't aim at main.
- **Env:** copies `.env` and `.env.test` from the root checkout, then rewrites `PORT`,
  `APP_URL`, `SESSION_COOKIE_NAME` and both `DATABASE_URL`s to `<base>-<slug>` and
  `<base>-<slug>-test`.
- **Port:** 3001–3999, starting from a hash of the slug so the same name gets the same port
  again. It skips every port written in another worktree's `.env` (running or not) and anything
  already listening. Re-provisioning keeps the port the worktree already has.
- Migrations and seed data run on the dev server's first boot.

## Claude Code

`.claude/settings.json` registers `hook-create` and `hook-remove` as the `WorktreeCreate` and
`WorktreeRemove` hooks, so `claude --worktree <name>` and subagents with `isolation: "worktree"`
get the same setup. The hook replaces Claude Code's own `git worktree add`, so
`.worktreeinclude` is not read: `COPIED_FILES` in the script is the list instead.

- `hook-remove` never forces: uncommitted work, or a `bun run wip` snapshot, makes it exit
  non-zero, and the worktree stays.
- Claude Code keeps a subagent's worktree when the subagent finishes and runs no remove hook,
  so its databases stay too. Clean up with `bun run ws list` and `bun run ws remove`.

## Test runs in several worktrees at once

Each worktree's test databases are separate, but they share one Postgres server and its
`max_connections`. `bun run test` sizes its worker count to the connections that are free,
counting what other runs have reserved, so several suites can run at once with no setting. A
`[test] N workers, not M` line means it sized down. Don't set `TEST_WORKERS` to work around
`too many clients`; if it still happens, something is opening a pool outside `testDatabase()`.

## Safety

A name ending in `test`, or in `w` and a number, is refused, and so is one too long for a
Postgres database name: either would share a database with another checkout.

`destroy` drops a database only if its name ends in this worktree's `-<slug>` or
`-<slug>-test` (plus their `-wN` parallel-test children). Run in the root checkout, `provision`
and `destroy` do nothing: its env files are the template.
