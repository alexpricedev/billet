# CI & merge protection Runbook

Billet runs lint, type-check, build, the full test suite, and the browser smoke
tests on every pull request via GitHub Actions
([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)),
plus a dependency audit on its own schedule
([`.github/workflows/audit.yml`](../.github/workflows/audit.yml)).
But **CI results only gate merges if you make the checks _required_** — that's a
per-repository GitHub setting that a fork or new clone does **not** inherit.
Until you set it, a PR is mergeable the moment it opens, and any auto-merge
(GitHub's native one _or_ Conductor's Automerge button) will merge it regardless
of whether the tests passed.

This runbook covers the pipeline and how to lock merges behind green CI.

## 1. What runs on every PR

Four jobs. `Lint & Typecheck`, `Build` and `Tests` are chained so a failure
short-circuits the rest; `Browser smoke` hangs off `Build` beside `Tests`, so it
runs in parallel with the unit suite. Pushing again to a pull request cancels the
run for the commit before. A merge to `main` runs the same four jobs only when it
has to (§1d):

| Check (job name) | Command | Depends on |
|---|---|---|
| `Lint & Typecheck` | `bun run check` | — |
| `Build` | `bun run build` | `Lint & Typecheck` |
| `Tests` | `bun run test` against a Postgres service | `Build` |
| `Browser smoke` | `bun run test:browser` against a Postgres service and an installed Chrome | `Build` |

The job **names** above are exactly the check "contexts" GitHub sees — you'll
reference them by name in §2.

**Every job pins Bun** via `bun-version-file: .bun-version`. Without it
`oven-sh/setup-bun` installs the latest release, which means the toolchain under
CI changes on Bun's release schedule rather than on a commit — and this app is
built on `Bun.SQL`, `Bun.password`, and Bun's CSS bundler, so a build can go red
with nothing in the diff to explain it. `.bun-version` and the `engines.bun`
floor in `package.json` are the same number; bump both together, in a commit
whose CI run is the evidence the new version works.

Nothing on Dependabot's side touches either file, so
[`.github/workflows/bun-version.yml`](../.github/workflows/bun-version.yml)
does: weekly, it compares `.bun-version` with Bun's latest release and, once
that release is three days old (the same cooldown `bunfig.toml` applies to
packages), opens a PR bumping both. A PR opened with the job token does not
trigger `pull_request` workflows, so the same run dispatches `ci.yml` on the
branch — which is why `ci.yml` carries a `workflow_dispatch` trigger. Review it
like any other dependency PR: green CI, then merge.

That PR is opened with the job token, which GitHub refuses to let create pull
requests unless **Settings → Actions → General → Workflow permissions → "Allow
GitHub Actions to create and approve pull requests"** is on. It is off on a new
repository, and the workflow then fails at `gh pr create` after pushing its
branch, leaving an orphan `bun/<version>` branch behind. Turn the setting on:

```bash
gh api -X PUT repos/{owner}/{repo}/actions/permissions/workflow --input - <<'JSON'
{ "default_workflow_permissions": "read", "can_approve_pull_request_reviews": true }
JSON
```

The next scheduled run reuses (force-pushes) that orphan branch, so it needs no
manual cleanup.

> **The `Tests` job env is deliberately generic** — `APP_NAME: CI Test`, with
> `POSTGRES_DB` / `DATABASE_URL` on `ci-test` — so a fork inherits nothing it has
> to rename. Tests read `APP_NAME` from the environment rather than asserting a
> literal, so changing it is safe if you'd rather see your own name in CI output.

The `Tests` job is tuned in two ways a fork should keep:

- **The Postgres cluster runs in RAM** (`PGDATA: /dev/shm/pgdata`, plus
  `--shm-size=1g` so the container has room for it). `cleanupTestData` truncates
  between tests, and on a runner's disk each truncate waits on an fsync — a
  runner was ~13× slower than a laptop before this. Test data is disposable, so
  the durability those fsyncs bought was worth nothing.
- **`TEST_TIMEOUT_MS: "1800000"`** raises the whole-run cap in
  `src/server/test-utils/run-tests.ts` from its 10-minute default. That cap exists
  to catch a run that has stopped making progress, not to enforce a speed: a runner
  is slower than a laptop even with the database in RAM, and a run killed at the
  wire counts every test in it as lost — which reads as a broken test rather than
  the timing accident it is. Per-test timeouts are Bun's own `--timeout`.

## 1a. The browser smoke tests

`Browser smoke` runs `bun run test:browser` — i.e. `scripts/browser-smoke.test.ts`
— which is deliberately **not** part of `bun run test`: that suite globs `src`
only, and these journeys drive `Bun.WebView`, an experimental API whose engine
differs by platform. A separate job means a real-browser failure shows up as its
own red check rather than reading as a broken unit test, and it runs beside
`Tests` instead of lengthening the chained path.

On Linux `Bun.WebView` drives an installed Chrome over the Chrome DevTools
Protocol (macOS uses the system WebKit, which is why the same file passes locally
on a Mac without one). The job:

- installs Chrome with `browser-actions/setup-chrome` and pins the **stable**
  channel — older releases of that action default to a Chromium nightly snapshot,
  free to break between runs — and points `BUN_CHROME_PATH` at exactly that
  binary, so which browser runs doesn't depend on a `$PATH` search or on what the
  runner image happens to ship;
- gives it the **same Postgres service as `Tests`** — the smoke test boots its own
  server on a scratch port, which runs migrations and the seed, then exercises the
  app through a real page;
- runs `test:browser` alone, which builds the bundles first; the `Build` job's
  output is not reused.

The smoke test launches that Chrome with `--no-sandbox --disable-dev-shm-usage`
(off macOS only). The browser the job installs is not the distro package: its
sandbox helper isn't root-owned, Ubuntu restricts unprivileged user namespaces,
and the runner's `/dev/shm` is small — without the flags it exits before the first
page with `Chrome process closed the pipe`. Skipping the sandbox is fine for a
browser that only ever loads this app on localhost, and passing `argv` also forces
spawn mode, so CI never connects to a Chrome another process left running.

It is a normal required check. If it ever proves flaky, make the *job*
non-blocking — drop `"Browser smoke"` from the required contexts in §2 — rather
than deleting it: the coverage is the point, and an ignored check is still a
signal.

## 1b. The dependency audit

`bun audit` checks the installed tree against the npm advisory database.
It lives in **its own workflow** rather than as a fourth job in `ci.yml`, because
`bun install --frozen-lockfile` installs the same tree every run — what changes
between runs is the advisory database, not this repository. That needs a clock,
not a commit:

| Trigger | Why |
|---|---|
| `pull_request` that changes `package.json` or `bun.lock` | A PR that adds or bumps a dependency is checked before it lands. Any other PR would audit the tree `main` already has |
| `schedule` (Mondays 07:00 UTC) | A new advisory against an *existing* pin shouldn't wait for someone to open a PR |
| `workflow_dispatch` | Run it on demand after a security bulletin |

It runs `bun run audit`, i.e. `bun audit --audit-level=high`. **The threshold is
deliberate**: a low or moderate advisory in a transitive devDependency is worth
knowing about but not worth blocking an unrelated PR over, and a check that goes
red for reasons nobody can act on is a check people learn to ignore. Run plain
`bun audit` locally to see everything, including what sits below the line.

When it does fail, run `bun audit fix` — it resolves every advisory that a
compatible bump inside the existing ranges can fix, and reports the ones it
can't. If the advisory survives that, it's against a transitive dependency
whose direct parent hasn't shipped an update (say `resend` → `svix` → `uuid`);
either wait for the parent or decide the exposure is acceptable and record why.

Dependabot ([`.github/dependabot.yml`](../.github/dependabot.yml)) opens the
routine bumps — one grouped PR a week for dependencies, one for pinned Action
versions — so the audit is the backstop, not the mechanism.

Before merging a Dependabot PR (or any bump you didn't author), `bun pm diff
<pkg>@<old> <pkg>@<new>` prints what actually changed between the two published
tarballs — and flags the changes that matter for supply chain: new install
scripts, and new imports of `child_process`, `fs`, `net` or `vm`. A patch bump
that suddenly gains a postinstall script is exactly the thing a version diff on
GitHub won't show you, because npm tarballs don't have to match the repo.

Two more one-liners with no workflow behind them, by design:

- `bun pm licenses --prod --json` lists every production dependency's licence.
  Run it before a release or when legal asks; with four production dependencies
  it isn't worth a CI job.
- `bun dedupe --check` reports when the lockfile holds multiple versions of the
  same package that could collapse into one. Advisory, not gating — duplicate
  versions are a size and consistency smell, not a failure.

## 1c. One Bun version, in CI and in production

`.bun-version` decides the Bun that CI tests, and the weekly workflow raises it.
Production has to follow the same file. A second copy of the number goes stale
silently: CI passes on the new version while the server runs the old one.

Billet ships no Dockerfile. If you add one, take the version as a build argument
and stop the build when it's the wrong one:

```dockerfile
ARG BUN_VERSION
FROM oven/bun:${BUN_VERSION} AS build
WORKDIR /app
COPY . .
RUN [ "$(bun --version)" = "$(cat .bun-version)" ] || { echo "Image has Bun $(bun --version), .bun-version says $(cat .bun-version)" >&2; exit 1; }
```

Then pass the file's contents in wherever the image is built:

- **By hand or in a script:** `docker build --build-arg BUN_VERSION="$(cat .bun-version)" .`
- **Kamal:** `config/deploy.yml` is an ERB template, so it can read the file:

  ```yaml
  builder:
    args:
      BUN_VERSION: <%= File.read(".bun-version").strip %>
  ```

Keep `.bun-version` out of `.dockerignore`, or the check has nothing to read. A
host that installs Bun itself has its own setting for the version: check that it
reads `.bun-version`, and set it by hand if it doesn't.

List `.worktrees` in `.dockerignore`, and your `WORKTREE_DIR` if it is another folder
inside the repo. Each worktree is a full checkout with its own `.env` and `.env.test`,
`COPY . .` takes them all, and a `.env` line matches only the one at the root.

## 1d. What runs on a merge

Squash-merging a pull request that was up to date with `main` lands exactly the
files CI has just tested. So on a push, `ci.yml` starts with one short job,
`Already passed`, and skips the other four when all of this is true:

1. The commit came from a merged pull request.
2. That pull request already contained everything on `main`.
3. The merged files are identical to the pull request's last commit.
4. CI's newest run on that commit passed, ignoring cancelled ones, and it ran in
   this repository rather than in someone's fork.

Anything else runs the full CI: a direct push, a tag, a pull request that was
behind `main`, or a lookup that failed. The job's log says which it was. To run
everything regardless, start `CI` by hand from the Actions tab.

**Keep this job rather than dropping CI on `main`.** A pull request that was
behind `main` can pass on its own and still break once merged. With
`strict: false` (§2), or on a private repository whose plan has no branch
protection, this is what catches it.

### Calling it from a deploy workflow

If merging to `main` deploys, have the deploy call `ci.yml` and wait for it:

```yaml
jobs:
  ci:
    uses: ./.github/workflows/ci.yml
    permissions:
      actions: read
      contents: read
      pull-requests: read

  deploy:
    needs: ci
    if: ${{ !cancelled() && needs.ci.result == 'success' }}
```

- **The `permissions` block is required.** A called workflow can't have more
  access than its caller gives it, and a new repository's default token can't read
  Actions or pull requests. Without the block GitHub refuses to start the deploy
  workflow at all.
- **Remove `push` from `ci.yml`'s own triggers**, or every merge runs CI twice.
- **Keep the `if` on `deploy`.** With `needs: ci` alone, GitHub can skip a job
  because one further up the chain was skipped, even though `ci` itself passed
  ([actions/runner#2205](https://github.com/actions/runner/issues/2205)). The
  merge would then go undeployed with nothing red to show for it.

## 2. Require the checks before merge

By default GitHub treats check results as **advisory** — informational, not
blocking. Auto-merge tools (Conductor included) merge by calling GitHub's merge
API with your credentials, and **GitHub only rejects a merge when the target
branch has required status checks**. So the fix is server-side and tool-agnostic:
require the checks on your default branch, and _every_ merge path is gated by
them.

This also closes a race worth knowing about: because the jobs are chained, when a
PR first opens only `Lint & Typecheck` exists as a check — `Build`, `Tests` and
`Browser smoke` haven't registered yet. An auto-merge that acts on "the checks I
can see are green" could merge after lint and before the suite ever runs.
Requiring all four names means GitHub holds the merge until each required context
reports success.

Apply the rule (the `{owner}`/`{repo}` placeholders resolve from the current
clone, so this is copy-paste safe in any fork):

```bash
gh api -X PUT repos/{owner}/{repo}/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": { "strict": false, "contexts": ["Lint & Typecheck", "Build", "Tests", "Browser smoke"] },
  "enforce_admins": true,
  "required_pull_request_reviews": null,
  "restrictions": null
}
JSON
```

- **`enforce_admins: true`** — the required checks apply to _everyone_, including
  repo admins and the token an auto-merge acts under. This is the part that
  actually stops a premature merge. Trade-off: you can't hand-override a red
  build without lifting it first (see §5).
- **`strict: false`** — merge as soon as checks are green. Set `true` to also
  require the branch be up to date with `main` first (safer, but forces a
  rebase/re-run whenever `main` moves).
- **No required reviews** — this gates on CI only; it doesn't add an approval
  requirement.

## 3. Enable auto-merge (optional)

Once §2 is in place, GitHub's native **auto-merge** becomes safe: you arm a PR
up front and GitHub merges it the moment every required check goes green,
without you babysitting the build. Like branch protection, it's a **repo
setting a fork does not inherit** — new clones ship with it off.

It's a two-layer feature:

**Layer 1 — allow it on the repo** (Settings → General → Pull Requests →
"Allow auto-merge"), or via API:

```bash
gh api -X PATCH repos/{owner}/{repo} -F allow_auto_merge=true
```

**Layer 2 — arm it on a PR.** This is what invokes the `enablePullRequestAutoMerge`
GraphQL mutation under the hood:

```bash
gh pr merge <number> --auto --squash   # --squash: the repo allows squash + rebase, not merge commits
```

The PR then reports `mergeStateStatus: BLOCKED` until the required contexts
report success, at which point GitHub merges it automatically. With
`delete_branch_on_merge` already enabled, the branch is cleaned up on merge too.

- **Auto-merge without §2 is pointless — and risky.** If no checks are required,
  there's nothing to wait on: GitHub either merges immediately or rejects the
  `--auto` request. The required-checks gate is what makes "merge when green"
  mean anything.
- **Disable the capability** with `-F allow_auto_merge=false`; **cancel** a single
  armed PR with `gh pr merge <number> --disable-auto`.

## 4. Verify

A PR whose required checks haven't all passed reports `BLOCKED`:

```bash
gh pr view <number> --json mergeable,mergeStateStatus
# mergeStateStatus: "BLOCKED"  → held on required checks (auto-merge can't complete)
# mergeStateStatus: "CLEAN"    → all required checks green, mergeable
```

`mergeable: MERGEABLE` only means "no merge conflicts" — it's `mergeStateStatus`
that reflects the check gate.

## 5. Adjust or remove

```bash
# Let admins hand-override a red build (turn enforce-admins off):
gh api -X DELETE repos/{owner}/{repo}/branches/main/protection/enforce_admins

# Re-enable it:
gh api -X POST repos/{owner}/{repo}/branches/main/protection/enforce_admins

# Remove all protection:
gh api -X DELETE repos/{owner}/{repo}/branches/main/protection
```

## 6. Gotchas

- **Branch protection is a GitHub repo setting, not code.** It lives on the
  remote, not in this repository, so it is not copied when someone forks or
  re-clones. Each repo that wants gated merges must run §2 once.
- **Contexts must match job names exactly.** If you rename a job in `ci.yml`
  (e.g. `Tests` → `Test suite`), update the required `contexts` to match — a
  required check that never reports keeps every PR blocked forever.
- **New checks aren't auto-required.** Adding a job to `ci.yml` doesn't make it
  blocking; add its name to `contexts` if it should gate merges.
- **`Dependency audit` is not in the §2 contexts list.** That's a choice, not an
  oversight: it runs on a schedule as well as on PRs, and a required check that
  can start failing because of something outside the PR will block every open
  branch at once. If you'd rather no PR merge while a high-severity advisory is
  outstanding, first remove `paths` from `audit.yml`'s `pull_request` trigger, then
  add `"Dependency audit"` to `contexts`. With `paths` in place the check never
  reports on most PRs, and a required check that never reports blocks them forever.
