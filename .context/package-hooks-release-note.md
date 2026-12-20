# Release note (for the release PR): scheduled jobs and a plain email send

Added

- `JOBS` in `src/server/services/jobs.ts`: every scheduled job, in one list. `startJobs()` gives
  each a `Bun.cron` timer (UTC unless the entry names a `timeZone`), runs the `atBoot` ones once at
  start, skips a run while the same job's last one is still going, logs a failing run by the job's name instead of crashing, and returns one stop handle that
  the shutdown drain calls. A package with work to do on a schedule adds one entry, as with
  `BUNDLES`. The hourly cleanup sweep is its first entry, unchanged in what it does and when.
- `EmailService.send({ to, subject, html, text, headers? })`: sends an email a fork or package
  wrote, from the same From and Reply-To as the auth emails. The subject and header values are forced onto one line;
  the HTML is the caller's to escape. runbooks/EMAIL.md §7.

Breaking changes

- `startCleanupSweep()` is gone; `main.ts` calls `startJobs()` instead. A fork that added its own
  timer next to the sweep should move it to an entry in `JOBS`.
- `registerShutdown`'s `stopSweep` option is now `stopJobs`. A fork that edited the
  `registerShutdown(...)` call in `main.ts` renames the key.
