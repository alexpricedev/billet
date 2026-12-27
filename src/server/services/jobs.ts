import { runCleanupSweep } from "./cleanup";
import { log } from "./logger";

// The scheduled jobs, in one list. `startJobs` gives each one a cron timer at
// boot and the shutdown drain stops them all, so a job needs no wiring beyond
// its entry here.
//
// A package with work to do on a schedule adds one entry. Its `name` must not
// collide with another entry's: it is how a failure is reported.

export interface ScheduledJob {
  /** Shown in the log when a run fails. Unique across the list. */
  name: string;
  /** A cron expression, read in `timeZone`. */
  schedule: string;
  /** IANA zone the schedule is read in. Defaults to UTC. */
  timeZone?: string;
  /** Also run once when the app starts, without waiting for the schedule. */
  atBoot?: boolean;
  /**
   * The work. Every instance of a multi-instance deployment runs it, so a job
   * that must happen once per run (an email, say) takes a lock of its own.
   */
  run: () => Promise<unknown>;
}

// A minute of the app's own for hourly work, picked at each start. Bun's pool
// opens every connection it is allowed on the first query after an idle spell,
// so apps sharing one Postgres that all wake on the hour can use up its
// `max_connections` between them. Never minute 0, where everything else's
// hourly work already is.
const hourlyMinute = 1 + Math.floor(Math.random() * 59);

export const JOBS: readonly ScheduledJob[] = [
  // Hourly. Nothing reads an expired row — every query filters on
  // `expires_at` — so the sweep is never on a correctness path and the
  // schedule only trades disk and retention window against write load. An
  // hour keeps a spent magic-link hash around for at most that long past its
  // expiry, which is well inside what runbooks/PRIVACY.md asks for, without a
  // DELETE storm on a busy table.
  //
  // At boot too: a deploy that restarts more often than the interval would
  // otherwise never sweep at all. Every instance sweeping is fine and needs no
  // lock: the statements are unconditional DELETEs over rows nothing can
  // still use, so the losers of the race simply delete nothing.
  {
    name: "cleanup sweep",
    schedule: `${hourlyMinute} * * * *`,
    atBoot: true,
    run: runCleanupSweep,
  },
];

// A rejection escaping a cron callback is an unhandled rejection, which Bun
// treats as fatal — a transient database blip during a run would take the
// server down. Report it and try again at the next one.
//
// A run that starts while the job's last one is still going is skipped. Cron
// never overlaps its own fires, but the boot run sits outside it: a slow boot
// run can still be going when the first scheduled fire comes.
export const guarded = (job: ScheduledJob) => {
  let running = false;
  return async (): Promise<void> => {
    if (running) return;
    running = true;
    try {
      await job.run();
    } catch (error) {
      log.error(
        "jobs",
        `${job.name} failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    } finally {
      running = false;
    }
  };
};

/**
 * Start every job, returning one stop handle for them all.
 *
 * Deliberately not awaited by the caller, and nor are the boot runs — boot
 * must not wait on a job, and a failing job must not stop the server serving.
 *
 * Bun.cron over setInterval: its fires never overlap (the next fire is
 * computed only after the callback settles), `guarded` keeps the boot run out
 * of their way too, and the job is untouched by the
 * happy-dom test preload that used to force an `unref` guard. A schedule
 * parses in *local* time by default, so each is pinned to its `timeZone`, UTC
 * unless it says otherwise, and doesn't move when a host's zone does. `unref`
 * so a scheduled run never keeps a draining process alive on its own.
 *
 * A bad cron expression or zone throws here, at boot, rather than the job
 * silently never running.
 */
export const startJobs = (
  jobs: readonly ScheduledJob[] = JOBS,
): (() => void) => {
  const started = jobs.map((job) => {
    const tick = guarded(job);
    const cron = Bun.cron(job.schedule, tick, {
      tz: job.timeZone ?? "UTC",
    }).unref();
    if (job.atBoot) void tick();
    return cron;
  });

  return () => {
    for (const cron of started) cron.stop();
  };
};
