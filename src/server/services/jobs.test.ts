import { afterEach, describe, expect, mock, test } from "bun:test";

// The list's own entries are checked for shape, not run: the cleanup sweep has
// its tests in cleanup.test.ts, and running it here would need a database.
mock.module("./cleanup", () => ({
  runCleanupSweep: async () => {},
}));

import { guarded, JOBS, type ScheduledJob, startJobs } from "./jobs";

/** Let the un-awaited boot runs settle. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

describe("JOBS", () => {
  test("names are unique", () => {
    const names = JOBS.map((job) => job.name);
    expect(new Set(names).size).toBe(names.length);
  });

  test("every schedule and zone parses", () => {
    // startJobs throws on a bad one; this catches it before a deploy does.
    const stop = startJobs(JOBS.map((job) => ({ ...job, atBoot: false })));
    stop();
  });

  test("the cleanup sweep is hourly, and never on the hour", () => {
    const sweep = JOBS.find(({ name }) => name === "cleanup sweep");
    expect(sweep?.schedule).toMatch(/^([1-9]|[1-5]\d) \* \* \* \*$/);
  });
});

describe("startJobs", () => {
  const originalError = console.error;
  afterEach(() => {
    console.error = originalError;
  });

  test("runs the atBoot jobs once at start, and only those", async () => {
    const ran: string[] = [];
    const job = (name: string, atBoot: boolean): ScheduledJob => ({
      name,
      schedule: "0 0 1 1 *",
      atBoot,
      run: async () => {
        ran.push(name);
      },
    });

    const stop = startJobs([job("boot", true), job("scheduled", false)]);
    try {
      await settle();
      expect(ran).toEqual(["boot"]);
    } finally {
      stop();
    }
  });

  test("a failing job is logged with its name, not thrown", async () => {
    const errors: string[] = [];
    console.error = (...args: unknown[]) => errors.push(args.join(" "));

    const stop = startJobs([
      {
        name: "flaky job",
        schedule: "0 0 1 1 *",
        atBoot: true,
        run: async () => {
          throw new Error("database blip");
        },
      },
    ]);
    try {
      await settle();
      expect(errors.join("\n")).toContain("flaky job failed: database blip");
    } finally {
      stop();
    }
  });

  test("a run that starts while the last is still going is skipped", async () => {
    // What a cron fire calls when a slow boot run hasn't finished yet.
    let runs = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tick = guarded({
      name: "slow",
      schedule: "0 0 1 1 *",
      run: async () => {
        runs += 1;
        await gate;
      },
    });

    const first = tick();
    await tick();
    expect(runs).toBe(1);
    release();
    await first;
    await tick();
    expect(runs).toBe(2);
  });

  test("a bad schedule fails at start, not silently later", () => {
    expect(() =>
      startJobs([
        { name: "typo", schedule: "every hour", run: async () => {} },
      ]),
    ).toThrow();
  });
});
