import { afterEach, describe, expect, mock, test } from "bun:test";

// The list's own entries are checked for shape, not run: the cleanup sweep has
// its tests in cleanup.test.ts, and running it here would need a database.
mock.module("./cleanup", () => ({
  runCleanupSweep: async () => {},
}));

import { JOBS, type ScheduledJob, startJobs } from "./jobs";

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

  test("a bad schedule fails at start, not silently later", () => {
    expect(() =>
      startJobs([
        { name: "typo", schedule: "every hour", run: async () => {} },
      ]),
    ).toThrow();
  });
});
