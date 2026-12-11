import { describe, expect, test } from "bun:test";
import {
  type Budget,
  CONNECTIONS_PER_WORKER,
  HEADROOM,
  reservedWorkers,
  workersFor,
} from "./worker-budget";

const budget = (overrides: Partial<Budget> = {}): Budget => ({
  cores: 10,
  maxConnections: 100,
  reservedSlots: 3,
  inUse: 0,
  othersWorkers: 0,
  ...overrides,
});

describe("workersFor", () => {
  test("one per core when the server has room", () => {
    expect(workersFor(budget())).toBe(10);
  });

  test("fits what is free after connections already in use", () => {
    // 100 - 3 reserved - 40 in use - headroom = 47 free → 15 workers, capped at
    // ten cores; at 70 in use, 17 free → 5.
    expect(workersFor(budget({ inUse: 40 }))).toBe(10);
    expect(workersFor(budget({ inUse: 70 }))).toBe(
      Math.floor((100 - 3 - 70 - HEADROOM) / CONNECTIONS_PER_WORKER),
    );
  });

  test("leaves room for workers another run has reserved", () => {
    // A ten-worker run elsewhere has claimed 30; three suites at ten workers
    // each was the 53300 failure this exists to prevent.
    const first = workersFor(budget({ inUse: 20 }));
    const second = workersFor(budget({ inUse: 20, othersWorkers: first }));
    const third = workersFor(
      budget({ inUse: 20, othersWorkers: first + second }),
    );
    const total = (first + second + third) * CONNECTIONS_PER_WORKER + 20 + 3;
    expect(total).toBeLessThanOrEqual(100 - HEADROOM);
  });

  test("never fewer than one", () => {
    expect(workersFor(budget({ inUse: 100 }))).toBe(1);
  });
});

describe("reservedWorkers", () => {
  test("sums other runs and ignores everything else", () => {
    expect(
      reservedWorkers([
        "test-run workers=4",
        "test-run workers=2",
        "psql",
        "",
        "test-run workers=nope",
      ]),
    ).toBe(6);
  });
});
