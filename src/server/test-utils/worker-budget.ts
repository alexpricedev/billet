/**
 * How many parallel test workers fit in the Postgres server's connections.
 *
 * Every worktree has its own test databases, but they all live on one server
 * with one `max_connections` (typically 100). A worker's pool holds up to
 * `CONNECTIONS_PER_WORKER` (the cap `testDatabase()` sets), so one suite at one
 * worker per core already takes most of a ten-core machine's budget, and a
 * second suite started in another worktree fails with `sorry, too many clients
 * already` (SQLSTATE 53300) in whichever file was connecting.
 *
 * So `run-tests.ts` sizes its worker count from what the server has free, and
 * advertises what it took. The sizing runs under a server-wide advisory lock on
 * the maintenance database, so two suites started in the same second can't both
 * read the same free space. The reservation is the `application_name` of a
 * connection held open for the whole run: it disappears when the run exits,
 * however it exits, so there is nothing to clean up.
 */

import { SQL } from "bun";
import { withDatabase } from "./worker-database";

/** `testDatabase()`'s pool cap: the most one worker can hold at once. */
export const CONNECTIONS_PER_WORKER = 3;

/**
 * Kept free for everything this can't see coming: a dev server whose pool grows
 * mid-run, the migration processes, a `psql` session.
 */
export const HEADROOM = 10;

const RESERVATION_PREFIX = "test-run workers=";

export type Budget = {
  cores: number;
  maxConnections: number;
  /** superuser_reserved_connections + reserved_connections. */
  reservedSlots: number;
  /** Every connection open right now, including other runs' workers. */
  inUse: number;
  /** Workers other runs have reserved, open connections or not. */
  othersWorkers: number;
};

/**
 * Workers for this run: as many as fit, at most one per core, never fewer than
 * one. Other runs' reservations are counted in full even where their workers
 * already hold connections — counted twice, that is — because a reservation is
 * a ceiling the other run may still grow into. Erring low costs this run some
 * speed; erring high fails both runs.
 */
export const workersFor = ({
  cores,
  maxConnections,
  reservedSlots,
  inUse,
  othersWorkers,
}: Budget): number => {
  const free =
    maxConnections -
    reservedSlots -
    inUse -
    othersWorkers * CONNECTIONS_PER_WORKER -
    HEADROOM;
  return Math.max(
    1,
    Math.min(cores, Math.floor(free / CONNECTIONS_PER_WORKER)),
  );
};

/** Sum the worker counts other runs advertise in their `application_name`. */
export const reservedWorkers = (applicationNames: string[]): number =>
  applicationNames.reduce((sum, name) => {
    if (!name.startsWith(RESERVATION_PREFIX)) return sum;
    const workers = Number.parseInt(name.slice(RESERVATION_PREFIX.length), 10);
    return Number.isSafeInteger(workers) && workers > 0 ? sum + workers : sum;
  }, 0);

// Any fixed 64-bit key: it only has to be the same in every run on the server.
const SIZING_LOCK = 7_302_118_543;

export type Reservation = {
  workers: number;
  /** What was free and what others held, for the runner to report. */
  budget: Budget;
  /** Closes the connection that carries the reservation. */
  release: () => Promise<void>;
};

/**
 * Size this run and reserve its workers. `requested` is `TEST_WORKERS` when the
 * developer set it: honoured as given, but still advertised, so a run started
 * alongside it leaves it room.
 */
export const reserveWorkers = async (
  baseUrl: string,
  cores: number,
  requested?: number,
): Promise<Reservation> => {
  // max: 1, so every statement below runs on the one connection that ends up
  // carrying the reservation and holding the lock.
  const sql = new SQL(withDatabase(baseUrl, "postgres"), { max: 1 });
  try {
    await sql`SELECT pg_advisory_lock(${SIZING_LOCK})`;
    try {
      const [settings] = await sql`
        SELECT current_setting('max_connections')::int AS max_connections,
               current_setting('superuser_reserved_connections')::int
                 + COALESCE(current_setting('reserved_connections', true)::int, 0)
                 AS reserved_slots,
               (SELECT count(*)::int FROM pg_stat_activity
                 WHERE backend_type = 'client backend') AS in_use`;
      const others = await sql`
        SELECT application_name FROM pg_stat_activity
         WHERE application_name LIKE ${`${RESERVATION_PREFIX}%`}
           AND pid <> pg_backend_pid()`;

      const budget: Budget = {
        cores,
        maxConnections: settings.max_connections,
        reservedSlots: settings.reserved_slots,
        inUse: settings.in_use,
        othersWorkers: reservedWorkers(
          (others as { application_name: string }[]).map(
            (row) => row.application_name,
          ),
        ),
      };
      const workers = requested ?? workersFor(budget);

      // SET takes no bind parameters; the value is an integer we built.
      await sql.unsafe(
        `SET application_name = '${RESERVATION_PREFIX}${workers}'`,
      );
      return { workers, budget, release: () => sql.end() };
    } finally {
      await sql`SELECT pg_advisory_unlock(${SIZING_LOCK})`;
    }
  } catch (error) {
    await sql.end();
    throw error;
  }
};
