import { cleanupExpired } from "./auth";
import { cleanupExpiredInvites } from "./invites";
import { teamsEnabled } from "./teams-mode";

/**
 * Delete every expired row the app owns. Run hourly, and at boot, from
 * `JOBS` in `services/jobs.ts`.
 *
 * Composes the per-service sweeps rather than owning their SQL, so each table's
 * predicate stays next to the queries that read it.
 *
 * The `teamsEnabled` guard is not about safety — with the flag off migration
 * `008`'s tables exist and are empty, so the DELETE is a no-op — it is about not
 * making a fork that never turned teams on pay for a statement against a table
 * it will never write. A fork that removed the feature outright deletes
 * `invites.ts`, and this import is then one of the unresolved references
 * `bun run check` reports; runbooks/TEAMS.md §9 lists it.
 */
export const runCleanupSweep = async (): Promise<void> => {
  await cleanupExpired();

  if (teamsEnabled()) {
    await cleanupExpiredInvites();
  }
};
