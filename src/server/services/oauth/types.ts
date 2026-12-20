// The providers social sign-in knows about. `oidc` is the one generic issuer a
// fork configures with OIDC_ISSUER; the other three are named services.
export type ProviderKey = "google" | "github" | "microsoft" | "oidc";

/**
 * What every provider client hands the linking rules, whichever protocol it
 * spoke. `services/identities.ts` never knows which provider it is handling.
 */
export interface ProviderProfile {
  provider: ProviderKey;
  // Who vouches for `subject`. Identities are keyed on (issuer, subject): a
  // Microsoft subject is only unique within its tenant, and the issuer carries
  // the tenant.
  issuer: string;
  // The provider's stable user id. Never an email, never a login name.
  subject: string;
  email: string | null;
  // Already decided by the client, per provider — the linking rules trust this
  // flag and never look at how it was arrived at.
  emailVerified: boolean;
  name: string | null;
}
