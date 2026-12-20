import {
  type ProviderChoice,
  providerStartPath,
} from "../../components/provider-buttons";
import {
  enabledProviders,
  providerLabel,
} from "../../services/oauth/providers";

/**
 * The enabled providers as the pages draw them: label and a CSRF token for
 * each one's start route, in button order. Empty when none is configured,
 * which is what keeps /login, /signup and /account as they were.
 *
 * `mint` is `csrfTokens(ctx).for` — a token is bound to one path, so every
 * provider's form needs its own.
 */
export const providerChoices = (
  mint: (path: string) => Promise<string | null>,
): Promise<ProviderChoice[]> =>
  Promise.all(
    enabledProviders().map(async (key) => ({
      key,
      label: providerLabel(key),
      csrfToken: await mint(providerStartPath(key)),
    })),
  );
