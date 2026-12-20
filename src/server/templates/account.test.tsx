import { describe, expect, test } from "bun:test";
import { render } from "preact-render-to-string";
import type { ProviderChoice } from "../components/provider-buttons";
import type { ProviderKey } from "../services/oauth/types";
import type { User } from "../services/users";
import { providerForms } from "../test-utils/oauth-providers";
import { Account, type AccountProps } from "./account";

const user: User = {
  id: "user-1",
  email: "me@example.com",
  role: "user",
  created_at: new Date("2026-01-01"),
  email_verified_at: new Date("2026-01-01"),
};

const LABELS: Record<ProviderKey, string> = {
  google: "Google",
  microsoft: "Microsoft",
  github: "GitHub",
  oidc: "Acme SSO",
};

const choices = (...keys: ProviderKey[]): ProviderChoice[] =>
  keys.map((key) => ({ key, label: LABELS[key], csrfToken: `start-${key}` }));

const page = (props: Partial<AccountProps> = {}): string =>
  render(
    <Account mode="magic-link" user={user} hasPassword={false} {...props} />,
  );

// One provider's row, so an assertion about Google can't be satisfied by
// GitHub's markup.
const row = (html: string, label: string): string => {
  const found = [
    ...html.matchAll(/<li class="sign-in-method">.*?<\/li>/gs),
  ].find(([item]) =>
    item.includes(`<span class="sign-in-method-name">${label}</span>`),
  );
  if (!found) throw new Error(`no sign-in method row for ${label}`);
  return found[0];
};

describe("Account sign-in methods", () => {
  test("has no section when no provider is enabled", () => {
    const html = page();

    expect(page({ providers: [], identities: [] })).toBe(html);
    expect(html).not.toContain("Sign-in methods");
    expect(html).not.toContain("/auth/oauth/");
  });

  // An identity whose provider was since switched off: nothing to list it
  // under, and no section conjured for it.
  test("has no section for an identity whose provider is not enabled", () => {
    const html = page({
      identities: [{ provider: "google", email: "me@gmail.com" }],
    });

    expect(html).not.toContain("Sign-in methods");
  });

  test("is a section with its own heading, one row per enabled provider", () => {
    const html = page({ providers: choices("google", "github", "oidc") });

    expect(html).toContain("<h2>Sign-in methods</h2>");
    expect(
      [...html.matchAll(/class="sign-in-method-name">([^<]+)</g)].map(
        ([, name]) => name,
      ),
    ).toEqual(["Google", "GitHub", "Acme SSO"]);
  });

  test("offers to connect a provider that isn't connected", () => {
    const html = row(page({ providers: choices("google") }), "Google");

    expect(html).toContain("Not connected");
    expect(providerForms(html)).toEqual([
      {
        action: "/auth/oauth/google",
        fields: { _csrf: "start-google", intent: "connect" },
      },
    ]);
    expect(html).toMatch(
      /<button type="submit" class="btn-secondary" aria-label="Connect Google">Connect<\/button>/,
    );
  });

  test("shows a connected provider's address and a disconnect form", () => {
    const html = row(
      page({
        providers: choices("google", "github"),
        identities: [{ provider: "google", email: "me@gmail.com" }],
        disconnectCsrfTokens: { google: "disconnect-google" },
      }),
      "Google",
    );

    expect(html).toContain("Connected as me@gmail.com");
    expect(providerForms(html)).toEqual([
      {
        action: "/auth/oauth/google/disconnect",
        fields: { _csrf: "disconnect-google" },
      },
    ]);
    expect(html).toMatch(
      /<button type="submit" class="btn-secondary" aria-label="Disconnect Google">Disconnect<\/button>/,
    );
  });

  // GitHub reports no address when every one on the account is private.
  test("says only that it is connected when the provider gave no address", () => {
    const html = row(
      page({
        providers: choices("github"),
        identities: [{ provider: "github", email: null }],
        disconnectCsrfTokens: { github: "disconnect-github" },
      }),
      "GitHub",
    );

    expect(html).toContain(
      '<span class="sign-in-method-status">Connected</span>',
    );
  });

  test("keeps connected and unconnected providers apart", () => {
    const html = page({
      providers: choices("google", "github"),
      identities: [{ provider: "github", email: "me@github.example" }],
      disconnectCsrfTokens: { github: "disconnect-github" },
    });

    expect(providerForms(row(html, "Google"))[0].action).toBe(
      "/auth/oauth/google",
    );
    expect(providerForms(row(html, "GitHub"))[0].action).toBe(
      "/auth/oauth/github/disconnect",
    );
  });

  describe("the last way in", () => {
    const only = {
      providers: choices("google", "github"),
      identities: [{ provider: "google" as const, email: "me@gmail.com" }],
      disconnectCsrfTokens: { google: "disconnect-google" },
    };

    // The email is always a way in, so there is nothing to protect.
    test("magic-link mode always offers Disconnect", () => {
      const html = row(page({ mode: "magic-link", ...only }), "Google");

      expect(html).toContain('action="/auth/oauth/google/disconnect"');
      expect(html).not.toContain("Set a password before");
    });

    test("password mode with no password replaces Disconnect with the reason", () => {
      const html = row(
        page({ mode: "password", hasPassword: false, ...only }),
        "Google",
      );

      expect(html).toContain("Set a password before disconnecting Google.");
      expect(html).not.toContain("/disconnect");
      expect(html).not.toContain("<button");
    });

    test("password mode still offers to connect the others", () => {
      const html = row(
        page({ mode: "password", hasPassword: false, ...only }),
        "GitHub",
      );

      expect(providerForms(html)[0].fields.intent).toBe("connect");
    });

    test("password mode with a password offers Disconnect", () => {
      const html = row(
        page({ mode: "password", hasPassword: true, ...only }),
        "Google",
      );

      expect(html).toContain('action="/auth/oauth/google/disconnect"');
      expect(html).not.toContain("Set a password before");
    });

    test("password mode with a second identity offers Disconnect on both", () => {
      const html = page({
        mode: "password",
        hasPassword: false,
        providers: choices("google", "github"),
        identities: [
          { provider: "google", email: "me@gmail.com" },
          { provider: "github", email: null },
        ],
        disconnectCsrfTokens: {
          google: "disconnect-google",
          github: "disconnect-github",
        },
      });

      expect(html).not.toContain("Set a password before");
      expect(row(html, "Google")).toContain("/auth/oauth/google/disconnect");
      expect(row(html, "GitHub")).toContain("/auth/oauth/github/disconnect");
    });

    // The service counts only identities from enabled providers, so the page
    // does too — or it would offer what the server refuses.
    test("doesn't count an identity whose provider is no longer enabled", () => {
      const html = page({
        mode: "password",
        hasPassword: false,
        providers: choices("google"),
        identities: [
          { provider: "google", email: "me@gmail.com" },
          { provider: "oidc", email: "me@corp.example" },
        ],
        disconnectCsrfTokens: { google: "disconnect-google" },
      });

      expect(html).toContain("Set a password before disconnecting Google.");
      expect(html).not.toContain("me@corp.example");
    });
  });
});
