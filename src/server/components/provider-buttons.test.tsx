import { describe, expect, test } from "bun:test";
import { render } from "preact-render-to-string";
import { PROVIDER_KEYS } from "../services/oauth/providers";
import type { ProviderKey } from "../services/oauth/types";
import { providerForms } from "../test-utils/oauth-providers";
import {
  ProviderButtons,
  type ProviderChoice,
  ProviderMark,
  providerDisconnectPath,
  providerStartPath,
} from "./provider-buttons";

const LABELS: Record<ProviderKey, string> = {
  google: "Google",
  microsoft: "Microsoft",
  github: "GitHub",
  oidc: "Acme SSO",
};

const choices = (...keys: ProviderKey[]): ProviderChoice[] =>
  keys.map((key) => ({ key, label: LABELS[key], csrfToken: `token-${key}` }));

describe("ProviderButtons", () => {
  // The property the whole feature leans on: a deployment with no provider
  // configured serves the pages it always did.
  test("renders nothing when no provider is enabled", () => {
    expect(render(<ProviderButtons providers={[]} />)).toBe("");
  });

  test("renders one form per provider, in the order given", () => {
    const html = render(
      <ProviderButtons providers={choices(...PROVIDER_KEYS)} />,
    );

    expect(providerForms(html).map((form) => form.action)).toEqual([
      "/auth/oauth/google",
      "/auth/oauth/microsoft",
      "/auth/oauth/github",
      "/auth/oauth/oidc",
    ]);
  });

  test("renders only the providers it is given", () => {
    const html = render(
      <ProviderButtons providers={choices("google", "github")} />,
    );

    expect(providerForms(html).map((form) => form.action)).toEqual([
      "/auth/oauth/google",
      "/auth/oauth/github",
    ]);
    expect(html).not.toContain("Microsoft");
    expect(html).not.toContain("Acme SSO");
  });

  test("each form carries its own token and the sign-in intent", () => {
    const html = render(
      <ProviderButtons providers={choices("google", "oidc")} />,
    );

    expect(providerForms(html).map((form) => form.fields)).toEqual([
      { _csrf: "token-google", intent: "sign-in" },
      { _csrf: "token-oidc", intent: "sign-in" },
    ]);
  });

  test("carries the intent and the destination it is given", () => {
    const html = render(
      <ProviderButtons
        providers={choices("github")}
        intent="connect"
        next="/cms/sign-in"
      />,
    );

    expect(providerForms(html)[0].fields).toEqual({
      _csrf: "token-github",
      intent: "connect",
      next: "/cms/sign-in",
    });
  });

  // As on the form below it: a visitor with no session still gets the button,
  // and the post it makes fails the check.
  test("renders the button but no token field when there is no token", () => {
    const html = render(
      <ProviderButtons
        providers={[{ key: "google", label: "Google", csrfToken: null }]}
      />,
    );

    expect(html).toContain("Continue with Google");
    expect(html).not.toContain('name="_csrf"');
  });

  test("each button is a submit button named by its text", () => {
    const html = render(
      <ProviderButtons providers={choices(...PROVIDER_KEYS)} />,
    );

    const buttons = [...html.matchAll(/<button ([^>]*)>(.*?)<\/button>/gs)];
    expect(buttons).toHaveLength(4);

    for (const [, attributes, content] of buttons) {
      expect(attributes).toContain('type="submit"');
      // The house button box comes from a variant class — CLAUDE.md, "The
      // button box is on the bare button element and on every variant class".
      expect(attributes).toContain("btn-secondary");
      // The mark is decorative, so the text alone is the accessible name.
      expect(attributes).not.toContain("aria-label");
      expect(content).toContain('aria-hidden="true"');
    }

    expect(
      buttons.map(([, , content]) => content.replace(/<svg.*<\/svg>/s, "")),
    ).toEqual([
      "Continue with Google",
      "Continue with Microsoft",
      "Continue with GitHub",
      "Continue with Acme SSO",
    ]);
  });
});

describe("ProviderMark", () => {
  for (const key of PROVIDER_KEYS) {
    test(`${key}'s mark is hidden from assistive tech and unfocusable`, () => {
      const html = render(<ProviderMark provider={key} />);

      expect(html.startsWith("<svg")).toBe(true);
      expect(html).toContain('aria-hidden="true"');
      expect(html).toContain('focusable="false"');
    });
  }

  // DESIGN.md, "Provider brand marks": a single-colour mark takes the text
  // colour, which is what makes GitHub's readable on the dark surface.
  test("the single-colour marks draw in currentColor and name no colour", () => {
    for (const key of ["github", "oidc"] as const) {
      const html = render(<ProviderMark provider={key} />);

      expect(html).toContain("currentColor");
      expect(html).not.toMatch(/#[0-9a-f]{3,6}/i);
    }
  });

  test("Google's and Microsoft's marks keep their four brand colours", () => {
    const colours = (key: ProviderKey) =>
      [
        ...render(<ProviderMark provider={key} />).matchAll(/fill="(#[^"]+)"/g),
      ].map(([, colour]) => colour.toUpperCase());

    expect(colours("google").sort()).toEqual(
      ["#4285F4", "#34A853", "#FBBC05", "#EA4335"].sort(),
    );
    expect(colours("microsoft").sort()).toEqual(
      ["#F25022", "#7FBA00", "#00A4EF", "#FFB900"].sort(),
    );
  });
});

describe("provider paths", () => {
  test("start and disconnect are the routes the controller serves", () => {
    expect(providerStartPath("google")).toBe("/auth/oauth/google");
    expect(providerDisconnectPath("oidc")).toBe("/auth/oauth/oidc/disconnect");
  });
});
