import { describe, expect, test } from "bun:test";
import { render } from "preact-render-to-string";
import type { ProviderChoice } from "../components/provider-buttons";
import type { AuthMode } from "../services/auth-mode";
import { providerForms } from "../test-utils/oauth-providers";
import { ForgotPassword } from "./forgot-password";
import { Login } from "./login";
import { ResetPassword } from "./reset-password";
import { Signup } from "./signup";

// The four signed-out forms, which are the ones a cross-site POST can reach.
// They render the hidden field from a token and nothing from a null — a page
// that renders no field still has to render the form, because refusing to draw
// it would turn a session that couldn't be created into a blank page rather
// than a post that fails the check.
const forms = [
  {
    name: "Login",
    action: "/login",
    withToken: (token: string | null) =>
      render(<Login mode="magic-link" csrfToken={token} />),
  },
  {
    name: "Signup",
    action: "/signup",
    withToken: (token: string | null) =>
      render(<Signup mode="magic-link" csrfToken={token} />),
  },
  {
    name: "ForgotPassword",
    action: "/forgot-password",
    withToken: (token: string | null) =>
      render(<ForgotPassword csrfToken={token} />),
  },
  {
    name: "ResetPassword",
    action: "/reset-password",
    withToken: (token: string | null) =>
      render(<ResetPassword token="a-reset-token" csrfToken={token} />),
  },
];

describe("signed-out auth forms", () => {
  for (const { name, action, withToken } of forms) {
    describe(name, () => {
      test("renders the CSRF field inside its form", () => {
        const html = withToken("nonce.atoken");

        expect(html).toContain(`action="${action}"`);
        expect(html).toContain('<input type="hidden" name="_csrf"');
        expect(html).toContain('value="nonce.atoken"');
      });

      test("renders the form but no field when there is no token", () => {
        const html = withToken(null);

        expect(html).toContain(`action="${action}"`);
        expect(html).not.toContain('name="_csrf"');
      });
    });
  }
});

// `next` is where a page sends a visitor after they sign in. It is rendered as
// a hidden field inside the form — not in the action URL — so the destination
// stays out of the Referer header when a link is followed off the page.
describe("next after sign-in", () => {
  test("renders the destination into the form", () => {
    for (const html of [
      render(<Login mode="magic-link" csrfToken={null} next="/cms/sign-in" />),
      render(<Signup mode="magic-link" csrfToken={null} next="/cms/sign-in" />),
    ]) {
      expect(html).toContain('name="next" value="/cms/sign-in"');
    }
  });

  test("renders no field when there is no destination", () => {
    for (const html of [
      render(<Login mode="magic-link" csrfToken={null} />),
      render(<Signup mode="magic-link" csrfToken={null} />),
    ]) {
      expect(html).not.toContain('name="next"');
    }
  });

  // The login and signup pages link to each other, and someone switching
  // between them still wants to land where the first link was going.
  test("carries the destination to the other signed-out form", () => {
    expect(
      render(<Login mode="magic-link" csrfToken={null} next="/cms/sign-in" />),
    ).toContain('href="/signup?next=%2Fcms%2Fsign-in"');
    expect(
      render(<Signup mode="magic-link" csrfToken={null} next="/cms/sign-in" />),
    ).toContain('href="/login?next=%2Fcms%2Fsign-in"');
  });
});

// Social sign-in. The buttons belong to /login and /signup in both modes, and
// a deployment with no provider configured must serve exactly the page it did
// before the feature existed.
describe("provider buttons", () => {
  const providers: ProviderChoice[] = [
    { key: "google", label: "Google", csrfToken: "nonce.google" },
    { key: "github", label: "GitHub", csrfToken: "nonce.github" },
  ];

  const pages = [
    {
      name: "Login",
      action: "/login",
      page: (mode: AuthMode, props: { providers?: ProviderChoice[] } = {}) =>
        render(
          <Login mode={mode} csrfToken="nonce.form" next="/todos" {...props} />,
        ),
      sent: (list: ProviderChoice[]) =>
        render(
          <Login
            mode="magic-link"
            state={{ state: "email-sent" }}
            providers={list}
          />,
        ),
    },
    {
      name: "Signup",
      action: "/signup",
      page: (mode: AuthMode, props: { providers?: ProviderChoice[] } = {}) =>
        render(
          <Signup
            mode={mode}
            csrfToken="nonce.form"
            next="/todos"
            {...props}
          />,
        ),
      sent: (list: ProviderChoice[]) =>
        render(
          <Signup
            mode="magic-link"
            state={{ state: "email-sent" }}
            providers={list}
          />,
        ),
    },
  ];

  for (const { name, action, page, sent } of pages) {
    for (const mode of ["magic-link", "password"] as const) {
      describe(`${name}, ${mode} mode`, () => {
        test("is unchanged, byte for byte, with no provider enabled", () => {
          const html = page(mode);

          expect(page(mode, { providers: [] })).toBe(html);
          expect(html).not.toContain("provider-button");
          expect(html).not.toContain("auth-divider");
          expect(html).not.toContain("/auth/oauth/");
        });

        test("puts the buttons, then the rule, then the form", () => {
          const html = page(mode, { providers });

          const buttons = html.indexOf('class="provider-buttons"');
          const divider = html.indexOf('<p class="auth-divider">or</p>');
          const form = html.indexOf(`<form method="POST" action="${action}">`);

          expect(buttons).toBeGreaterThan(-1);
          expect(divider).toBeGreaterThan(buttons);
          expect(form).toBeGreaterThan(divider);
        });

        test("each button's form carries its token and the destination", () => {
          expect(providerForms(page(mode, { providers }))).toEqual([
            {
              action: "/auth/oauth/google",
              fields: {
                _csrf: "nonce.google",
                intent: "sign-in",
                next: "/todos",
              },
            },
            {
              action: "/auth/oauth/github",
              fields: {
                _csrf: "nonce.github",
                intent: "sign-in",
                next: "/todos",
              },
            },
          ]);
        });

        // Adding the buttons must not disturb the form under them.
        test("leaves the form itself as it was", () => {
          const formOf = (html: string) =>
            html.slice(html.indexOf(`<form method="POST" action="${action}">`));

          expect(formOf(page(mode, { providers }))).toBe(formOf(page(mode)));
        });
      });
    }

    // "Check your email" replaces the form; offering another way in beside it
    // would invite starting a second sign-in while the first is in the inbox.
    test(`${name} drops the buttons once the link has been sent`, () => {
      const html = sent(providers);

      expect(html).toContain("Check your email!");
      expect(html).not.toContain("provider-button");
      expect(html).not.toContain("auth-divider");
    });
  }
});
