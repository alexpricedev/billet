import {
  forms,
  home,
  llmsTxt,
  robotsTxt,
  securityTxt,
  sitemap,
  stack,
  todos,
  webmanifest,
} from "../controllers/app";
import {
  account,
  callback,
  devLogin,
  login,
  loginCode,
  logout,
  oauth,
  passwordReset,
  signup,
  verify,
} from "../controllers/auth";
import { invite, team, teamInvites, teamMembers } from "../controllers/team";
import { createRouteHandler } from "../utils/route-handler";

export const appRoutes = {
  "/": home.index,
  "/robots.txt": robotsTxt.index,
  "/site.webmanifest": webmanifest.index,
  "/sitemap.xml": sitemap.index,
  "/llms.txt": llmsTxt.index,
  "/.well-known/security.txt": securityTxt.index,
  "/stack": stack.index,
  "/forms": createRouteHandler({
    GET: forms.index,
    POST: forms.create,
  }),
  "/todos": createRouteHandler({
    GET: todos.index,
    POST: todos.create,
  }),
  "/todos/:id/toggle": createRouteHandler({
    POST: todos.toggle,
  }),
  "/todos/:id/delete": createRouteHandler({
    POST: todos.destroy,
  }),
  "/login": createRouteHandler({
    GET: login.index,
    POST: login.create,
  }),
  // Where the code goes when a sign-in link was opened in another browser.
  "/login/code": createRouteHandler({
    GET: loginCode.index,
    POST: loginCode.create,
  }),
  "/signup": createRouteHandler({
    GET: signup.index,
    POST: signup.create,
  }),
  // Password-mode, team and dev sign-in routes are registered unconditionally
  // and 404 from inside the controller when AUTH_MODE isn't "password",
  // TEAMS_ENABLED isn't "true" or DEV_LOGIN isn't "true", so the route table
  // stays static and testable rather than being rebuilt from the environment
  // at import time.
  "/dev/login": createRouteHandler({
    GET: devLogin.index,
  }),
  "/forgot-password": createRouteHandler({
    GET: passwordReset.index,
    POST: passwordReset.create,
  }),
  "/reset-password": createRouteHandler({
    GET: passwordReset.edit,
    POST: passwordReset.update,
  }),
  "/account": account.index,
  "/account/password": createRouteHandler({
    POST: account.updatePassword,
  }),
  // Both of these arrive as a link in an email, so both render a confirm step
  // on GET and spend the token on POST: a single-use token a mail scanner can
  // burn by fetching the link is a token the recipient never gets to use.
  "/auth/callback": createRouteHandler({
    GET: callback.index,
    POST: callback.create,
  }),
  "/auth/verify": createRouteHandler({
    GET: verify.index,
    POST: verify.create,
  }),
  "/auth/verify/resend": createRouteHandler({
    POST: verify.resend,
  }),
  // Social sign-in. Registered unconditionally like the routes above: each
  // 404s from inside its controller unless its provider is configured.
  //
  // The start is a POST so the CSRF check covers it. The callback is a GET
  // that acts, and is not an emailed link: it needs the state cookie the start
  // set in this browser, so there is no confirm step to add to it. The emailed
  // link is /auth/oauth/confirm, which has one — and which Bun matches ahead
  // of the `:provider` pattern because a literal segment wins.
  "/auth/oauth/confirm": createRouteHandler({
    GET: oauth.confirm.index,
    POST: oauth.confirm.create,
  }),
  "/auth/oauth/:provider": createRouteHandler({
    POST: oauth.start,
  }),
  "/auth/oauth/:provider/callback": createRouteHandler({
    GET: oauth.callback,
  }),
  "/auth/oauth/:provider/disconnect": createRouteHandler({
    POST: oauth.disconnect,
  }),
  "/auth/logout": createRouteHandler({
    POST: logout.create,
  }),
  "/team": createRouteHandler({
    GET: team.index,
    POST: team.create,
  }),
  "/team/invites": createRouteHandler({
    POST: teamInvites.create,
  }),
  "/team/invites/:id/revoke": createRouteHandler({
    POST: teamInvites.destroy,
  }),
  "/team/members/:id/role": createRouteHandler({
    POST: teamMembers.updateRole,
  }),
  "/team/members/:id/remove": createRouteHandler({
    POST: teamMembers.destroy,
  }),
  // Outside /team on purpose: the visitor spending an invite has no membership
  // yet, so this must not sit under a path whose every other entry is behind
  // the org guard.
  "/invites/accept": createRouteHandler({
    GET: invite.index,
    POST: invite.create,
  }),
};
