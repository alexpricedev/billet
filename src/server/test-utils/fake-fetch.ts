// A stand-in `fetch` for the clients that take one (the OAuth providers).
//
// It routes on the request URL without its query string and records every
// request, so a test can assert what was sent — the PKCE verifier, the client
// authentication, the headers — as well as what came back. A URL with no route
// rejects the way a dead host would, and is still recorded.
//
// The happy-dom preload leaves its own same-origin `fetch` installed as the
// global, which is why nothing here goes near it.

export interface RecordedRequest {
  url: string;
  method: string;
  headers: Headers;
  body: string;
  signal: AbortSignal | null;
  redirect: RequestRedirect | undefined;
}

export type FakeRoute = (
  request: RecordedRequest,
) => Response | Promise<Response>;

export interface FakeFetch {
  fetch: typeof fetch;
  requests: RecordedRequest[];
  // The recorded requests to one route.
  to(url: string): RecordedRequest[];
}

export const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

export const fakeFetch = (routes: Record<string, FakeRoute>): FakeFetch => {
  const requests: RecordedRequest[] = [];
  const routeOf = (url: string): string => url.split("?")[0];

  const fetchImpl = (async (
    input: string | URL | Request,
    init: RequestInit = {},
  ): Promise<Response> => {
    const request: RecordedRequest = {
      url: String(input),
      method: init.method ?? "GET",
      headers: new Headers(init.headers),
      body: typeof init.body === "string" ? init.body : "",
      signal: init.signal ?? null,
      redirect: init.redirect,
    };
    requests.push(request);

    const route = routes[routeOf(request.url)];
    if (!route) {
      throw new TypeError(`fakeFetch has no route for ${request.url}`);
    }
    return route(request);
  }) as typeof fetch;

  return {
    fetch: fetchImpl,
    requests,
    to: (url) => requests.filter((request) => routeOf(request.url) === url),
  };
};
