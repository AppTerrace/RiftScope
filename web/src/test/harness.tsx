/* Shared scaffolding for component tests: a stubbed API and the providers a
   feature component expects (query client, auth, router). */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";

import { TooltipProvider } from "@/components/ui";
import { AuthContext, type AuthValue } from "@/features/auth/auth-context";

const JSON_HEADERS = { "content-type": "application/json" };

/** An API error response, as FastAPI shapes it. */
export function apiError(status: number, detail: string): Response {
  return new Response(JSON.stringify({ detail }), { status, headers: JSON_HEADERS });
}

/** Replaces `fetch`. The handler gets the method and the path below `/api` and
 *  returns the JSON body, a ready `Response` (see `apiError`), or `undefined`
 *  for a 404. Returns the calls made so far as `"METHOD /path"`.
 *  Undo with `vi.unstubAllGlobals()`. */
export function stubApi(handler: (method: string, path: string, body: unknown) => unknown): string[] {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const path = url.replace(/^\/api/, "");
      calls.push(`${method} ${path}`);
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : init?.body;
      const out = handler(method, path, body);
      if (out instanceof Response) return out;
      if (out === undefined) return apiError(404, "Not found");
      return new Response(JSON.stringify(out), { headers: JSON_HEADERS });
    }),
  );
  return calls;
}

/** Renders `ui` signed in as someone holding exactly `permissions`. */
export function renderApp(
  ui: ReactNode,
  { permissions = [], url = "/" }: { permissions?: string[]; url?: string } = {},
) {
  const auth: AuthValue = {
    user: null,
    isLoading: false,
    can: (p) => permissions.includes(p),
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  // As a wrapper, so `rerender` keeps the providers.
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>
      <AuthContext value={auth}>
        <TooltipProvider>
          <MemoryRouter initialEntries={[url]}>{children}</MemoryRouter>
        </TooltipProvider>
      </AuthContext>
    </QueryClientProvider>
  );
  return render(ui, { wrapper });
}
