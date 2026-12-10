/* Shared scaffolding for component tests: a stubbed API and the providers a
   feature component expects (query client, auth, router). */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter, type InitialEntry } from "react-router-dom";
import { vi } from "vitest";

import { UnsavedChangesProvider } from "@/components/layout/UnsavedChanges";
import { TooltipProvider } from "@/components/ui";
import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Me } from "@/lib/types";

const JSON_HEADERS = { "content-type": "application/json" };

/** An API error response, as FastAPI shapes it: `detail` is a message, or an
 *  object such as the license's refusals. */
export function apiError(status: number, detail: unknown): Response {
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

/** Answers the requests that send a file in pieces (see lib/upload.ts), so a
 *  test's own handler only has to answer the request that uses the upload.
 *  Returns `undefined` for anything else. */
export function uploadStub(method: string, path: string, body: unknown): unknown {
  if (method === "POST" && path === "/uploads") {
    return { id: "u1", size: (body as { size: number }).size, received: 0, chunk_bytes: 4 * 1048576 };
  }
  const piece = /^\/uploads\/u1\?offset=(\d+)$/.exec(path);
  if (method === "PUT" && piece) {
    const received = Number(piece[1]) + (body as Blob).size;
    return { id: "u1", size: received, received, chunk_bytes: 4 * 1048576 };
  }
  if (method === "DELETE" && path === "/uploads/u1") return new Response(null, { status: 204 });
  return undefined;
}

/** Renders `ui` signed in as someone holding exactly `permissions`, at `url`
 *  (a location object when the page reads router state), and, when a test
 *  needs one, as `user`. */
export function renderApp(
  ui: ReactNode,
  {
    permissions = [],
    url = "/",
    user = null,
  }: { permissions?: string[]; url?: InitialEntry; user?: Me | null } = {},
) {
  const auth: AuthValue = {
    user,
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
          <MemoryRouter initialEntries={[url]}>
            <UnsavedChangesProvider>{children}</UnsavedChangesProvider>
          </MemoryRouter>
        </TooltipProvider>
      </AuthContext>
    </QueryClientProvider>
  );
  return render(ui, { wrapper });
}
