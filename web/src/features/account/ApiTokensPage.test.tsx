import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TooltipProvider } from "@/components/ui";
import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Me } from "@/lib/types";
import type { Entitlements } from "@/lib/types_ext";
import type { ApiToken } from "@/lib/types_platform";
import { entitlements } from "@/test/entitlements";
import { ApiTokensPage } from "./ApiTokensPage";

const ME = { id: "u1", email: "lead@example.test", name: "Lead" } as Me;

function token(over: Partial<ApiToken>): ApiToken {
  return {
    id: "t1",
    name: "GitLab pipeline",
    prefix: "rs_abcdefgh",
    read_only: false,
    created_at: "2026-11-01T10:00:00Z",
    expires_at: "2027-01-30T10:00:00Z",
    revoked_at: null,
    last_used_at: null,
    status: "active",
    user_id: "u1",
    user_email: "lead@example.test",
    user_name: "Lead",
    ...over,
  };
}

const SECRET = "rs_abcdefghTHE-REST-OF-THE-TOKEN-shown-once";

// jsdom has no ResizeObserver, which the Radix checkbox measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function renderPage(
  opts: { admin?: boolean; mine?: ApiToken[]; all?: ApiToken[]; license?: Entitlements; url?: string } = {},
) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  let mine = opts.mine ?? [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(init.body as string) : undefined;
      calls.push({ method, url, body });
      let data: unknown = [];
      if (method === "POST" && url === "/api/tokens") {
        const created = token({ id: "t9", name: body.name, read_only: body.read_only });
        mine = [created, ...mine];
        data = { ...created, token: SECRET };
      } else if (method === "DELETE") {
        data = token({ status: "revoked", revoked_at: "2026-11-11T00:00:00Z" });
      } else if (url === "/api/tokens/all") {
        data = opts.all ?? [];
      } else if (url === "/api/tokens") {
        data = mine;
      } else if (url === "/api/system/entitlements" && opts.license) {
        data = opts.license;
      }
      return new Response(JSON.stringify(data), { headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = {
    user: ME,
    isLoading: false,
    can: (p) => !!opts.admin && p === "users:manage",
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <TooltipProvider>
          <MemoryRouter initialEntries={[opts.url ?? "/account/tokens"]}>
            <ApiTokensPage />
          </MemoryRouter>
        </TooltipProvider>
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("ApiTokensPage", () => {
  it("shows a new token once, with a copy button, and never lists it", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const calls = renderPage();

    expect(await screen.findByText("No API tokens yet")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create token" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Name"), "GitLab pipeline");
    await user.click(within(dialog).getByRole("checkbox", { name: "Read-only" }));
    await user.click(within(dialog).getByRole("button", { name: "Create token" }));

    // The token, in full, with the warning that this is the only time.
    expect(await screen.findByText("Copy your token now")).toBeInTheDocument();
    expect(screen.getByTestId("new-token")).toHaveTextContent(SECRET);
    const post = calls.find((c) => c.method === "POST");
    expect(post?.body).toEqual({ name: "GitLab pipeline", expires_in_days: 90, read_only: true });

    await user.click(screen.getByRole("button", { name: "Copy token" }));
    expect(writeText).toHaveBeenCalledWith(SECRET);

    // Closing the dialog drops it: the list shows only the prefix.
    await user.click(await screen.findByRole("button", { name: "Done" }));
    expect(await screen.findByText("rs_abcdefgh…")).toBeInTheDocument();
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
    expect(screen.queryByTestId("new-token")).not.toBeInTheDocument();
  });

  it("revokes a token after confirmation", async () => {
    const user = userEvent.setup();
    const calls = renderPage({ mine: [token({})] });
    await user.click(await screen.findByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("dialog");
    expect(calls.some((c) => c.method === "DELETE")).toBe(false); // nothing until confirmed
    await user.click(within(dialog).getByRole("button", { name: "Revoke token" }));
    expect(calls.find((c) => c.method === "DELETE")?.url).toBe("/api/tokens/t1");
  });

  it("lists other users' tokens for an admin only", async () => {
    const theirs = token({ id: "t2", name: "Nightly", user_id: "u2", user_email: "tester@example.test", user_name: "Tester" });
    const calls = renderPage({ admin: true, mine: [token({})], all: [token({}), theirs] });
    expect(await screen.findByText("Nightly")).toBeInTheDocument();
    expect(screen.getByText("tester@example.test")).toBeInTheDocument();
    expect(calls.some((c) => c.url === "/api/tokens/all")).toBe(true);
    // Expired and revoked tokens offer no Revoke button; here both are active.
    expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(2);
  });

  it("shows one person's tokens when opened for them from Admin › Users", async () => {
    const theirs = token({ id: "t2", name: "Nightly", user_id: "u2", user_email: "tester@example.test", user_name: "Priya" });
    const another = token({ id: "t3", name: "Deploy", user_id: "u3", user_email: "dev@example.test", user_name: "Tom" });
    renderPage({ admin: true, all: [theirs, another], url: "/account/tokens?user=u2" });
    expect(await screen.findByText("Tokens of Priya")).toBeInTheDocument();
    expect(screen.getByText("Nightly")).toBeInTheDocument();
    expect(screen.queryByText("Deploy")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Everyone's tokens" })).toHaveAttribute("href", "/account/tokens");
  });

  it("does not ask for other users' tokens without users:manage", async () => {
    const calls = renderPage({ mine: [token({ status: "expired" })] });
    expect(await screen.findByText("Expired")).toBeInTheDocument();
    expect(screen.queryByText("Other users' tokens")).not.toBeInTheDocument();
    expect(calls.some((c) => c.url === "/api/tokens/all")).toBe(false);
    expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
  });

  it("marks token creation with the edition that adds it, and keeps existing tokens working", async () => {
    renderPage({ mine: [token({})], license: entitlements("community") });
    const marker = await screen.findByRole("button", {
      name: "Standard: API tokens need Standard or above. This install runs Community.",
    });
    expect(marker).toHaveTextContent("Standard");
    // No button that cannot be used: the note says why, and what still works.
    expect(screen.queryByRole("button", { name: "Create token" })).not.toBeInTheDocument();
    expect(screen.getByText(/Tokens already created keep working\./)).toBeInTheDocument();
    // What exists is not taken away: the token is listed and can be revoked.
    expect(screen.getByText("GitLab pipeline")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Revoke" })).toBeEnabled();
  });

  it("is one line when the edition lacks API tokens and none were made before", async () => {
    renderPage({ license: entitlements("community") });
    expect(await screen.findByText(/Tokens already created keep working\./)).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 20)); // the lists have been read
    expect(screen.queryByText("Your tokens")).not.toBeInTheDocument();
    expect(screen.queryByText("No API tokens yet")).not.toBeInTheDocument();
  });

  it("shows no marker when the edition includes API tokens", async () => {
    const calls = renderPage({ license: entitlements("standard") });
    await vi.waitFor(() => expect(calls.some((c) => c.url === "/api/system/entitlements")).toBe(true));
    expect(await screen.findByText("No API tokens yet")).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 20)); // the answer has been read
    expect(screen.getByRole("button", { name: "Create token" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: /^Standard:/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/Tokens already created keep working/)).not.toBeInTheDocument();
  });
});
