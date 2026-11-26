import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import { TrackerPanel } from "@/features/projects/TrackerPanel";
import type { Finding } from "@/lib/types";
import type { FindingIssue, IssueLink, TrackerConnection } from "@/lib/types_platform";
import { entitlements } from "@/test/entitlements";
import { IssueTrackerCard } from "./IssueTrackerCard";

const FINDING = { id: "f1", title: "Reflected input", status: "in_progress" } as Finding;

const LINK: IssueLink = {
  provider: "jira",
  external_key: "SEC-1",
  url: "https://acme.atlassian.net/browse/SEC-1",
  state: "open",
  state_detail: "In Review",
  last_synced_at: "2026-11-10T09:00:00Z",
  sync_error: "",
  closed_comment_at: null,
  created_at: "2026-11-09T09:00:00Z",
};

// jsdom has no ResizeObserver, which the Radix checkbox measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

type Call = { method: string; url: string; body: unknown };

function stub(respond: (c: Call) => unknown): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const call = { method: init?.method ?? "GET", url, body: init?.body ? JSON.parse(init.body as string) : undefined };
      calls.push(call);
      return new Response(JSON.stringify(respond(call)), { headers: { "content-type": "application/json" } });
    }),
  );
  return calls;
}

function wrap(ui: React.ReactNode, can: (p: string) => boolean) {
  const auth: AuthValue = { user: null, isLoading: false, can, refetch: vi.fn(), logout: vi.fn() };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <MemoryRouter>{ui}</MemoryRouter>
      </AuthContext>
    </QueryClientProvider>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("IssueTrackerCard", () => {
  it("creates an issue without evidence unless the box is ticked", async () => {
    const user = userEvent.setup();
    const calls = stub((c) =>
      c.method === "POST" ? ({ tracker: "jira", link: LINK } satisfies FindingIssue) : { tracker: "jira", link: null },
    );
    wrap(<IssueTrackerCard finding={FINDING} />, () => true);

    const create = await screen.findByRole("button", { name: "Create Jira issue" });
    expect(screen.getByRole("checkbox", { name: "Include evidence" })).not.toBeChecked();
    await user.click(create);
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")).toEqual({
      method: "POST",
      url: "/api/findings/f1/issue",
      body: { include_evidence: false },
    });
    // Now it links out, and offers a sync.
    const view = await screen.findByRole("link", { name: /View Jira issue SEC-1/ });
    expect(view).toHaveAttribute("href", LINK.url);
    expect(view).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(screen.getByText("In Review")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sync" })).toBeInTheDocument();
  });

  it("sends include_evidence only when asked", async () => {
    const user = userEvent.setup();
    const calls = stub((c) => (c.method === "POST" ? { tracker: "github", link: LINK } : { tracker: "github", link: null }));
    wrap(<IssueTrackerCard finding={FINDING} />, () => true);
    await user.click(await screen.findByRole("checkbox", { name: "Include evidence" }));
    await user.click(screen.getByRole("button", { name: "Create GitHub issue" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ include_evidence: true }));
  });

  it("syncs a linked issue and explains what a closed issue means", async () => {
    const user = userEvent.setup();
    const closed = { ...LINK, state: "closed" as const, state_detail: "Done" };
    const calls = stub((c) => ({ tracker: "jira", link: c.method === "POST" ? closed : LINK }));
    wrap(<IssueTrackerCard finding={FINDING} />, () => true);
    await user.click(await screen.findByRole("button", { name: "Sync" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/findings/f1/issue/sync")).toBe(true));
    expect(await screen.findByText("Done")).toBeInTheDocument();
    // What a closed issue means is said behind the ⓘ.
    await user.click(screen.getByRole("button", { name: "About Issue tracker" }));
    expect(screen.getByText(/a retest here is what verifies and closes the finding/)).toBeInTheDocument();
  });

  it("shows nothing without a tracker, and no create button without triage rights", async () => {
    let calls = stub(() => ({ tracker: null, link: null }));
    wrap(<IssueTrackerCard finding={FINDING} />, () => true);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(screen.queryByText("Issue tracker")).not.toBeInTheDocument();

    calls = stub(() => ({ tracker: "jira", link: null }));
    wrap(<IssueTrackerCard finding={{ ...FINDING, id: "f2" } as Finding} />, () => false);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(screen.queryByRole("button", { name: /Create/ })).not.toBeInTheDocument();
  });
});

describe("IssueTrackerCard · an edition without tracker sync", () => {
  it("says so in one line, with the way to licensing, in place of the form", async () => {
    stub((c) => (c.url.endsWith("/system/entitlements") ? entitlements("standard") : { tracker: "jira", link: null }));
    wrap(<IssueTrackerCard finding={FINDING} />, () => true);
    expect(await screen.findByText("Issue-tracker sync needs Professional.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
    expect(screen.queryByRole("button", { name: /Create/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });

  it("still links to an issue filed before, without a sync", async () => {
    stub((c) => (c.url.endsWith("/system/entitlements") ? entitlements("standard") : { tracker: "jira", link: LINK }));
    wrap(<IssueTrackerCard finding={FINDING} />, () => true);
    expect(await screen.findByRole("link", { name: /View Jira issue SEC-1/ })).toBeInTheDocument();
    expect(await screen.findByText("Issue-tracker sync needs Professional.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sync" })).not.toBeInTheDocument();
  });
});

describe("TrackerPanel", () => {
  const CONNECTED: TrackerConnection = {
    provider: "jira",
    config: { base_url: "https://acme.atlassian.net", project_key: "SEC", email: "bot@acme.test", issue_type: "Bug" },
    has_token: true,
    linked_findings: 3,
    created_at: "2026-11-01T10:00:00Z",
    updated_at: "2026-11-01T10:00:00Z",
  };

  it("connects GitHub with a token and never shows a stored one", async () => {
    const user = userEvent.setup();
    const calls = stub((c) => (c.method === "PUT" ? { ...CONNECTED, provider: "github", config: { repo: "acme/shop" } } : null));
    wrap(<TrackerPanel projectId="p1" />, () => true);
    await user.click(await screen.findByRole("button", { name: "Connect a tracker" }));
    await user.click(screen.getByRole("radio", { name: "GitHub Issues" }));
    await user.type(screen.getByLabelText("Repository"), "acme/shop");
    await user.type(screen.getByLabelText("API token"), "ghp_secret");
    await user.click(screen.getByRole("button", { name: "Connect" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect(calls.find((c) => c.method === "PUT")).toEqual({
      method: "PUT",
      url: "/api/projects/p1/tracker",
      body: { provider: "github", repo: "acme/shop", token: "ghp_secret" },
    });
  });

  it("shows the connection, syncs on demand and keeps the token when editing", async () => {
    const user = userEvent.setup();
    const calls = stub((c) =>
      c.url.endsWith("/sync")
        ? { links: 3, synced: 3, closed_externally: 1, moved_to_fix_claimed: 1, comments_posted: 0, errors: 0 }
        : CONNECTED,
    );
    wrap(<TrackerPanel projectId="p1" />, () => true);
    expect(await screen.findByText("https://acme.atlassian.net")).toBeInTheDocument();
    expect(screen.getByText("SEC · Bug")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sync now" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/projects/p1/tracker/sync")).toBe(true));

    await user.click(screen.getByRole("button", { name: "Edit" }));
    const token = screen.getByLabelText("API token");
    expect(token).toHaveValue(""); // never prefilled
    expect(token).not.toBeRequired(); // blank keeps the stored one
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect((calls.find((c) => c.method === "PUT")?.body as { token: unknown }).token).toBeNull();
  });

  it("is hidden from people who neither manage the project nor triage", () => {
    const calls = stub(() => null);
    wrap(<TrackerPanel projectId="p1" />, () => false);
    expect(screen.queryByText("Issue tracker")).not.toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });
});
