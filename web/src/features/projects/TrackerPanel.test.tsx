/* The project's issue tracker on an install whose edition has no tracker
   sync: one line in place of the form, and a connection kept from before can
   still be taken away. (Connecting and syncing: findings/IssueTrackerCard.test.tsx.) */
import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { TrackerConnection } from "@/lib/types_platform";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { TrackerPanel } from "./TrackerPanel";

const CONNECTED = {
  provider: "jira",
  config: { base_url: "https://acme.atlassian.net", project_key: "SEC", email: "bot@acme.test", issue_type: "Bug" },
  has_token: true,
  linked_findings: 3,
  created_at: "2026-11-01T10:00:00Z",
  updated_at: "2026-11-01T10:00:00Z",
} as TrackerConnection;

function serve(connection: TrackerConnection | null) {
  stubApi((_method, path) => {
    if (path === "/system/entitlements") return entitlements("standard");
    if (path === "/projects/p1/tracker") return connection;
    return undefined;
  });
  renderApp(<TrackerPanel projectId="p1" />, { permissions: ["projects:manage", "findings:triage"] });
}

describe("TrackerPanel without the edition", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("is one line in place of the form", async () => {
    serve(null);
    expect(await screen.findByText("Issue-tracker sync needs Professional.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
    expect(screen.queryByRole("button", { name: "Connect a tracker" })).not.toBeInTheDocument();
  });

  it("keeps a connection made before, readable, and lets it be disconnected", async () => {
    serve(CONNECTED);
    expect(await screen.findByText("https://acme.atlassian.net")).toBeInTheDocument();
    expect(screen.getByText("Issue links are kept; they are not synced.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Sync now/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Disconnect" })).toBeEnabled();
  });
});
