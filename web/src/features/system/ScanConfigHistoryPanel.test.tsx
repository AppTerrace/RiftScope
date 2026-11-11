import { QueryClient, QueryClientProvider, useMutation } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ScanConfigVersion } from "@/lib/types_platform";
import { ScanConfigHistoryPanel } from "./ScanConfigHistoryPanel";

function version(over: Partial<ScanConfigVersion>): ScanConfigVersion {
  return {
    id: 1,
    created_at: "2026-11-10T09:00:00Z",
    actor_email: "admin@example.test",
    actor_name: "Ada Admin",
    action: "scan_settings.update",
    action_label: "Engine settings changed",
    summary: ["Engine settings: rate_active 4.0 → 6.0"],
    details: {},
    current: false,
    ...over,
  };
}

const VERSIONS = [
  version({ id: 3, current: true, action_label: "Probe-list entry added", summary: ["Probe lists: added dir /ops/"] }),
  version({ id: 2 }),
  version({ id: 1, actor_email: "", actor_name: "", action_label: "History started", summary: [] }),
];

/** A stand-in for any other panel on the page that changes the configuration. */
function OtherPanel() {
  const save = useMutation({ mutationFn: async () => "saved" });
  return <button onClick={() => save.mutate()}>Save something else</button>;
}

function renderPanel(canManage: boolean, versions = VERSIONS) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      let data: unknown = versions;
      if (url.endsWith("/preview")) {
        data = { id: 2, identical: false, changes: ["Probe lists: removed dir /ops/"] };
      } else if (url.endsWith("/revert")) {
        data = version({ id: 4, current: true, action_label: "Reverted to an earlier version" });
      }
      return new Response(JSON.stringify(data), { headers: { "content-type": "application/json" } });
    }),
  );
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ScanConfigHistoryPanel canManage={canManage} />
      <OtherPanel />
    </QueryClientProvider>,
  );
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("ScanConfigHistoryPanel", () => {
  it("lists who changed what, and marks the version in force", async () => {
    renderPanel(false);
    expect(await screen.findByText("Probe lists: added dir /ops/")).toBeInTheDocument();
    expect(screen.getByText("Engine settings: rate_active 4.0 → 6.0")).toBeInTheDocument();
    expect(screen.getAllByText("Ada Admin")).toHaveLength(2);
    expect(screen.getByText("System")).toBeInTheDocument(); // the baseline has no actor
    expect(screen.getByText("in force")).toBeInTheDocument();
    // Without system:manage there is nothing to click.
    expect(screen.queryByRole("button", { name: /Revert/ })).not.toBeInTheDocument();
  });

  it("reverts only after showing what will change and a confirmation", async () => {
    const user = userEvent.setup();
    const calls = renderPanel(true);
    // The version in force has no Revert button; the two older ones do.
    const buttons = await screen.findAllByRole("button", { name: /^Revert to the version/ });
    expect(buttons).toHaveLength(2);

    await user.click(buttons[0]!);
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("Probe lists: removed dir /ops/")).toBeInTheDocument();
    expect(calls).toContain("GET /api/system/scan-config/history/2/preview");
    expect(calls.some((c) => c.startsWith("POST"))).toBe(false); // nothing yet

    await user.click(within(dialog).getByRole("button", { name: "Revert configuration" }));
    await waitFor(() => expect(calls).toContain("POST /api/system/scan-config/history/2/revert"));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("refreshes when another panel changes the configuration", async () => {
    const user = userEvent.setup();
    const calls = renderPanel(true);
    await screen.findByText("Probe lists: added dir /ops/");
    const before = calls.filter((c) => c.includes("/history?")).length;
    await user.click(screen.getByRole("button", { name: "Save something else" }));
    await waitFor(() => expect(calls.filter((c) => c.includes("/history?")).length).toBe(before + 1));
  });

  it("says so when nothing has been recorded", async () => {
    renderPanel(true, []);
    expect(await screen.findByText("No changes recorded yet")).toBeInTheDocument();
  });
});
