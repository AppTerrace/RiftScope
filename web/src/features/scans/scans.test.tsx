import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { ScanRow } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { KillSwitch } from "./KillSwitch";
import { ScanDetailDialog } from "./ScanDetailDialog";
import { ScansDashboardPage } from "./ScansDashboardPage";
import { ScansPanel } from "./ScansPanel";

const SCAN: ScanRow = {
  id: "s1",
  project_id: "p1",
  target_id: "t1",
  target_hostname: "shop.example",
  requested_by: "u1",
  status: "completed",
  profile: "full",
  intensity: "active",
  severity_floor: "info",
  test_classes: ["security_headers"],
  destructive: false,
  plan: {},
  engines: {},
  requests_made: 40,
  requests_blocked: 0,
  findings_new: 3,
  findings_total: 3,
  findings_reopened: 0,
  blocked_reasons: [],
  error: "",
  partial_reason: "",
  approved_at: "2026-10-27T12:00:00Z",
  decision_note: "",
  started_at: "2026-10-27T12:00:01Z",
  finished_at: "2026-10-27T12:00:30Z",
  created_at: "2026-10-27T12:00:00Z",
};

/** Tab until a control with this accessible name has focus, then press Enter. */
async function openByKeyboard(name: RegExp) {
  const user = userEvent.setup();
  for (let i = 0; i < 40; i++) {
    await user.tab();
    const label = document.activeElement?.getAttribute("aria-label") ?? "";
    if (name.test(label)) {
      await user.keyboard("{Enter}");
      return;
    }
  }
  throw new Error(`No focusable control named ${name}`);
}

describe("scan lists · keyboard access", () => {
  afterEach(() => vi.unstubAllGlobals());

  const api = () =>
    stubApi((_method, path) => {
      // The lists are paged, so the path carries limit/offset.
      const list = path.split("?")[0];
      if (list === "/scans" || list === "/targets/t1/scans") return [SCAN];
      if (path === "/scans/s1") return SCAN;
      if (path === "/scans/s1/findings" || path.startsWith("/scans/s1/requests")) return [];
      if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
      return undefined;
    });

  /** The list at `/`, and a scan's page at its own address. */
  const withPage = (list: React.ReactNode) => (
    <Routes>
      <Route path="/" element={list} />
      <Route path="/scans" element={list} />
      <Route path="/scans/:scanId" element={<p>The scan's page</p>} />
    </Routes>
  );

  it("opens a scan's page from the target's scan history without a mouse", async () => {
    api();
    renderApp(withPage(<ScansPanel targetId="t1" />), { permissions: ["targets:read"] });
    await screen.findByRole("link", { name: /^Open the scan: Full, Active, Partial/ });
    await openByKeyboard(/^Open the scan/);
    expect(await screen.findByText("The scan's page")).toBeInTheDocument();
  });

  it("opens a scan's page from the dashboard without a mouse", async () => {
    api();
    renderApp(withPage(<ScansDashboardPage />), { permissions: ["targets:read"], url: "/scans" });
    await screen.findByRole("link", { name: "Open the scan: shop.example, Full, Partial" });
    await openByKeyboard(/^Open the scan/);
    expect(await screen.findByText("The scan's page")).toBeInTheDocument();
  });
});

describe("scan detail · an engine stopped at its time limit", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows missing checks on the saved detail dialog and marks results partial", async () => {
    stubApi((_method, path) => path === "/scans/s1" ? SCAN : []);
    renderApp(<ScanDetailDialog scan={SCAN} open onOpenChange={() => {}} />, { permissions: ["targets:read"] });
    const dialog = within(await screen.findByRole("dialog"));
    expect(await dialog.findByText("Partial results")).toBeVisible();
    expect(dialog.getByText(/^Coverage · /)).toHaveTextContent("1 check · 0 done · 1 not run");
  });

  const PARTIAL: ScanRow = {
    ...SCAN,
    test_classes: ["nuclei"],
    plan: { test_classes: ["nuclei"] },
    partial_reason: "the nuclei engine reached its time limit",
    engines: {
      nuclei: {
        available: true,
        findings: 2,
        requests: 9399,
        below_floor: 0,
        complete: false,
        partial: true,
        detail: "stopped at its 900 s time limit, 62% through its requests — what it found is kept",
        refused: 3,
        refused_example: "app.example:43800 — port 43800 on app.example is not in the project scope",
        confined: true,
      },
    },
  };

  it("shows a partial result, not a failed engine, and the scope refusals apart from it", async () => {
    stubApi((_method, path) => {
      if (path.split("?")[0] === "/targets/t1/scans") return [PARTIAL];
      if (path === "/scans/s1") return PARTIAL;
      if (path === "/scans/s1/findings" || path.startsWith("/scans/s1/requests")) return [];
      return undefined;
    });
    renderApp(<ScanDetailDialog scan={PARTIAL} open onOpenChange={() => {}} />, { permissions: ["targets:read"] });
    const dialog = await screen.findByRole("dialog");

    // How many checks finished, and the state of the one that did not: a word, no account of why.
    expect(await within(dialog).findByText("Partial results")).toBeInTheDocument();
    expect(within(dialog).getByText(/0 of 1 checks finished\. The others are marked in/)).toBeInTheDocument();
    // Coverage is named as a place to go: a tab of the run's page.
    expect(within(dialog).getByRole("link", { name: "Coverage" })).toHaveAttribute("href", "/scans/s1?tab=coverage");
    expect(within(dialog).getByText(/Coverage · 1 check · 0 done/)).toHaveTextContent("1 partial");
    const state = within(dialog).getByText("· Partial");
    expect(state).toHaveClass("text-sev-medium");
    expect(state).not.toHaveClass("text-danger");
    // What the run said in its own words is not on the page, nor behind a button.
    expect(within(dialog).queryByText(/reached its time limit/)).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/900 s time limit/)).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/out-of-scope connections/)).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: /^Details of/ })).not.toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "About partial results" }));
    expect(await screen.findByText(/What it found is kept/)).toBeInTheDocument();
    expect(screen.queryByText(/What the run recorded/)).not.toBeInTheDocument();
  });

  it("keeps what the run said of itself behind a click, for whoever runs the installation", async () => {
    stubApi((_method, path) => {
      if (path.split("?")[0] === "/targets/t1/scans") return [PARTIAL];
      if (path === "/scans/s1") return PARTIAL;
      if (path === "/scans/s1/findings" || path.startsWith("/scans/s1/requests")) return [];
      return undefined;
    });
    renderApp(<ScanDetailDialog scan={PARTIAL} open onOpenChange={() => {}} />, {
      permissions: ["targets:read", "system:manage"],
    });
    const dialog = await screen.findByRole("dialog");
    await within(dialog).findByText("Partial results");
    expect(within(dialog).queryByText(/900 s time limit/)).not.toBeInTheDocument();

    await userEvent.click(within(dialog).getByRole("button", { name: "About partial results" }));
    expect(await screen.findByText(/What the run recorded: the nuclei engine reached its time limit/)).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");

    await userEvent.click(within(dialog).getByRole("button", { name: "Details of Nuclei" }));
    expect(await screen.findByText(/stopped at its 900 s time limit, 62% through/)).toBeInTheDocument();
    expect(screen.getByText(/3 out-of-scope connections blocked by the scope proxy/)).toHaveTextContent(
      "app.example:43800",
    );
    expect(screen.getByText("Started in a network of its own: its only way out was the scope proxy.")).toBeInTheDocument();
    // Opening the details does not filter the request log to the check.
    expect(within(dialog).getByRole("button", { name: "Nuclei" })).toHaveAttribute("aria-pressed", "false");
  });

  it("shows templates held back apart from how the engine's run went", async () => {
    const WHOLE = {
      ...PARTIAL,
      partial_reason: null,
      engines: {
        nuclei: {
          available: true,
          findings: 0,
          requests: 9399,
          below_floor: 0,
          complete: true,
          detail: "9904 templates run",
          held_back: "232 HTTP template(s) were not run, because the scope proxy could not hold everything they do",
        },
      },
    };
    stubApi((_method, path) => {
      if (path.split("?")[0] === "/targets/t1/scans") return [WHOLE];
      if (path === "/scans/s1") return WHOLE;
      if (path === "/scans/s1/findings" || path.startsWith("/scans/s1/requests")) return [];
      return undefined;
    });
    renderApp(<ScanDetailDialog scan={WHOLE as unknown as ScanRow} open onOpenChange={() => {}} />, {
      permissions: ["targets:read"],
    });
    const dialog = await screen.findByRole("dialog");

    // The run reads as a run that finished: templates left out on purpose do not make it less.
    expect(await within(dialog).findByText(/Coverage · 1 check · 1 done/)).toBeInTheDocument();
    expect(within(dialog).queryByText("Partial results")).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/templates run/)).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/were not run/)).not.toBeInTheDocument();
  });
});

describe("KillSwitch", () => {
  afterEach(() => vi.unstubAllGlobals());

  const HALTED = {
    scanning_halted: true,
    halted_at: "2026-11-26T14:02:00Z",
    halt_reason: "client asked",
    halted_by_name: "Daniel Reyes",
    can_resume: true,
  };

  it("says who halted it and why, asks before resuming, and says so when resuming fails", async () => {
    stubApi((method, path) => {
      if (path === "/system/scan-state") return HALTED;
      if (path === "/system/resume" && method === "POST") return apiError(403, "Not allowed");
      return undefined;
    });
    renderApp(<KillSwitch />, { permissions: ["targets:read", "scans:run"] });
    expect(await screen.findByText(/by Daniel Reyes · 26 Nov 2026, \d\d:02 · “client asked”/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Resume…" }));
    const ask = within(await screen.findByRole("dialog", { name: "Resume scanning?" }));
    await userEvent.click(ask.getByRole("button", { name: "Resume scanning" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't resume", description: "Not allowed", tone: "error" }),
      ),
    );
  });

  it("offers Resume only to whoever may resume", async () => {
    stubApi((_method, path) => (path === "/system/scan-state" ? { ...HALTED, can_resume: false } : undefined));
    renderApp(<KillSwitch />, { permissions: ["targets:read", "scans:run"] });
    expect(await screen.findByText("Scanning is halted")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Resume/ })).not.toBeInTheDocument();
  });

  it("says what a halt stops and cancels, and asks why before halting", async () => {
    const bodies: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
      if (path === "/system/scan-monitor")
        return { running: [{ id: "a" }, { id: "b" }], queue: { waiting: 3, oldest_wait_seconds: 5, awaiting_approval: 1 } };
      if (path === "/system/kill-switch" && method === "POST") {
        bodies.push(body);
        return { scanning_halted: true, halted_at: null, halt_reason: "Client reported an outage" };
      }
      return undefined;
    });
    renderApp(<KillSwitch />, { permissions: ["targets:read", "scans:run"] });
    await userEvent.click(await screen.findByRole("button", { name: "Kill switch" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Halt all scanning?" }));
    expect(await dialog.findByText(/2 running scans/)).toBeInTheDocument();
    expect(dialog.getByText(/3 queued or approved/)).toBeInTheDocument();
    const halt = dialog.getByRole("button", { name: "Halt everything" });
    // The reason is shown to everyone until it resumes: it is asked for.
    expect(halt).toBeDisabled();
    await userEvent.type(dialog.getByRole("textbox", { name: "Why" }), "Client reported an outage");
    await userEvent.click(halt);
    await vi.waitFor(() => expect(bodies).toEqual([{ reason: "Client reported an outage" }]));
  });
});
