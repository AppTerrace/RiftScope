import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { ScanRow } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { KillSwitch } from "./KillSwitch";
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

  it("opens a scan from the target's scan history without a mouse", async () => {
    api();
    renderApp(<ScansPanel targetId="t1" />, { permissions: ["targets:read"] });
    await screen.findByRole("button", { name: /^Open scan details: Full, Active, Completed/ });
    await openByKeyboard(/^Open scan details/);
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });

  it("opens a scan from the dashboard without a mouse", async () => {
    api();
    renderApp(<ScansDashboardPage />, { permissions: ["targets:read"], url: "/scans" });
    await screen.findByRole("button", { name: "Open scan details: shop.example, Full, Completed" });
    await openByKeyboard(/^Open scan details/);
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });
});

describe("scan detail · an engine stopped at its time limit", () => {
  afterEach(() => vi.unstubAllGlobals());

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
    renderApp(<ScansPanel targetId="t1" />, { permissions: ["targets:read"] });
    await userEvent.click(await screen.findByRole("button", { name: /^Open scan details/ }));
    const dialog = await screen.findByRole("dialog");

    expect(await within(dialog).findByText("Partial results")).toBeInTheDocument();
    expect(within(dialog).getByText(/the nuclei engine reached its time limit/)).toBeInTheDocument();
    const detail = within(dialog).getByText(/partial: stopped at its 900 s time limit, 62% through/);
    expect(detail).toHaveClass("text-sev-medium");
    expect(detail).not.toHaveClass("text-danger");
    const refused = within(dialog).getByText(/3 out-of-scope connections blocked by the scope proxy/);
    expect(refused).toHaveClass("text-fg-subtle");
    expect(refused).toHaveTextContent("app.example:43800");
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
    renderApp(<ScansPanel targetId="t1" />, { permissions: ["targets:read"] });
    await userEvent.click(await screen.findByRole("button", { name: /^Open scan details/ }));
    const dialog = await screen.findByRole("dialog");

    // The run itself reads as a run that finished; what was left out is said beside it.
    const detail = await within(dialog).findByText(/9904 templates run/);
    expect(detail).not.toHaveClass("text-danger");
    const held = within(dialog).getByText(/232 HTTP template\(s\) were not run/);
    expect(held).toHaveClass("text-fg-subtle");
  });
});

describe("KillSwitch", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says so when resuming fails", async () => {
    stubApi((method, path) => {
      if (path === "/system/scan-state") return { scanning_halted: true, halted_at: null, halt_reason: "client asked" };
      if (path === "/system/resume" && method === "POST") return apiError(403, "Not allowed");
      return undefined;
    });
    renderApp(<KillSwitch />, { permissions: ["targets:read", "scans:run"] });
    await userEvent.click(await screen.findByRole("button", { name: "Resume scanning" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't resume", description: "Not allowed", tone: "error" }),
      ),
    );
  });
});
