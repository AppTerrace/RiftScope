/* A web target's page, in tabs: what was run and found beside the gate
   (Overview), what was tested (Coverage), its audit trail (Activity), and how
   it is scanned (Settings). Only the open tab asks the API for anything. */
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { TargetPage } from "./TargetPage";

class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const WEB = {
  id: "t1",
  project_id: "p1",
  project_name: "Q4 Assessment",
  project_status: "active",
  window_open: true,
  type: "web",
  label: "Shop",
  base_url: "https://shop.example",
  hostname: "shop.example",
  status: "ready",
  verification_status: "verified",
  verification_method: "dns_txt",
  verified_at: "2026-10-01T00:00:00Z",
  letter_document_id: null,
  created_at: "2026-10-01T00:00:00Z",
  auth_kind: "none",
  tech_stack: "generic",
  actionable: true,
  gate_reasons: [],
  scan_settings: {},
} as unknown as TargetRow;

function serve(url = "/projects/p1/targets/t1") {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const calls = stubApi((method, path) => {
    if (method !== "GET") return undefined;
    if (path === "/targets/t1") return WEB;
    if (/^\/targets\/t1\/(scans|findings|schedules|pentests|attempts|specs|flows)/.test(path)) return [];
    return undefined;
  });
  renderApp(
    <Routes>
      <Route path="/projects/:projectId/targets/:targetId" element={<TargetPage />} />
    </Routes>,
    {
      permissions: ["targets:read", "targets:manage", "scans:run", "findings:read", "audit:read"],
      url,
    },
  );
  return calls;
}

describe("a web target's page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens on what was run and found, beside the gate — the settings a tab away", async () => {
    const calls = serve();
    expect(await screen.findByRole("heading", { name: "Scans" })).toBeInTheDocument();
    for (const present of ["Findings", "Gate", "Verification"]) {
      expect(screen.getByRole("heading", { name: present })).toBeInTheDocument();
    }
    for (const elsewhere of ["Test coverage", "Activity", "Login", "This target", "Function catalog", "Flows", "Delete target"]) {
      expect(screen.queryByRole("heading", { name: elsewhere })).not.toBeInTheDocument();
    }
    expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual(["Overview", "Coverage", "Activity", "Settings"]);
    // The settings' panels were not mounted, so they asked for nothing.
    expect(calls.some((c) => /\/specs|\/flows/.test(c))).toBe(false);
  });

  it("keeps the login, scan settings, catalog, flows and Delete under Settings", async () => {
    serve();
    await userEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    for (const present of ["Login", "This target", "Function catalog", "Flows", "Delete target"]) {
      expect(await screen.findByRole("heading", { name: present })).toBeInTheDocument();
    }
    expect(screen.queryByRole("heading", { name: "Scans" })).not.toBeInTheDocument();
  });

  it("opens the tab the address names", async () => {
    serve("/projects/p1/targets/t1?tab=activity");
    expect(await screen.findByRole("heading", { name: "Activity" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Activity" })).toHaveAttribute("aria-selected", "true");
  });
});
