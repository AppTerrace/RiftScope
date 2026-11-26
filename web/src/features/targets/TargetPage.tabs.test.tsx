/* A web target's page, in tabs: its results and what to do next (Overview),
   its findings, its runs (pentest, scans, schedules), what was tested
   (Coverage), how it is verified and scanned (Settings), and its audit trail
   (Activity). Only the open tab asks the API for anything of its own. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { TargetRow } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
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

function serve(url = "/projects/p1/targets/t1", over: (path: string) => unknown = () => undefined) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const calls = stubApi((method, path) => {
    if (method !== "GET") return undefined;
    const custom = over(path);
    if (custom !== undefined) return custom;
    if (path === "/targets/t1") return WEB;
    if (/^\/targets\/t1\/(scans|findings|schedules|pentests|attempts|specs|flows)/.test(path)) return [];
    return undefined;
  });
  renderApp(
    <Routes>
      <Route path="/projects/:projectId/targets/:targetId" element={<TargetPage />} />
    </Routes>,
    {
      permissions: ["targets:read", "targets:manage", "scans:run", "findings:read", "audit:read", "projects:read"],
      url,
    },
  );
  return calls;
}

/** The tabs as a screen reader names them: a count is said with its noun. */
const tabNames = () => screen.getAllByRole("tab").map((t) => t.getAttribute("aria-label") ?? t.textContent);

describe("a web target's page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens on its results and what to do next — the panels a tab away", async () => {
    const calls = serve();
    expect(await screen.findByRole("heading", { name: "Risk now" })).toBeInTheDocument();
    for (const present of ["Latest results", "Open findings, most urgent first", "Recent runs", "Next steps", "Authorization"]) {
      expect(screen.getByRole("heading", { name: present })).toBeInTheDocument();
    }
    for (const elsewhere of [
      "Scans",
      "Findings",
      "Schedules",
      "Gate",
      "Verification",
      "Activity",
      "Login",
      "This target",
      "Function catalog",
      "Flows",
    ]) {
      expect(screen.queryByRole("heading", { name: elsewhere })).not.toBeInTheDocument();
    }
    expect(await screen.findByRole("tab", { name: "Runs, 0" })).toBeInTheDocument();
    expect(tabNames()).toEqual(["Overview", "Findings, 0 open", "Runs, 0", "Coverage", "Settings", "Activity"]);
    // One state in the header, in place of the Verified, READY and Actionable badges.
    expect(screen.getByText("Ready to scan")).toBeInTheDocument();
    expect(screen.queryByText("Actionable")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /New scan/ })).toBeInTheDocument();
    // The settings' panels were not mounted, so they asked for nothing.
    expect(calls.some((c) => /\/specs|\/flows|\/attempts/.test(c))).toBe(false);
  });

  it("says why it can be scanned from the ⓘ in its state", async () => {
    serve();
    await userEvent.click(await screen.findByRole("button", { name: "Why this target can be scanned" }));
    expect(
      within(screen.getByRole("dialog", { name: "Why this target can be scanned" })).getByText(
        "Every authorization check passes.",
      ),
    ).toBeInTheDocument();
  });

  it("keeps the findings, and the pentest, scans and schedules, a tab each", async () => {
    serve();
    await userEvent.click(await screen.findByRole("tab", { name: /^Findings/ }));
    expect(await screen.findByRole("heading", { name: "Findings" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Risk now" })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("tab", { name: /^Runs/ }));
    for (const present of ["Pentest", "Scans", "Schedules"]) {
      expect(await screen.findByRole("heading", { name: present })).toBeInTheDocument();
    }
  });

  it("keeps ownership, the login, scan settings, catalog and flows under Settings", async () => {
    serve();
    await userEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    for (const present of ["Verification", "Login", "This target", "Function catalog", "Flows"]) {
      expect(await screen.findByRole("heading", { name: present })).toBeInTheDocument();
    }
    expect(screen.queryByRole("heading", { name: "Risk now" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Delete target" })).not.toBeInTheDocument();
  });

  it("puts one line in place of each setting the edition lacks", async () => {
    serve("/projects/p1/targets/t1?tab=settings", (path) =>
      path === "/system/entitlements" ? entitlements("community") : undefined,
    );
    const panel = async (name: string) =>
      within((await screen.findByRole("heading", { name })).closest("section")!);
    expect(await (await panel("Login")).findByText("Authenticated scanning needs Standard.")).toBeInTheDocument();
    expect(await (await panel("Function catalog")).findByText("Function catalogs need Professional.")).toBeInTheDocument();
    expect(await (await panel("Flows")).findByText("Flows need Standard.")).toBeInTheDocument();
    for (const gone of ["Build catalog", "Upload recording"]) {
      expect(screen.queryByRole("button", { name: new RegExp(gone) })).not.toBeInTheDocument();
    }
    expect(screen.queryByLabelText("Name of the flow")).not.toBeInTheDocument();
    // Each points to where the edition is changed.
    for (const link of screen.getAllByRole("link", { name: "Licensing" })) {
      expect(link).toHaveAttribute("href", "/admin/licensing");
    }
  });

  it("keeps a flow recorded before, readable, whatever the edition", async () => {
    serve("/projects/p1/targets/t1?tab=settings", (path) =>
      path === "/system/entitlements"
        ? entitlements("community")
        : path === "/targets/t1/flows"
          ? [{ id: "fl1", name: "Checkout", status: "recorded", recording: { steps: 4 }, chain: [], tests: [], marks: {} }]
          : undefined,
    );
    expect(await screen.findByText("Checkout")).toBeInTheDocument();
    expect(screen.queryByText("Flows need Standard.")).not.toBeInTheDocument();
  });

  it("deletes the target from More actions, after asking", async () => {
    const calls = serve();
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Delete target…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Delete this target?" }));
    expect(dialog.getByRole("button", { name: "Delete target" })).toBeInTheDocument();
    expect(calls).not.toContain("DELETE /targets/t1");
  });

  it("opens the tab the address names", async () => {
    serve("/projects/p1/targets/t1?tab=activity");
    expect(await screen.findByRole("heading", { name: "Activity" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Activity" })).toHaveAttribute("aria-selected", "true");
  });
});
