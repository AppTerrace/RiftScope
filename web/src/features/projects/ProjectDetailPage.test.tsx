import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { Project } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { ProjectDetailPage } from "./ProjectDetailPage";

const project = (over: Partial<Project> = {}): Project => ({
  id: "p1",
  organization_id: "o1",
  organization_name: "Acme",
  name: "Q4 Assessment",
  description: "",
  pic: "",
  status: "active",
  criticality: "medium",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2027-01-01T00:00:00Z",
  roe_document: { id: "d1", filename: "roe.pdf", size: 1200, sha256: "ab".repeat(32) } as Project["roe_document"],
  roe_signed_by: "A. Signer",
  roe_signed_on: "2026-01-01",
  allow_destructive: false,
  destructive_authorized_by: null,
  destructive_authorized_at: null,
  window_open: true,
  created_at: "2026-01-01T00:00:00Z",
  ...over,
});

function serve(initial: Project, extra: (method: string, path: string) => unknown = () => undefined) {
  let current = initial;
  return stubApi((method, path) => {
    const custom = extra(method, path);
    if (custom !== undefined) return custom;
    if (path === "/projects/p1" && method === "GET") return current;
    if (path === "/projects/p1/targets") return [];
    if (path === "/projects/p1/reports") return [];
    if (path === "/projects/p1/activate" && method === "POST") return (current = { ...current, status: "active" });
    return undefined;
  });
}

const renderPage = (permissions: string[]) =>
  renderApp(
    <Routes>
      <Route path="/projects/:id" element={<ProjectDetailPage />} />
    </Routes>,
    { permissions, url: "/projects/p1" },
  );

const count = (calls: string[], call: string) => calls.filter((c) => c === call).length;

describe("ProjectDetailPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("leaves the targets out for someone without targets:read, and never asks for them", async () => {
    const calls = serve(project());
    renderPage(["projects:read", "findings:read", "reports:read"]);
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Targets" })).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /projects/p1/targets");
  });

  it("shows the window with its time zone, and in UTC on hover", async () => {
    serve(project({ window_start: "2026-01-01T09:30:00Z" }));
    renderPage(["projects:read"]);
    const opens = (await screen.findByText("Window opens")).parentElement!;
    const shown = within(opens).getByTitle("2026-01-01 09:30 UTC");
    // The zone is the test machine's; what matters is that one is named.
    expect(shown).toHaveTextContent(/:30:00.* (GMT[+-][\d:]+|[A-Z]{3,5})$/);
  });

  it("shows the targets to someone who may read them", async () => {
    const calls = serve(project());
    renderPage(["projects:read", "targets:read", "reports:read"]);
    expect(await screen.findByRole("heading", { name: "Targets" })).toBeInTheDocument();
    await vi.waitFor(() => expect(calls).toContain("GET /projects/p1/targets"));
  });

  it("refetches the targets after activation, since each target's gate depends on the project", async () => {
    const calls = serve(project({ status: "draft" }));
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Activate" }));
    await vi.waitFor(() => expect(count(calls, "GET /projects/p1/targets")).toBe(1));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Activate" }));
    await vi.waitFor(() => expect(count(calls, "GET /projects/p1/targets")).toBe(2));
  });

  it("says so when closing fails, and keeps the confirmation open", async () => {
    serve(project(), (method, path) =>
      path === "/projects/p1/close" && method === "POST" ? apiError(409, "A scan is still running") : undefined,
    );
    renderPage(["projects:read", "projects:manage", "targets:read"]);
    await userEvent.click(await screen.findByRole("button", { name: "Close" }));
    await userEvent.click(screen.getByRole("button", { name: "Close project" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't close the project", description: "A scan is still running" }),
      ),
    );
    expect(screen.getByRole("dialog", { name: "Close project?" })).toBeInTheDocument();
  });
});
