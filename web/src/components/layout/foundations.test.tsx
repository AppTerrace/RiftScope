import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it } from "vitest";
import { vi } from "vitest";

import { ADMIN_PERMISSIONS, START_ACTIONS, targetPath } from "@/lib/nav";
import { recentItems, recentKindOf, rememberRecent } from "@/lib/recent";
import { NotAllowedPage } from "@/pages/NotAllowedPage";
import { ProtectedRoute } from "@/routes/ProtectedRoute";
import { renderApp, stubApi } from "@/test/harness";

import { CommandPalette } from "./CommandPalette";
import { HaltedLine } from "./HaltedLine";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { ThemeProvider } from "./ThemeProvider";

afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.clear();
});

const TESTER = { id: "u1", email: "t@example.test", name: "Priya", role: "Tester" } as never;

describe("the menu's rules", () => {
  it("gives a target its own address in Targets", () => {
    expect(targetPath("p1", "t1")).toBe("/targets/t1");
  });

  it("shows Admin to administrators and leads, not to testers or developers", () => {
    const tester = ["projects:read", "targets:read", "scans:run", "findings:triage", "ai:propose"];
    const developer = ["projects:read", "targets:read", "findings:fix", "ai:propose"];
    expect(ADMIN_PERMISSIONS.some((p) => tester.includes(p))).toBe(false);
    expect(ADMIN_PERMISSIONS.some((p) => developer.includes(p))).toBe(false);
    expect(ADMIN_PERMISSIONS).toContain("users:read");
  });
});

describe("a page the role may not open", () => {
  it("says so in place, keeping the address, instead of jumping to Home", () => {
    function Where() {
      return <span data-testid="where">{useLocation().pathname}</span>;
    }
    renderApp(
      <>
        <Routes>
          <Route
            path="/admin/users"
            element={
              <ProtectedRoute permission="users:read">
                <p>Users</p>
              </ProtectedRoute>
            }
          />
        </Routes>
        <Where />
      </>,
      { permissions: ["projects:read"], url: "/admin/users", user: TESTER },
    );
    expect(screen.getByText("This page is not available to a tester")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to Home" })).toHaveAttribute("href", "/");
    expect(screen.getByTestId("where")).toHaveTextContent("/admin/users");
    expect(screen.queryByText("Users")).not.toBeInTheDocument();
  });

  it("names nothing beyond what the role can see", () => {
    renderApp(<NotAllowedPage />, {
      user: { ...(TESTER as object), role: "ClientViewer" } as never,
    });
    expect(screen.getByText(/Your organization's projects, findings and reports/)).toBeInTheDocument();
  });
});

describe("scanning halted", () => {
  const halted = {
    scanning_halted: true,
    halted_at: "2026-11-26T14:02:00Z",
    halt_reason: "Client reported an outage",
    halted_by_name: "Daniel Reyes",
  };

  it("names who halted it and why, and offers Resume only to who may resume", async () => {
    stubApi(() => ({ ...halted, can_resume: false }));
    const { unmount } = renderApp(<HaltedLine />, { permissions: ["targets:read"] });
    const line = await screen.findByRole("status");
    expect(line).toHaveTextContent("Scanning halted");
    expect(line).toHaveTextContent("by Daniel Reyes");
    expect(line).toHaveTextContent("Client reported an outage");
    expect(within(line).queryByRole("button", { name: "Resume…" })).not.toBeInTheDocument();
    unmount();
    vi.unstubAllGlobals();

    const calls = stubApi((method) => (method === "POST" ? { ...halted, scanning_halted: false } : { ...halted, can_resume: true }));
    renderApp(<HaltedLine />, { permissions: ["targets:read"] });
    await userEvent.click(await screen.findByRole("button", { name: "Resume…" }));
    await userEvent.click(screen.getByRole("button", { name: "Resume scanning" }));
    await waitFor(() => expect(calls).toContain("POST /system/resume"));
  });

  it("says nothing while scanning runs", async () => {
    const calls = stubApi(() => ({ scanning_halted: false, halted_at: null, halt_reason: "" }));
    renderApp(<HaltedLine />, { permissions: ["targets:read"] });
    await waitFor(() => expect(calls).toContain("GET /system/scan-state"));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
});

describe("the command palette", () => {
  it("starts work the role may do, and recalls what was opened last", async () => {
    stubApi(() => []);
    rememberRecent({ kind: "target", label: "Patient portal", to: "/targets/t1" });
    renderApp(
      <ThemeProvider>
        <CommandPalette open onOpenChange={() => {}} />
      </ThemeProvider>,
      { permissions: ["scans:run", "findings:write", "targets:read"] },
    );
    expect(await screen.findByText("New scan…")).toBeInTheDocument();
    expect(screen.getByText("Add a finding by hand…")).toBeInTheDocument();
    expect(screen.queryByText("New project…")).not.toBeInTheDocument();
    expect(screen.getByText("Patient portal")).toBeInTheDocument();
  });

  it("looks up reports on the server, including older matches outside the recent list", async () => {
    const calls = stubApi((_m, path) =>
      path === "/reports?q=oldest&limit=20"
        ? [{ id: "old", project_id: "p", title: "Oldest annual report", project_name: "Archive" }]
        : [],
    );
    renderApp(
      <ThemeProvider>
        <CommandPalette open onOpenChange={() => {}} />
      </ThemeProvider>,
      { permissions: ["reports:read"] },
    );
    await userEvent.type(screen.getByRole("combobox"), "oldest");
    expect(await screen.findByText("Oldest annual report")).toBeInTheDocument();
    expect(calls).toContain("GET /reports?q=oldest&limit=20");
  });

  it("offers every finding that matches what was typed", async () => {
    stubApi((_m, path) => (path.startsWith("/findings") ? { items: [], total: 0 } : []));
    renderApp(
      <ThemeProvider>
        <CommandPalette open onOpenChange={() => {}} />
      </ThemeProvider>,
      { permissions: ["findings:read"] },
    );
    await userEvent.type(screen.getByRole("combobox"), "redirect");
    expect(await screen.findByText("All findings matching “redirect”")).toBeInTheDocument();
  });
});

describe("recently opened", () => {
  it("keeps the last records, newest first, without repeats", () => {
    rememberRecent({ kind: "target", label: "A", to: "/targets/a" });
    rememberRecent({ kind: "finding", label: "B", to: "/findings/b" });
    rememberRecent({ kind: "target", label: "A", to: "/targets/a" });
    expect(recentItems().map((r) => r.label)).toEqual(["A", "B"]);
    expect(recentKindOf("/findings/rules")).toBeNull();
    expect(recentKindOf("/scans/s1")).toBe("scan");
  });

  it("lists the start actions in a fixed order", () => {
    expect(START_ACTIONS.map((a) => a.key)).toEqual(["s", "t", "p", "f", "r"]);
  });
});

describe("keyboard shortcuts", () => {
  it("lists walking the findings for whoever reads them", () => {
    renderApp(<ShortcutsDialog open onOpenChange={() => {}} />, { permissions: ["findings:read"] });
    expect(screen.getByText("Next finding in the list")).toBeInTheDocument();
    expect(screen.getByText("Previous finding in the list")).toBeInTheDocument();
  });

  it("leaves them out for whoever cannot", () => {
    renderApp(<ShortcutsDialog open onOpenChange={() => {}} />, { permissions: ["projects:read"] });
    expect(screen.queryByText("Next finding in the list")).not.toBeInTheDocument();
  });
});
