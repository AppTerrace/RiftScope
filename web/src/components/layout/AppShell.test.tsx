import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TooltipProvider } from "@/components/ui";
import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import { lazyPage } from "@/lib/lazyPage";
import type { Me } from "@/lib/types";
import { stubApi } from "@/test/harness";
import { AppShell } from "./AppShell";
import { ThemeProvider } from "./ThemeProvider";

const ME = { id: "u1", email: "ana@example.test", name: "Ana", role: "Lead", has_password: true } as Me;

function renderShell(
  user: Me,
  page = <p>Overview page</p>,
  permissions: string[] = [],
  respond: Parameters<typeof stubApi>[0] = () => undefined,
  url = "/",
) {
  const calls = stubApi(respond);
  const auth: AuthValue = {
    user,
    isLoading: false,
    can: (p) => permissions.includes(p),
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <ThemeProvider>
          <TooltipProvider>
            <MemoryRouter initialEntries={[url]}>
              <Routes>
                <Route element={<AppShell />}>
                  <Route index element={page} />
                  <Route path="*" element={page} />
                </Route>
              </Routes>
            </MemoryRouter>
          </TooltipProvider>
        </ThemeProvider>
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

describe("AppShell · account menu", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens the change-password dialog", async () => {
    renderShell(ME);
    await userEvent.click(screen.getByRole("button", { name: /^Account menu/ }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Change password" }));
    expect(await screen.findByRole("dialog", { name: "Change password" })).toBeInTheDocument();
    expect(screen.getByLabelText("Current password")).toBeInTheDocument();
  });

  it("offers no password change to an account that signs in with SSO only", async () => {
    renderShell({ ...ME, has_password: false, sso_linked: true });
    await userEvent.click(screen.getByRole("button", { name: /^Account menu/ }));
    expect(await screen.findByRole("menuitem", { name: "Sign out" })).toBeInTheDocument();
    expect(screen.queryByRole("menuitem", { name: "Change password" })).not.toBeInTheDocument();
  });
});

describe("AppShell · a page fetched when first opened", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("keeps the shell on screen while the page's code arrives", async () => {
    let arrive: () => void = () => {};
    const Page = lazyPage(() => new Promise((resolve) => (arrive = () => resolve(() => <p>Audit page</p>))));
    renderShell(ME, <Page />);
    expect(screen.getByRole("navigation", { name: "Breadcrumb" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Account menu/ })).toBeInTheDocument();
    expect(screen.getByRole("main")).toHaveTextContent("Loading");
    arrive();
    expect(await screen.findByText("Audit page")).toBeInTheDocument();
  });

  it("says so, with a way to reload, when the code cannot be fetched", async () => {
    // React reports the caught error on the console; that is expected here.
    vi.spyOn(console, "error").mockImplementation(() => {});
    // What a stale shell gets after an upgrade: the file it names is gone.
    const Page = lazyPage(() => Promise.reject(new TypeError("Failed to fetch dynamically imported module")));
    renderShell(ME, <Page />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("This page couldn't be loaded");
    expect(alert).toHaveTextContent("Failed to fetch dynamically imported module");
    expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Account menu/ })).toBeInTheDocument();
    vi.restoreAllMocks();
  });
});

describe("AppShell · menu and header", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows who is signed in, and their role, at the top right", () => {
    renderShell(ME);
    const account = screen.getByRole("button", { name: /^Account menu/ });
    expect(within(account).getByText("Ana")).toBeInTheDocument();
    expect(within(account).getByText("Lead")).toBeInTheDocument();
  });

  it("names a client viewer's role in words", () => {
    renderShell({ ...ME, role: "ClientViewer" } as Me);
    expect(within(screen.getByRole("button", { name: /^Account menu/ })).getByText("Client viewer")).toBeInTheDocument();
  });

  it("keeps the admin pages behind one Admin entry, for whoever can open one of them", () => {
    renderShell(ME, undefined, ["users:read", "projects:read"]);
    const menu = screen.getByRole("navigation", { name: "Primary" });
    expect(within(menu).getByRole("link", { name: /^Projects/ })).toHaveAttribute("href", "/projects");
    expect(screen.getByRole("link", { name: /^Admin/ })).toHaveAttribute("href", "/admin");
    expect(screen.queryByRole("link", { name: /^Users/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^Design system/ })).not.toBeInTheDocument();
  });

  it("shows no Admin entry to someone who can open none of its pages", () => {
    renderShell(ME, undefined, ["projects:read"]);
    expect(screen.queryByRole("link", { name: /^Admin/ })).not.toBeInTheDocument();
  });

  it("opens the menu, with its names, from the header on a phone", async () => {
    renderShell(ME, undefined, ["projects:read"]);
    await userEvent.click(screen.getByRole("button", { name: "Open menu" }));
    const drawer = await screen.findByRole("dialog");
    expect(within(drawer).getByRole("link", { name: /^Home/ })).toHaveAttribute("href", "/");
    expect(within(drawer).getByRole("link", { name: /^Projects/ })).toBeInTheDocument();
    await userEvent.click(within(drawer).getByRole("button", { name: "Close menu" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});

describe("AppShell · the Findings badge", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("counts a client viewer's confirmed open findings, not those awaiting review", async () => {
    const calls = renderShell({ ...ME, role: "ClientViewer" } as Me, undefined, ["findings:read"], (_m, path) =>
      path.startsWith("/findings/summary")
        ? { total: 70, by_severity: {}, by_status: { open: 55, confirmed: 4, assigned: 1, reopened: 1, closed: 9 } }
        : undefined,
    );
    const findings = screen.getAllByRole("link", { name: /Findings/ })[0]!;
    expect(await within(findings).findByText("6")).toBeInTheDocument();
    expect(calls.some((c) => c.startsWith("GET /findings/views"))).toBe(false);
  });

  it("counts open work for the team", async () => {
    renderShell(ME, undefined, ["findings:read"], (_m, path) =>
      path.startsWith("/findings/views") ? { open: 61, mine: 2 } : undefined,
    );
    const findings = screen.getAllByRole("link", { name: /Findings/ })[0]!;
    expect(await within(findings).findByText("61")).toBeInTheDocument();
  });
});

describe("AppShell · the trail", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks nothing about a record the role may not read", async () => {
    const calls = renderShell(
      { ...ME, role: "ClientViewer" } as Me,
      <p>Not available</p>,
      ["findings:read", "projects:read"],
      () => undefined,
      "/targets/t1",
    );
    expect(await screen.findByText("Not available")).toBeInTheDocument();
    expect(calls.some((c) => c.startsWith("GET /targets/t1"))).toBe(false);
  });

  it("names a target for whoever may read it", async () => {
    const calls = renderShell(ME, <p>Target page</p>, ["targets:read"], (_m, path) =>
      path === "/targets/t1" ? { id: "t1", label: "Patient portal", hostname: "portal.example" } : undefined,
    "/targets/t1");
    expect(await screen.findByText("Patient portal")).toBeInTheDocument();
    expect(calls).toContain("GET /targets/t1");
  });
});
