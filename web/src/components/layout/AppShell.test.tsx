import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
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

function renderShell(user: Me, page = <p>Overview page</p>) {
  stubApi(() => undefined);
  const auth: AuthValue = { user, isLoading: false, can: () => false, refetch: vi.fn(), logout: vi.fn() };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <ThemeProvider>
          <TooltipProvider>
            <MemoryRouter>
              <Routes>
                <Route element={<AppShell />}>
                  <Route index element={page} />
                </Route>
              </Routes>
            </MemoryRouter>
          </TooltipProvider>
        </ThemeProvider>
      </AuthContext>
    </QueryClientProvider>,
  );
}

describe("AppShell · account menu", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens the change-password dialog", async () => {
    renderShell(ME);
    await userEvent.click(screen.getByRole("button", { name: "Account menu" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Change password" }));
    expect(await screen.findByRole("dialog", { name: "Change password" })).toBeInTheDocument();
    expect(screen.getByLabelText("Current password")).toBeInTheDocument();
  });

  it("offers no password change to an account that signs in with SSO only", async () => {
    renderShell({ ...ME, has_password: false, sso_linked: true });
    await userEvent.click(screen.getByRole("button", { name: "Account menu" }));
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
    expect(screen.getByRole("button", { name: "Account menu" })).toBeInTheDocument();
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
    expect(screen.getByRole("button", { name: "Account menu" })).toBeInTheDocument();
    vi.restoreAllMocks();
  });
});
