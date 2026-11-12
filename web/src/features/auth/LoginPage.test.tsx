import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { takeSsoReturn } from "@/lib/nav";
import { renderApp, stubApi } from "@/test/harness";
import { LoginPage } from "./LoginPage";

describe("LoginPage · single sign-on", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  it("keeps the page that asked for the sign-in before leaving for the identity provider", async () => {
    stubApi((_method, path) =>
      path === "/auth/config"
        ? { password_login_enabled: true, oidc_enabled: true, oidc_provider_name: "Okta" }
        : undefined,
    );
    // jsdom cannot follow the link; the click is all this test needs.
    const stay = (e: Event) => e.preventDefault();
    document.addEventListener("click", stay);
    // The guard's redirect, as ProtectedRoute makes it after a session ends.
    renderApp(<LoginPage />, { url: { pathname: "/login", state: { from: "/findings?sev=high" } } });
    const sso = await screen.findByRole("link", { name: "Continue with Okta" });
    expect(sso).toHaveAttribute("href", "/api/auth/oidc/login");
    await userEvent.click(sso);
    document.removeEventListener("click", stay);
    expect(takeSsoReturn()).toBe("/findings?sev=high");
  });
});
