import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { takeSsoReturn } from "@/lib/nav";
import { apiError, renderApp, stubApi } from "@/test/harness";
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

const CONFIG = { password_login_enabled: true, oidc_enabled: false, oidc_provider_name: "" };
const ME = {
  id: "u1",
  email: "ana@example.test",
  name: "Ana",
  role: "Tester",
  is_active: true,
  has_password: true,
  sso_linked: false,
  last_login_at: null,
  created_at: "",
  organization_id: null,
  organization_name: null,
  permissions: [],
};

function accepted(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 202, headers: { "content-type": "application/json" } });
}

describe("LoginPage · a second factor", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  it("asks for the code after the password, and signs in only once it is right", async () => {
    const bodies: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/auth/config") return CONFIG;
      if (method === "POST" && path === "/auth/login") return accepted({ second_step: "code" });
      if (method === "POST" && path === "/auth/login/second-factor") {
        bodies.push(body);
        return ME;
      }
      return undefined;
    });
    renderApp(<LoginPage />, { url: "/login" });
    await userEvent.type(await screen.findByLabelText("Work email"), "ana@example.test");
    await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("heading", { name: "Enter your code" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    await vi.waitFor(() => expect(bodies).toEqual([{ code: "123456" }]));
    expect(calls).toEqual(["GET /auth/config", "POST /auth/login", "POST /auth/login/second-factor"]);
  });

  it("goes on to the page kept before the identity provider, once the code is right", async () => {
    stubApi((method, path) => {
      if (path === "/auth/config") return CONFIG;
      if (method === "POST" && path === "/auth/login/second-factor") return ME;
      return undefined;
    });
    sessionStorage.setItem("rs-sso-return", "/findings?sev=high");
    renderApp(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/findings" element={<p>The findings</p>} />
      </Routes>,
      { url: "/login?step=code" },
    );
    await userEvent.type(screen.getByLabelText("Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByText("The findings")).toBeInTheDocument();
    expect(sessionStorage.getItem("rs-sso-return")).toBeNull();
  });

  it("starts at the code when the identity provider sent the browser back for it", async () => {
    stubApi((_method, path) => (path === "/auth/config" ? CONFIG : undefined));
    renderApp(<LoginPage />, { url: "/login?step=code" });
    expect(screen.getByRole("heading", { name: "Enter your code" })).toBeInTheDocument();
    expect(screen.getByLabelText("Code")).toHaveAccessibleDescription(
      expect.stringContaining("From your authenticator app, or a recovery code"),
    );
  });

  it("keeps the code step after a wrong code, and starts again when the sign-in expired", async () => {
    let answer: Response = apiError(401, "That code is not right, or it was used already");
    stubApi((method, path) => {
      if (path === "/auth/config") return CONFIG;
      if (method === "POST" && path === "/auth/login/second-factor") return answer;
      return undefined;
    });
    renderApp(<LoginPage />, { url: "/login?step=code" });
    await userEvent.type(screen.getByLabelText("Code"), "000000");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That code is not right");
    expect(screen.getByLabelText("Code")).toHaveValue("");

    answer = apiError(401, { code: "second_step_expired", message: "The sign-in has expired. Start again." });
    await userEvent.type(screen.getByLabelText("Code"), "111111");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "Sign in to RiftScope" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("The sign-in has expired. Start again.");
  });

  it("offers a SAML provider beside OpenID Connect", async () => {
    stubApi((_method, path) =>
      path === "/auth/config"
        ? { ...CONFIG, oidc_enabled: true, oidc_provider_name: "Okta", saml_enabled: true, saml_provider_name: "Entra ID" }
        : undefined,
    );
    renderApp(<LoginPage />, { url: "/login" });
    expect(await screen.findByRole("link", { name: "Continue with Entra ID" })).toHaveAttribute(
      "href",
      "/api/auth/saml/login",
    );
    expect(screen.getByRole("link", { name: "Continue with Okta" })).toHaveAttribute("href", "/api/auth/oidc/login");
  });

  it("says why a provider refused, in words", async () => {
    stubApi((_method, path) => (path === "/auth/config" ? CONFIG : undefined));
    renderApp(<LoginPage />, { url: "/login?error=sso_no_group" });
    expect(await screen.findByRole("alert")).toHaveTextContent("None of your groups gives access to RiftScope.");
  });
});

describe("LoginPage · a forgotten password", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says whom to ask, and nothing about who the page is for", async () => {
    stubApi((_method, path) =>
      path === "/auth/config"
        ? { password_login_enabled: true, oidc_enabled: false, oidc_provider_name: "" }
        : undefined,
    );
    renderApp(<LoginPage />, { url: "/login" });
    expect(await screen.findByText("Forgot your password? Ask your administrator.")).toBeInTheDocument();
    expect(screen.queryByText(/For authorized testers/)).not.toBeInTheDocument();
  });
});
