import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import { apiError, stubApi } from "@/test/harness";
import { AuthProvider } from "./AuthContext";
import { useAuth } from "./useAuth";

const ME = { id: "u1", email: "ana@example.com", name: "Ana", role: "Lead", permissions: ["projects:read"] };

function Account() {
  const { user, logout } = useAuth();
  return user ? (
    <button type="button" onClick={() => void logout()}>
      Sign out {user.email}
    </button>
  ) : (
    <p>Signed out</p>
  );
}

function renderAccount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["projects"], [{ id: "p1" }]);
  render(
    <QueryClientProvider client={client}>
      <AuthProvider>
        <Account />
      </AuthProvider>
    </QueryClientProvider>,
  );
  return client;
}

describe("AuthProvider · sign out", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("tells the user when signing out failed, and keeps them signed in", async () => {
    stubApi((method, path) => {
      if (path === "/auth/me") return ME;
      if (path === "/auth/logout" && method === "POST") return apiError(503, "Service unavailable");
      return undefined;
    });
    const client = renderAccount();
    await userEvent.click(await screen.findByRole("button", { name: /Sign out/ }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't sign out", tone: "error" }),
      ),
    );
    expect(screen.getByRole("button", { name: /Sign out/ })).toBeInTheDocument();
    expect(client.getQueryData(["projects"])).toBeDefined();
  });

  it("signs out and drops what the user had loaded", async () => {
    stubApi((method, path) => {
      if (path === "/auth/me") return ME;
      if (path === "/auth/logout" && method === "POST") return new Response(null, { status: 204 });
      return undefined;
    });
    const client = renderAccount();
    await userEvent.click(await screen.findByRole("button", { name: /Sign out/ }));
    expect(await screen.findByText("Signed out")).toBeInTheDocument();
    expect(client.getQueryData(["projects"])).toBeUndefined();
  });
});
