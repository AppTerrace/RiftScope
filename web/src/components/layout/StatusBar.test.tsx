/* The status bar's edition: what runs, and whether the license still needs
   activating on this installation. */
import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Entitlements } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { StatusBar } from "./StatusBar";

describe("StatusBar edition", () => {
  afterEach(() => vi.unstubAllGlobals());

  const serve = (e: Entitlements) =>
    stubApi((method, path) => (method === "GET" && path === "/system/entitlements" ? e : undefined));

  it("names the edition in force", async () => {
    serve(entitlements("standard", { activation: "activated" }));
    renderApp(<StatusBar />);
    expect(await screen.findByText("Standard")).toBeInTheDocument();
    expect(screen.queryByText(/not activated/)).not.toBeInTheDocument();
  });

  it("says the license is not activated, while that is pending and once it is overdue", async () => {
    serve(entitlements("professional", { activation: "pending", activation_days_left: 12 }));
    const { unmount } = renderApp(<StatusBar />);
    expect(await screen.findByText("Professional · not activated")).toBeInTheDocument();
    unmount();

    vi.unstubAllGlobals();
    serve(entitlements("community", { state: "unactivated", activation: "overdue", activation_days_left: 0 }));
    renderApp(<StatusBar />);
    expect(await screen.findByText("Community · not activated")).toBeInTheDocument();
  });
});
