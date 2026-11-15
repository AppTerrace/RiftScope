import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { GuidePage } from "./GuidePage";

const ROLES = [
  { role: "Admin", permissions: ["findings:read", "users:read"] },
  { role: "ClientViewer", permissions: ["findings:read"] },
];

describe("GuidePage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the role matrix to someone who may read roles", async () => {
    const calls = stubApi((_m, path) => (path === "/roles" ? ROLES : undefined));
    renderApp(<GuidePage />, {
      permissions: ["users:read", "findings:read"],
      url: "/guide",
      user: { role: "Admin", permissions: ["findings:read", "users:read"] } as Me,
    });

    expect(await screen.findByText("Role matrix")).toBeInTheDocument();
    expect(calls).toContain("GET /roles");
    expect(screen.getByText("How an assessment works")).toBeInTheDocument();
    // Staff can open the pages a stage names; the organizations page is not theirs here.
    expect(screen.getByRole("link", { name: /Findings/ })).toHaveAttribute("href", "/findings");
    expect(screen.queryByRole("link", { name: /Organization/ })).not.toBeInTheDocument();
  });

  it("shows a client only their own access, without asking for the roles it may not read", () => {
    const calls = stubApi(() => undefined);
    renderApp(<GuidePage />, {
      permissions: ["findings:read"],
      url: "/guide",
      user: { role: "ClientViewer", permissions: ["findings:read"] } as Me,
    });

    expect(screen.getByText("Your access")).toBeInTheDocument();
    expect(screen.queryByText("Role matrix")).not.toBeInTheDocument();
    expect(screen.getByText("If you are a client")).toBeInTheDocument();
    expect(calls).not.toContain("GET /roles");
  });
});
