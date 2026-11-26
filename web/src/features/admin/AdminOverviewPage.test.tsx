import { screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { User } from "@/lib/types";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { AdminOverviewPage } from "./AdminOverviewPage";

const ADMIN = ["orgs:manage", "users:read", "audit:read", "scans:run", "ai:propose", "system:manage"];

const people = [
  { id: "1", name: "Ana", role: "Admin", is_active: true, organization_id: null },
  { id: "2", name: "Bo", role: "Tester", is_active: true, organization_id: null },
  { id: "3", name: "Cy", role: "Tester", is_active: true, organization_id: null },
  { id: "4", name: "Di", role: "ClientViewer", is_active: true, organization_id: null },
] as unknown as User[];

function serve() {
  const community = entitlements("community");
  community.limits = { ...community.limits, seats: { used: 3, max: 2 } };
  stubApi((method, path) => {
    if (method === "GET" && path === "/system/entitlements") return community;
    if (method === "GET" && path === "/users") return people;
    return undefined;
  });
}

describe("AdminOverviewPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says how each area stands in one line, and which need an admin", async () => {
    serve();
    renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    const areas = screen.getByRole("list", { name: "Admin areas" });
    const users = await within(areas).findByText(/3 of 2 tester seats in use/);
    expect(users).toHaveTextContent("1 client viewer without an organization sees nothing");
    expect(within(areas).getByText("Over the limit")).toBeInTheDocument();
    expect(await screen.findByText(/1 area needs an admin/)).toBeInTheDocument();
    expect(within(areas).getByRole("link", { name: "Manage users" })).toHaveAttribute("href", "/admin/users");
  });

  it("lists once what the edition lacks, for whoever manages the license", async () => {
    serve();
    renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    const missing = await screen.findByRole("list", { name: "Features this edition lacks" });
    expect(within(missing).getByText("Notifications")).toBeInTheDocument();
    expect(within(missing).getByText("Authenticated scanning")).toBeInTheDocument();
  });

  it("shows a lead only the areas they can open", async () => {
    serve();
    renderApp(<AdminOverviewPage />, {
      permissions: ["users:read", "audit:read", "projects:manage", "ai:approve", "scans:run"],
    });
    const areas = screen.getByRole("list", { name: "Admin areas" });
    expect(within(areas).getByText("Users")).toBeInTheDocument();
    expect(within(areas).getByText("Scan configuration")).toBeInTheDocument();
    expect(within(areas).getByText("AI agents")).toBeInTheDocument();
    expect(within(areas).queryByText("Organizations")).not.toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Features this edition lacks" })).not.toBeInTheDocument();
  });
});
