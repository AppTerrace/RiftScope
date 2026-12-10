import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { UserRow } from "@/lib/types";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { AdminOverviewPage } from "./AdminOverviewPage";

const ADMIN = ["orgs:manage", "users:read", "users:manage", "audit:read", "scans:run", "projects:manage", "ai:propose", "ai:approve", "system:manage"];
const LEAD = ["users:read", "audit:read", "projects:manage", "ai:propose", "ai:approve", "scans:run"];

const people = [
  { id: "1", name: "Ana", role: "Admin", is_active: true, organization_id: null },
  { id: "2", name: "Bo", role: "Tester", is_active: true, organization_id: null },
  { id: "3", name: "Cy", role: "Tester", is_active: true, organization_id: null },
  { id: "4", name: "Di", role: "ClientViewer", is_active: true, organization_id: null },
  { id: "5", name: "Tom", role: "Developer", is_active: true, organization_id: null },
] as unknown as UserRow[];

const SETTINGS = {
  settings: { second_approver: "off", disabled_checks: [] },
  defaults: { second_approver: "off", disabled_checks: [] },
  checks: [],
  updated_at: null,
};

function serve(over: (path: string) => unknown = () => undefined) {
  const community = entitlements("community");
  community.limits = { ...community.limits, seats: { used: 3, max: 2 } };
  stubApi((method, path) => {
    const own = over(path);
    if (own !== undefined) return own;
    if (method === "GET" && path === "/system/entitlements") return community;
    if (method === "GET" && path === "/users") return people;
    if (path === "/system/scan-settings") return SETTINGS;
    if (path === "/audit?limit=1") return { items: [], total: 0, limit: 1, offset: 0 };
    return undefined;
  });
}

const area = async (name: string) => screen.findByRole("region", { name });

describe("AdminOverviewPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says how each area stands, and which need attention", async () => {
    serve();
    renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    const users = await area("Users");
    expect(await within(users).findByText("3 of 2 seats in use (admins, leads, testers)")).toBeInTheDocument();
    expect(within(users).getByText("1 client viewer without an organization sees nothing")).toBeInTheDocument();
    expect(within(users).getByText("1 developer sees every client's projects and findings")).toBeInTheDocument();
    expect(within(users).getByText("Over the limit")).toBeInTheDocument();
    expect(within(users).getByRole("link", { name: "Manage users" })).toHaveAttribute("href", "/admin/users");
    expect(await screen.findByText(/1 area needs attention/)).toBeInTheDocument();
    // The approval policy, read from the configuration.
    const config = await area("Scan configuration");
    expect(await within(config).findByText("One approver per plan, who may be the person who asked.")).toBeInTheDocument();
  });

  it("lists once what the edition lacks, for whoever manages the license", async () => {
    serve();
    renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    const missing = await screen.findByRole("list", { name: "Features this edition lacks" });
    expect(within(missing).getByText("Notifications")).toBeInTheDocument();
    expect(within(missing).getByText("Authenticated scanning")).toBeInTheDocument();
  });

  it("shows a lead only the areas they can open, and View for what they can only read", async () => {
    serve();
    renderApp(<AdminOverviewPage />, { permissions: LEAD });
    const areas = screen.getByRole("list", { name: "Admin areas" });
    expect(within(areas).getByText("Users")).toBeInTheDocument();
    expect(within(areas).getByText("Scan configuration")).toBeInTheDocument();
    expect(within(areas).getByText("AI agents")).toBeInTheDocument();
    expect(within(areas).queryByText("Organizations")).not.toBeInTheDocument();
    expect(within(areas).getByRole("link", { name: "View users" })).toBeInTheDocument();
    expect(within(areas).getByRole("link", { name: "View the configuration" })).toBeInTheDocument();
    expect(within(areas).getByRole("link", { name: "View the audit log" })).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Features this edition lacks" })).not.toBeInTheDocument();
  });

  it("says email can't send when an email channel has no mail settings to send with", async () => {
    const enterprise = entitlements("enterprise");
    serve((path) => {
      if (path === "/system/entitlements") return enterprise;
      if (path === "/notifications/meta") return { events: [], smtp_configured: false, smtp_from: "", allow_http: false, allow_private: false, max_attempts: 5 };
      if (path === "/notifications/channels") {
        return [{ id: "c1", name: "Team", kind: "email", url: "", recipients: ["a@x.test"], has_secret: false, events: [], enabled: true, configured: false, created_at: "", updated_at: "" }];
      }
      return undefined;
    });
    renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    const notifications = await area("Notifications");
    expect(await within(notifications).findByText("Email can't send")).toBeInTheDocument();
    expect(within(notifications).getByText("1 email channel without mail settings on this server")).toBeInTheDocument();
  });

  it("says whether an assistant may connect, and shows no card where that could not be read", async () => {
    const access = { enabled: true, on: true, held_off: "", licensed: true, endpoint: "/api/mcp", calls_per_minute: 60, updated_at: null, updated_by_name: "", tools: [] };
    serve((path) => (path === "/system/agent-access" ? access : undefined));
    const first = renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    const card = await area("Agent access");
    expect(await within(card).findByText("On")).toBeInTheDocument();
    expect(within(card).getByText("What a tool returns goes to the model of whoever connects")).toBeInTheDocument();
    expect(within(card).getByRole("link", { name: "Open agent access" })).toHaveAttribute("href", "/admin/agent-access");
    first.unmount();

    serve();
    renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    await area("Users");
    await waitFor(() => expect(screen.queryByRole("region", { name: "Agent access" })).not.toBeInTheDocument());
  });

  it("says what the AI answers with, what waits, and when the license ends", async () => {
    const enterprise = { ...entitlements("enterprise"), licensed: true, state: "valid", expires_at: "2027-04-11T12:00:00Z", days_to_expiry: 136 };
    serve((path) => {
      if (path === "/system/entitlements") return enterprise;
      if (path === "/ai") {
        return { enabled: true, mode: "heuristic", configured_mode: "heuristic", model_label: "Built-in", offline: true, air_gapped: false, redact_pii: true, base_url_set: false, models_licensed: true, error: null };
      }
      if (path === "/ai/proposals?status=pending&limit=200") return [{ id: "a", status: "pending" }, { id: "b", status: "pending" }];
      return undefined;
    });
    renderApp(<AdminOverviewPage />, { permissions: ADMIN });
    const ai = await area("AI agents");
    expect(await within(ai).findByText("Built-in proposer, offline")).toBeInTheDocument();
    expect(await within(ai).findByText("2 proposals waiting")).toBeInTheDocument();
    const licensing = await area("Licensing & offline");
    expect(await within(licensing).findByText("License ends 11 Apr 2027")).toBeInTheDocument();
  });
});
