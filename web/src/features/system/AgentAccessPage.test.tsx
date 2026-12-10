import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AgentAccess } from "@/lib/types_platform";
import { entitlements } from "@/test/entitlements";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { AgentAccessPage } from "./AgentAccessPage";

const OFF: AgentAccess = {
  enabled: false,
  on: false,
  held_off: "",
  licensed: true,
  endpoint: "/api/mcp",
  calls_per_minute: 60,
  updated_at: null,
  updated_by_name: "",
  tools: [
    { name: "list_findings", title: "List findings", kind: "read", permission: "findings:read" },
    { name: "get_finding", title: "Read a finding", kind: "read", permission: "findings:read" },
    { name: "plan_scan", title: "Plan a scan", kind: "propose", permission: "scans:run" },
  ],
};

// jsdom has no ResizeObserver, which the Radix switch measures with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

/** Serves the page; a PUT saves what it was sent, as the API does. */
function serve(first: AgentAccess, edition: "community" | "standard" = "standard") {
  let held = first;
  const sent: unknown[] = [];
  const calls = stubApi((method, path, body) => {
    if (path === "/system/entitlements") return entitlements(edition);
    if (path !== "/system/agent-access") return undefined;
    if (method === "PUT") {
      sent.push(body);
      const enabled = (body as { enabled: boolean }).enabled;
      held = { ...held, enabled, on: enabled, updated_at: "2026-12-10T09:00:00Z", updated_by_name: "Ana Admin" };
    }
    return held;
  });
  return { calls, sent };
}

describe("AgentAccessPage", () => {
  beforeEach(() => vi.stubGlobal("ResizeObserver", NoopResizeObserver));
  afterEach(() => vi.unstubAllGlobals());

  it("is off until someone turns it on, and says where what a tool returns goes", async () => {
    const { sent } = serve(OFF);
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    const toggle = await screen.findByRole("switch", { name: "Agent access" });
    expect(toggle).not.toBeChecked();
    expect(screen.getByText("Off · 2 tools read, 1 propose")).toBeInTheDocument();
    expect(screen.getByText("What a tool returns goes to the model of whoever connects.")).toBeInTheDocument();

    await userEvent.click(toggle);
    await waitFor(() => expect(screen.getByRole("switch", { name: "Agent access" })).toBeChecked());
    expect(sent).toEqual([{ enabled: true }]);
    expect(screen.getByText("On · 2 tools read, 1 propose")).toBeInTheDocument();
    expect(screen.getByText(/^Changed .* by Ana Admin$/)).toBeInTheDocument();
  });

  it("shows the address and a configuration to paste, with a place for the token and no token", async () => {
    serve({ ...OFF, enabled: true, on: true });
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    const address = `${window.location.origin}/api/mcp`;
    expect(await screen.findByText(address)).toBeInTheDocument();
    const snippet = screen.getByText(/"mcpServers"/);
    const config = JSON.parse(snippet.textContent ?? "") as {
      mcpServers: { riftscope: { type: string; url: string; headers: Record<string, string> } };
    };
    expect(config.mcpServers.riftscope).toEqual({
      type: "http",
      url: address,
      headers: { Authorization: "Bearer <your API token>" },
    });
    expect(screen.getByRole("button", { name: "Copy Address" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy Client configuration" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "API tokens" })).toHaveAttribute("href", "/account/tokens");
    expect(screen.getByText("Each token may make 60 requests a minute.")).toBeInTheDocument();
  });

  it("lists each tool with whether it reads or proposes and the permission it needs", async () => {
    serve(OFF);
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    const plan = (await screen.findByText("plan_scan")).closest("tr")!;
    expect(within(plan).getByText("Plan a scan")).toBeInTheDocument();
    expect(within(plan).getByText("Proposes")).toBeInTheDocument();
    expect(within(plan).getByText("scans:run")).toBeInTheDocument();
    const read = screen.getByText("get_finding").closest("tr")!;
    expect(within(read).getByText("Reads")).toBeInTheDocument();
  });

  it("keeps how it works behind the tips, not on the page", async () => {
    serve(OFF);
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    await screen.findByRole("switch", { name: "Agent access" });
    expect(screen.queryByText(/written to the audit log/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About the switch" }));
    expect(await screen.findByText(/written to the audit log/)).toBeInTheDocument();
    // The tip sits beside the switch, never inside a label.
    expect(screen.getByRole("button", { name: "About the switch" }).closest("label")).toBeNull();
  });

  it("is one line where the edition lacks it and nothing was turned on", async () => {
    const { calls } = serve({ ...OFF, licensed: false }, "community");
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    expect(await screen.findByText(/The address refuses every request\./)).toBeInTheDocument();
    await waitFor(() => expect(calls).toContain("GET /system/agent-access"));
    await waitFor(() => expect(screen.queryByRole("status", { name: "Loading" })).not.toBeInTheDocument());
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
    expect(screen.queryByText("Client configuration")).not.toBeInTheDocument();
  });

  it("can still be turned off where the edition no longer has it", async () => {
    const { sent } = serve({ ...OFF, enabled: true, on: false, licensed: false }, "community");
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    const toggle = await screen.findByRole("switch", { name: "Agent access" });
    expect(screen.getByText("Turned on, not answering")).toBeInTheDocument();
    await userEvent.click(toggle);
    await waitFor(() => expect(sent).toEqual([{ enabled: false }]));
  });

  it("says why the server holds it off, and still lets it be turned off", async () => {
    const reason = "RS_MCP_ENABLED=false holds agent access off on this server";
    const { sent } = serve({ ...OFF, enabled: true, on: false, held_off: reason });
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    expect(await screen.findByRole("status")).toHaveTextContent(reason);
    expect(screen.getByText("Held off by this server · 2 tools read, 1 propose")).toBeInTheDocument();
    const toggle = screen.getByRole("switch", { name: "Agent access" });
    expect(toggle).toBeChecked();
    await userEvent.click(toggle);
    await waitFor(() => expect(sent).toEqual([{ enabled: false }]));
    // Off and held off: nothing to turn on here.
    await waitFor(() => expect(screen.getByRole("switch", { name: "Agent access" })).toBeDisabled());
  });

  it("says it could not be read, and offers another try", async () => {
    stubApi((_, path) => (path === "/system/agent-access" ? apiError(500, "The database is away") : undefined));
    renderApp(<AgentAccessPage />, { permissions: ["system:manage"] });

    expect(await screen.findByRole("alert")).toHaveTextContent("The database is away");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
  });
});
