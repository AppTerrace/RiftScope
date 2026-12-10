/* The New scan flow's other ways: a pentest in rounds, the Planner's
   suggestion, a halted scanner, an empty Focus catalog, what cannot repeat,
   the approval policy as it stands, and the flow from a target's page. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { TargetRow } from "@/lib/types_ext";
import { toastStore } from "@/lib/toast";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { useLocation } from "react-router-dom";
import { NewScanForTarget } from "./NewScan";
import { NewScanFlow } from "./NewScanFlow";

// jsdom has no ResizeObserver, which the Radix switch measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const TARGET = {
  id: "t1",
  project_id: "p1",
  project_name: "Patient Portal Assessment",
  project_status: "active",
  type: "web_app",
  label: "Patient portal",
  hostname: "127.0.0.1",
  base_url: "http://127.0.0.1:8101",
  status: "ready",
  verification_status: "verified",
  window_open: true,
  actionable: true,
  gate_reasons: [],
  auth_kind: "none",
} as unknown as TargetRow;

const PLAN = {
  test_classes: ["security_headers"],
  estimated_requests: 120,
  rate_per_second: 4,
  notes: [],
  destructive_classes: [],
  scoped_endpoints: [],
};

interface Opts {
  /** What approving answers: a scan, or a refusal. */
  approve?: () => unknown;
  halted?: boolean;
  policy?: "off" | "destructive" | "always";
  destructive?: boolean;
  catalog?: unknown[];
  preview?: Record<string, unknown>;
}

function serve({ approve, halted = false, policy = "off", destructive = false, catalog = [], preview = {} }: Opts = {}) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const bodies: Record<string, unknown[]> = {};
  const calls = stubApi((method, path, body) => {
    if (method === "POST") (bodies[path] ??= []).push(body);
    if (path === "/targets") return [TARGET];
    if (path === "/projects") return [{ id: "p1", pic: "Daniel Reyes" }];
    if (path === "/system/scan-state") return { scanning_halted: halted, halted_at: null, halt_reason: "" };
    if (path === "/system/scan-settings")
      return { settings: { second_approver: policy, disabled_checks: [], rate_active: 4 } };
    if (path === "/system/scan-engines") return { nuclei: { available: false, templates: false } };
    if (path === "/system/scan-presets") return [];
    if (path === "/projects/p1")
      return { id: "p1", pic: "Daniel Reyes", allow_destructive: destructive, allow_port_scan: true };
    if (path === "/targets/t1/catalog") return catalog;
    if (method === "POST" && path === "/targets/t1/scans/preview")
      return { plan: { ...PLAN, ...preview }, destructive: (body as { destructive?: boolean }).destructive ?? false };
    if (method === "POST" && path === "/targets/t1/scans") return { id: "s9", status: "awaiting_approval" };
    if (method === "POST" && path === "/scans/s9/approve")
      return approve ? approve() : { id: "s9", status: "running", queue_position: null };
    if (method === "POST" && path === "/targets/t1/pentests") return { id: "pt1", rounds: [] };
    if (method === "POST" && path === "/ai/proposals")
      return {
        id: "pr1",
        agent: "planner",
        proposed: { profile: "full", intensity: "passive", use_focus: false, rationale: "A first look changes nothing." },
        rationale: "",
      };
    return undefined;
  });
  return { calls, bodies };
}

/** Where the app is: the address bar, as a test reads it. */
function Address() {
  const { pathname, search } = useLocation();
  return <output aria-label="Address">{pathname + search}</output>;
}
const address = () => screen.getByRole("status", { name: "Address", hidden: true }).textContent;

function open(props: Partial<Parameters<typeof NewScanFlow>[0]> = {}, permissions = ["scans:run"]) {
  renderApp(
    <>
      <NewScanFlow open onOpenChange={() => {}} targetId="t1" {...props} />
      <Address />
    </>,
    { permissions, url: "/scans" },
  );
}

/** The last step, reached from the settings with the defaults. */
async function review() {
  await userEvent.click(
    within(await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" })).getByRole("button", {
      name: "Review the plan",
    }),
  );
  return within(await screen.findByRole("dialog", { name: "Review and send" }));
}

afterEach(() => vi.unstubAllGlobals());

describe("New scan · a pentest in rounds", () => {
  it("starts the pentest from the first step, its first round waiting for approval", async () => {
    const { calls } = serve();
    open();
    const first = within(await screen.findByRole("dialog", { name: "New scan" }));
    expect(await first.findByRole("radio", { name: /Patient portal/ })).toBeChecked();
    await userEvent.click(first.getByRole("radio", { name: "Pentest in rounds" }));
    await userEvent.click(first.getByRole("button", { name: "Next" }));
    const step = within(await screen.findByRole("dialog", { name: "Pentest in rounds · Patient portal · 127.0.0.1:8101" }));
    expect(calls).not.toContain("POST /targets/t1/pentests");
    // Back to the kind, and forward again.
    await userEvent.click(step.getByRole("button", { name: "Back" }));
    await userEvent.click(within(await screen.findByRole("dialog", { name: "New scan" })).getByRole("button", { name: "Next" }));
    await userEvent.click(
      within(await screen.findByRole("dialog", { name: /^Pentest in rounds/ })).getByRole("button", { name: "Start pentest" }),
    );
    await vi.waitFor(() => expect(calls).toContain("POST /targets/t1/pentests"));
  });

  it("is not offered for a network range", async () => {
    serve();
    stubApi((_m, path) =>
      path === "/targets" ? [{ ...TARGET, type: "network_range", label: "Office", base_url: "10.0.0.0/24" }] : undefined,
    );
    open();
    const first = within(await screen.findByRole("dialog", { name: "New scan" }));
    expect(await first.findByRole("radio", { name: "Pentest in rounds" })).toBeDisabled();
    expect(first.getByText("A network range has no application to test in rounds")).toBeInTheDocument();
  });
});

describe("New scan · settings", () => {
  it("asks the Planner for settings and fills them in, for those who may ask an agent", async () => {
    const { bodies } = serve();
    open({ start: "settings" }, ["scans:run", "ai:propose"]);
    const settings = within(await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" }));
    expect(settings.getByRole("radio", { name: "Active" })).toBeChecked();
    await userEvent.click(settings.getByRole("button", { name: "Suggest settings with AI" }));
    expect(await settings.findByText(/Suggested by the Planner: Full · Passive/)).toBeInTheDocument();
    expect(settings.getByRole("radio", { name: "Passive" })).toBeChecked();
    expect(bodies["/ai/proposals"]).toEqual([{ agent: "planner", subject_id: "t1" }]);
  });

  it("offers no suggestion to someone who may not ask an agent", async () => {
    serve();
    open({ start: "settings" });
    await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" });
    expect(screen.queryByRole("button", { name: "Suggest settings with AI" })).not.toBeInTheDocument();
  });

  it("plans nothing while scanning is halted", async () => {
    serve({ halted: true });
    open({ start: "settings" });
    const settings = within(await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" }));
    expect(await settings.findByText("Scanning is halted. Nothing can be planned until it resumes.")).toBeInTheDocument();
    expect(settings.getByRole("button", { name: "Review the plan" })).toBeDisabled();
  });

  it("leads an empty Focus catalog to where it is built", async () => {
    serve({ catalog: [] });
    open({ start: "settings" });
    const settings = within(await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" }));
    await userEvent.click(settings.getByRole("radio", { name: "Focus" }));
    const link = await settings.findByRole("link", { name: "Build the function catalog" });
    expect(link).toHaveAttribute("href", "/targets/t1?tab=settings");
    expect(settings.getByRole("button", { name: "Review the plan" })).toBeDisabled();
  });
});

describe("New scan · a target that cannot be scanned yet", () => {
  it("says the state once and links to where it is lifted", async () => {
    vi.stubGlobal("ResizeObserver", NoopResizeObserver);
    const waiting = {
      ...TARGET,
      status: "pending",
      actionable: false,
      gate_reasons: ["Target is not marked ready"],
    } as unknown as TargetRow;
    stubApi((_method, path) => {
      if (path === "/targets") return [waiting];
      if (path === "/projects") return [{ id: "p1", pic: "Daniel Reyes" }];
      if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
      return undefined;
    });
    renderApp(<NewScanFlow open onOpenChange={() => {}} />, { permissions: ["scans:run", "targets:manage"] });
    const row = (await screen.findByRole("radio", { name: /Patient portal/ })).closest("li")!;
    expect(within(row).getByRole("radio")).toBeDisabled();
    expect(within(row).getByRole("link", { name: "Open its page to mark it ready" })).toHaveAttribute(
      "href",
      "/targets/t1?tab=settings",
    );
    // The gate's own sentence only repeats the state: it is not said twice.
    expect(within(row).queryByText(/Target is not marked ready/)).not.toBeInTheDocument();
  });
});

describe("New scan · review and send", () => {
  it("says a second person approves where the policy asks for one", async () => {
    serve({ policy: "always", preview: { second_approver_required: true } });
    open({ start: "settings" });
    await userEvent.click(
      within(await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" })).getByRole("button", {
        name: "Review the plan",
      }),
    );
    const review = within(await screen.findByRole("dialog", { name: "Review and send" }));
    expect(review.getByText("A second person approves it: not you")).toBeInTheDocument();
  });

  it("offers no approval of one's own plan where a second person must approve", async () => {
    serve({ policy: "always", preview: { second_approver_required: true } });
    open({ start: "settings" });
    const step = await review();
    expect(step.queryByRole("button", { name: /Approve/ })).not.toBeInTheDocument();
    expect(step.getByRole("button", { name: "Send for approval" })).toBeEnabled();
  });

  it("approves and runs the plan just read, and opens the scan", async () => {
    const { calls, bodies } = serve();
    open({ start: "settings" });
    const step = await review();
    expect(step.getByText("· approve it here, or send it to Approvals")).toBeInTheDocument();
    await userEvent.type(step.getByRole("textbox", { name: "Note for the approver" }), "Before the release");
    await userEvent.click(step.getByRole("button", { name: "Approve and run" }));
    await vi.waitFor(() => expect(address()).toBe("/scans/s9"));
    // Asked for, then approved: two requests, so the audit log names both acts.
    const posts = calls.filter((c) => c.startsWith("POST /targets/t1/scans") || c.startsWith("POST /scans/"));
    expect(posts).toEqual(["POST /targets/t1/scans/preview", "POST /targets/t1/scans", "POST /scans/s9/approve"]);
    expect(bodies["/targets/t1/scans"]![0]).toMatchObject({ note: "Before the release" });
    expect(toastStore.getSnapshot()).toContainEqual(expect.objectContaining({ title: "Scan approved — running" }));
  });

  it("leaves the plan in Approvals, with the reason, when approving is refused", async () => {
    serve({ approve: () => apiError(409, "The authorization window closed a minute ago") });
    open({ start: "settings" });
    await userEvent.click((await review()).getByRole("button", { name: "Approve and run" }));
    await vi.waitFor(() => expect(address()).toBe("/scans/s9"));
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({
        title: "Sent for approval, not approved",
        description: "The authorization window closed a minute ago",
      }),
    );
  });

  it("asks once more before approving a plan that changes the target", async () => {
    const { calls } = serve({ destructive: true });
    open({ start: "settings" });
    const settings = within(await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" }));
    await userEvent.click(await settings.findByRole("switch", { name: "Include destructive checks" }));
    await userEvent.click(settings.getByRole("button", { name: "Review the plan" }));
    const step = within(await screen.findByRole("dialog", { name: "Review and send" }));
    await userEvent.click(step.getByRole("button", { name: "Approve and run" }));
    const confirm = within(await screen.findByRole("dialog", { name: "Run a plan that changes the target?" }));
    // Nothing is sent before the second yes.
    expect(calls).not.toContain("POST /targets/t1/scans");
    expect(confirm.getByText("Patient portal · 127.0.0.1:8101")).toBeInTheDocument();
    await userEvent.click(confirm.getByRole("button", { name: "Run it now" }));
    await vi.waitFor(() => expect(calls).toContain("POST /scans/s9/approve"));
  });

  it("does not repeat a plan with destructive checks", async () => {
    serve({ destructive: true });
    open({ start: "settings" });
    const settings = within(await screen.findByRole("dialog", { name: "Patient portal · 127.0.0.1:8101" }));
    await userEvent.click(await settings.findByRole("switch", { name: "Include destructive checks" }));
    await userEvent.click(settings.getByRole("button", { name: "Review the plan" }));
    const review = within(await screen.findByRole("dialog", { name: "Review and send" }));
    expect(review.getByText("A schedule never runs destructive checks.")).toBeInTheDocument();
    await userEvent.click(review.getByRole("radio", { name: "Every day" }));
    expect(review.getByRole("radio", { name: "Not at all" })).toBeChecked();
  });
});

describe("New scan · the first step", () => {
  it("has the only target that can be scanned already chosen", async () => {
    serve();
    open({ targetId: null });
    const first = within(await screen.findByRole("dialog", { name: "New scan" }));
    expect(await first.findByRole("radio", { name: /Patient portal/ })).toBeChecked();
    expect(first.getByRole("button", { name: "Next" })).toBeEnabled();
  });
});

describe("New scan · from a target's page", () => {
  it("opens on the first step with the target chosen", async () => {
    serve();
    renderApp(<NewScanForTarget target={TARGET} />, { permissions: ["scans:run"] });
    await userEvent.click(screen.getByRole("button", { name: "New scan" }));
    const first = within(await screen.findByRole("dialog", { name: "New scan" }));
    expect(await first.findByRole("radio", { name: /Patient portal/ })).toBeChecked();
    expect(first.getByRole("radio", { name: "Single scan" })).toBeChecked();
    expect(first.getByRole("button", { name: "Next" })).toBeEnabled();
  });
});
