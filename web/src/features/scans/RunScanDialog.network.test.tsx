/* The New scan flow's settings and the network: the port-scan opt-in of an
   ordinary target, which needs the project's authorization, and the scan of
   a network range, which is nothing but host discovery and a port scan. The
   plan is read before it is made (POST …/scans/preview). */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Button, DialogTrigger } from "@/components/ui";
import { toastStore } from "@/lib/toast";
import type { Target } from "@/lib/types";
import type { ScanPreset } from "@/lib/types_scans";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { RunScanDialog } from "./RunScanDialog";

// jsdom has no ResizeObserver, which the Radix switch measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const WEB = {
  id: "t1",
  project_id: "p1",
  hostname: "shop.example.test",
  base_url: "https://shop.example.test",
  type: "web_app",
  auth_kind: "none",
} as Target;

const RANGE = {
  id: "t3",
  project_id: "p1",
  hostname: "10.0.0.0/24",
  base_url: "10.0.0.0/24",
  type: "network_range",
  auth_kind: "none",
} as Target;

const PORT_SCAN = "Include network services (port scan)";

const PRESET = {
  id: "pr1",
  name: "Perimeter",
  description: "",
  profile: "full",
  intensity: "passive",
  checks: null,
  rate_per_second: null,
  use_nuclei: false,
  options: { port_scan: true, ports: "extended" },
} as unknown as ScanPreset;

interface Served {
  target?: Target;
  /** The project's `allow_port_scan`. */
  authorized?: boolean;
  presets?: ScanPreset[];
  /** What the API answers a plan with, instead of the plan. */
  refusal?: () => Response;
}

/** Renders the dialog over a stubbed API. Returns the bodies of the plans asked for. */
function serve({ target = WEB, authorized = true, presets = [], refusal }: Served = {}) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const planned: Record<string, unknown>[] = [];
  stubApi((method, path, body) => {
    // Every engine is installed, so what a range leaves out is left out on purpose.
    if (path === "/system/scan-engines") return { nuclei: { available: true, templates: true }, zap: { available: true } };
    if (path === "/system/scan-state") return { scanning_halted: false };
    if (path === "/system/scan-presets") return presets;
    if (path === "/projects/p1") return { id: "p1", allow_destructive: true, allow_port_scan: authorized };
    if (method === "POST" && path === `/targets/${target.id}/scans/preview`) {
      planned.push(body as Record<string, unknown>);
      if (refusal) return refusal();
      const range = target.type === "network_range";
      return {
        destructive: false,
        plan: {
          test_classes: range ? ["host_discovery", "network_services"] : ["security_headers", "network_services"],
          ports: [22, 80, 443],
          estimated_requests: 2286,
          rate_per_second: 5,
          notes: ["Network services: each host found is asked on 22, 80, 443"],
        },
      };
    }
    return undefined;
  });
  renderApp(
    <RunScanDialog
      target={target}
      trigger={
        <DialogTrigger asChild>
          <Button>Run scan</Button>
        </DialogTrigger>
      }
    />,
    { permissions: ["scans:run"] },
  );
  return planned;
}

async function open() {
  await userEvent.click(screen.getByRole("button", { name: "Run scan" }));
  return within(await screen.findByRole("dialog"));
}

async function choose(combobox: HTMLElement, option: string) {
  await userEvent.click(combobox);
  await userEvent.click(await screen.findByRole("option", { name: option }));
}

async function build(dialog: ReturnType<typeof within>) {
  await userEvent.click(dialog.getByRole("button", { name: "Review the plan" }));
}

/** The third step, once the plan has been read. */
const review = async () => within(await screen.findByRole("dialog", { name: "Review and send" }));

describe("New scan settings · the port-scan opt-in", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("is off until asked for, and then sends the port scan with the common ports", async () => {
    const planned = serve();
    const dialog = await open();
    const optIn = dialog.getByRole("switch", { name: PORT_SCAN });
    await vi.waitFor(() => expect(optIn).toBeEnabled());
    expect(optIn).not.toBeChecked();
    // No ports to choose for a port scan that is not asked for.
    expect(dialog.queryByRole("combobox", { name: "Ports" })).not.toBeInTheDocument();

    await userEvent.click(optIn);
    expect(dialog.getByRole("combobox", { name: "Ports" })).toHaveTextContent("Common ports");
    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ port_scan: true, ports: "common" });
    // The plan that comes back names the check by its label.
    expect((await (await review()).findAllByText(/Network services/))[0]).toBeInTheDocument();
  });

  it("sends no port scan, and no ports, when it is left off", async () => {
    const planned = serve();
    const dialog = await open();
    await vi.waitFor(() => expect(dialog.getByRole("switch", { name: PORT_SCAN })).toBeEnabled());
    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ port_scan: false, ports: null });
  });

  it("sends the extended preset by its name", async () => {
    const planned = serve();
    const dialog = await open();
    const optIn = dialog.getByRole("switch", { name: PORT_SCAN });
    await vi.waitFor(() => expect(optIn).toBeEnabled());
    await userEvent.click(optIn);
    await choose(dialog.getByRole("combobox", { name: "Ports" }), "Extended (1–1024 and common)");
    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ port_scan: true, ports: "extended" });
  });

  it("sends a custom list as typed, and does not plan while it is empty", async () => {
    const planned = serve();
    const dialog = await open();
    const optIn = dialog.getByRole("switch", { name: PORT_SCAN });
    await vi.waitFor(() => expect(optIn).toBeEnabled());
    await userEvent.click(optIn);
    await choose(dialog.getByRole("combobox", { name: "Ports" }), "Custom");

    const list = dialog.getByRole("textbox", { name: "Custom port list" });
    expect(list).toHaveAttribute("placeholder", "22,80,8000-8100");
    // "Custom" with nothing listed would quietly become the common ports.
    expect(dialog.getByRole("button", { name: "Review the plan" })).toBeDisabled();

    await userEvent.type(list, "22,80,8000-8100");
    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ port_scan: true, ports: "22,80,8000-8100" });
  });

  it("is disabled without the project's authorization, and says who may allow it — never to switch it on", async () => {
    const planned = serve({ authorized: false });
    const dialog = await open();
    const reason = await dialog.findByText(/not allowed in this project/);
    expect(reason).toHaveTextContent("A port scan is not allowed in this project. Ask a Lead or Admin.");
    expect(dialog.queryByText(/switch on/i)).not.toBeInTheDocument();
    const optIn = dialog.getByRole("switch", { name: PORT_SCAN });
    expect(optIn).toBeDisabled();
    expect(optIn).not.toBeChecked();

    // The rest of the scan can still be planned, without a port scan.
    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ port_scan: false, ports: null });
  });

  it("does not say it is unauthorized on a project that allows it", async () => {
    serve();
    const dialog = await open();
    await vi.waitFor(() => expect(dialog.getByRole("switch", { name: PORT_SCAN })).toBeEnabled());
    expect(dialog.queryByText(/not allowed in this project/)).not.toBeInTheDocument();
  });

  it("shows what the API says about a list it cannot read, and stays on the form", async () => {
    const message = "'80-' is not a port or a range: write a preset (common, extended) or ports such as 22,80,8000-8100";
    const planned = serve({ refusal: () => apiError(422, [{ loc: ["body", "ports"], msg: message }]) });
    const dialog = await open();
    const optIn = dialog.getByRole("switch", { name: PORT_SCAN });
    await vi.waitFor(() => expect(optIn).toBeEnabled());
    await userEvent.click(optIn);
    await choose(dialog.getByRole("combobox", { name: "Ports" }), "Custom");
    await userEvent.type(dialog.getByRole("textbox", { name: "Custom port list" }), "80-");
    await build(dialog);

    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't plan the scan", tone: "error", description: message }),
      ),
    );
    expect(planned[0]).toMatchObject({ ports: "80-" });
    // Still the form, with the list as typed, ready to be corrected.
    expect(dialog.getByRole("textbox", { name: "Custom port list" })).toHaveValue("80-");
    expect(dialog.getByRole("button", { name: "Review the plan" })).toBeEnabled();
  });

  it("takes the port scan and its ports from a preset", async () => {
    const planned = serve({ presets: [PRESET] });
    const dialog = await open();
    await vi.waitFor(() => expect(dialog.getByRole("switch", { name: PORT_SCAN })).toBeEnabled());
    await choose(await dialog.findByRole("combobox", { name: "Start from a preset" }), "Perimeter");
    // The preset's line says what it carries.
    expect(dialog.getByText(/Full · Passive · Port scan \(extended\)/)).toBeInTheDocument();
    expect(dialog.getByRole("switch", { name: PORT_SCAN })).toBeChecked();
    expect(dialog.getByRole("combobox", { name: "Ports" })).toHaveTextContent("Extended (1–1024 and common)");

    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ intensity: "passive", port_scan: true, ports: "extended" });
  });

  it("leaves a preset's port scan off on a project that has not authorized one", async () => {
    const planned = serve({ presets: [PRESET], authorized: false });
    const dialog = await open();
    await dialog.findByText(/not allowed in this project/);
    await choose(await dialog.findByRole("combobox", { name: "Start from a preset" }), "Perimeter");
    expect(dialog.getByRole("switch", { name: PORT_SCAN })).not.toBeChecked();
    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ port_scan: false, ports: null });
  });
});

describe("New scan settings · a network range", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks for the profile, the ports and the rate, and nothing about an application", async () => {
    serve({ target: RANGE, presets: [PRESET] });
    const dialog = await open();
    expect(dialog.getByText("10.0.0.0/24")).toBeInTheDocument();
    // What the scan does, before anything is chosen: a line, and the rest behind its ⓘ.
    expect(dialog.getByText(/Host discovery, then the network services of each host found/)).toBeInTheDocument();
    await userEvent.click(dialog.getByRole("button", { name: "About scanning a range" }));
    const how = within(screen.getByRole("dialog", { name: "About scanning a range" }));
    expect(how.getByText(/ports 22, 80, 135, 443, 445 and 3389/)).toBeInTheDocument();
    expect(how.getByText(/one ICMP echo where the scanner's host permits it/)).toBeInTheDocument();
    expect(how.getByText(/ARP is\s+not used/)).toBeInTheDocument();
    expect(how.getByText(/sent a short greeting to learn what it is/)).toBeInTheDocument();
    expect(how.getByText(/No login is tried/)).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "About scanning a range" })).not.toBeInTheDocument();

    const profiles = within(dialog.getByRole("radiogroup", { name: "Scan profile" })).getAllByRole("radio");
    expect(profiles.map((p) => p.textContent)).toEqual(["Quick", "Full"]);
    expect(dialog.getByRole("radio", { name: "Full" })).toBeChecked();
    expect(dialog.getByRole("combobox", { name: "Ports" })).toHaveTextContent("Common ports");
    expect(dialog.getByLabelText("Connection attempts per second")).toBeInTheDocument();

    // The engines are installed and the project allows destructive tests: a range still has none of it.
    await vi.waitFor(() => expect(dialog.getByRole("button", { name: "Review the plan" })).toBeEnabled());
    expect(dialog.queryByRole("radiogroup", { name: "Scan intensity" })).not.toBeInTheDocument();
    expect(dialog.queryByRole("button", { name: /Checks and rate/ })).not.toBeInTheDocument();
    expect(dialog.queryByRole("combobox", { name: "Start from a preset" })).not.toBeInTheDocument();
    for (const absent of [
      "Crawl the site first",
      "Include Nuclei templates",
      "Include ZAP passive scan",
      "Include destructive checks",
      PORT_SCAN,
    ]) {
      expect(dialog.queryByRole("switch", { name: absent })).not.toBeInTheDocument();
    }
    expect(dialog.queryByText(/Destructive/)).not.toBeInTheDocument();
  });

  it("asks for the profile, the ports and the rate, and shows the plan to send for approval", async () => {
    const planned = serve({ target: RANGE });
    const dialog = await open();
    await choose(dialog.getByRole("combobox", { name: "Ports" }), "Custom");
    await userEvent.type(dialog.getByRole("textbox", { name: "Custom port list" }), "22,80,443");
    await userEvent.type(dialog.getByLabelText("Connection attempts per second"), "5");
    await build(dialog);

    await vi.waitFor(() => expect(planned).toHaveLength(1));
    // Nothing of a web scan is asked for: the plan would be the same whatever was said.
    expect(planned[0]).toEqual({ profile: "full", ports: "22,80,443", rate_per_second: 5 });

    // Read, not made: nothing waits for approval until it is sent.
    expect(toastStore.getSnapshot()).not.toContainEqual(expect.objectContaining({ title: "Sent for approval" }));
    // The plan, as any plan under review: what it sends, its limits, its checks, the notes, and who decides.
    const step = await review();
    const sends = await step.findByRole("region", { name: "What it sends" });
    expect(sends).toHaveTextContent("TCP connections only");
    expect(sends).toHaveTextContent("Host discovery, then 3 ports on each host found");
    expect(step.getByRole("region", { name: "Changes to the target" })).toHaveTextContent(/None/);
    const limits = step.getByRole("region", { name: "Limits" });
    expect(limits).toHaveTextContent("Up to 2,286 connection attempts");
    expect(limits).toHaveTextContent("5 attempts per second");
    expect(step.getByText("2 checks:").closest("p")).toHaveTextContent("Host discovery, Network services");
    // A range has no intensity: the plan does not name one.
    expect(step.queryByText(/Active/)).not.toBeInTheDocument();
    expect(step.getByText(/each host found is asked on 22, 80, 443/i)).toBeInTheDocument();
    // One approver, who may be the one who asked: approve here, or leave it to someone else.
    expect(step.getByRole("button", { name: "Approve and run" })).toBeEnabled();
    expect(step.getByRole("button", { name: "Send for someone else to approve" })).toBeEnabled();
  });

  it("sends the quick profile and a preset's name", async () => {
    const planned = serve({ target: RANGE });
    const dialog = await open();
    await userEvent.click(dialog.getByRole("radio", { name: "Quick" }));
    expect(dialog.getByText(/the lists of hosts and of open ports are left out/)).toBeInTheDocument();
    await choose(dialog.getByRole("combobox", { name: "Ports" }), "Extended (1–1024 and common)");
    await build(dialog);
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toEqual({ profile: "quick", ports: "extended" });
  });

  it("cannot be planned on a project that has not authorized port scans, and says where to change that", async () => {
    const planned = serve({ target: RANGE, authorized: false });
    const dialog = await open();
    const reason = await dialog.findByText(/not allowed in this project/);
    expect(reason).toHaveTextContent("Ask a Lead or Admin.");
    expect(dialog.getByRole("button", { name: "Review the plan" })).toBeDisabled();
    expect(planned).toEqual([]);
  });

  it("shows the API's refusal on the form", async () => {
    serve({
      target: RANGE,
      refusal: () =>
        new Response(
          JSON.stringify({
            detail: {
              message: "Target is not actionable; scan refused",
              reasons: ["10.0.0.0/24 is a private address range, which this project does not allow"],
            },
          }),
          { status: 409, headers: { "content-type": "application/json" } },
        ),
    });
    const dialog = await open();
    await vi.waitFor(() => expect(dialog.getByRole("button", { name: "Review the plan" })).toBeEnabled());
    await build(dialog);
    const alert = await dialog.findByRole("alert");
    expect(alert).toHaveTextContent("The gate refused this scan");
    expect(alert).toHaveTextContent("which this project does not allow");
  });
});

describe("New scan settings · who may allow a port scan", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("names the Lead in charge to a tester, and leads a Lead or Admin to the project instead", async () => {
    vi.stubGlobal("ResizeObserver", NoopResizeObserver);
    stubApi((_method, path) => {
      if (path === "/system/scan-engines") return { nuclei: { available: false, templates: false } };
      if (path === "/system/scan-presets") return [];
      if (path === "/projects/p1") return { id: "p1", pic: "Daniel Reyes", allow_destructive: false, allow_port_scan: false };
      if (path === "/assignees")
        return [
          { id: "u1", name: "Priya Raman", role: "Tester" },
          { id: "u2", name: "Ana Ruiz", role: "Lead" },
          { id: "u3", name: "Daniel Reyes", role: "Lead" },
        ];
      return undefined;
    });
    const { unmount } = renderApp(<RunScanDialog target={WEB} open onOpenChange={() => {}} />, {
      permissions: ["scans:run", "findings:triage"],
    });
    const dialog = within(await screen.findByRole("dialog"));
    // The person in charge of the project, where that is a Lead; the destructive tests likewise.
    expect(await dialog.findByText("A port scan is not allowed in this project. Ask Daniel Reyes (Lead).")).toBeInTheDocument();
    expect(dialog.getByText("Destructive tests are not allowed in this project. Ask Daniel Reyes (Lead).")).toBeInTheDocument();
    unmount();

    renderApp(<RunScanDialog target={WEB} open onOpenChange={() => {}} />, {
      permissions: ["scans:run", "projects:manage"],
    });
    const lead = within(await screen.findByRole("dialog"));
    const links = await lead.findAllByRole("link", { name: "Change it in the project" });
    expect(links[0]).toHaveAttribute("href", "/projects/p1?tab=settings");
  });
});
