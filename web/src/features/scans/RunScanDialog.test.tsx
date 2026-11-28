import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Button, DialogTrigger } from "@/components/ui";
import { toastStore } from "@/lib/toast";
import type { Target } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { RunScanDialog } from "./RunScanDialog";

const TARGET = { id: "t1", project_id: "p1", hostname: "shop.example", type: "web_app" } as Target;

/** Opens the dialog and presses "Review the plan"; the server answers `refusal`. */
async function buildPlan(refusal: Response) {
  stubApi((method, path) => {
    if (method === "POST" && path === "/targets/t1/scans/preview") return refusal;
    if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
    if (path === "/system/scan-engines") return { nuclei: { available: false, templates: false } };
    if (path === "/system/scan-presets") return [];
    if (path === "/projects/p1") return { id: "p1", allow_destructive: false };
    return undefined;
  });
  renderApp(
    <RunScanDialog
      target={TARGET}
      trigger={
        <DialogTrigger asChild>
          <Button>Run scan</Button>
        </DialogTrigger>
      }
    />,
    { permissions: ["scans:run"] },
  );
  await userEvent.click(screen.getByRole("button", { name: "Run scan" }));
  await userEvent.click(await screen.findByRole("button", { name: "Review the plan" }));
  return within(await screen.findByRole("dialog")).findByRole("alert");
}

describe("RunScanDialog · a plan the server refuses", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("announces the gate's reasons and brings them into view", async () => {
    const intoView = vi.spyOn(Element.prototype, "scrollIntoView");
    const alert = await buildPlan(
      new Response(
        JSON.stringify({
          detail: {
            message: "Target is not actionable; scan refused",
            reasons: ["The authorization window closed on 1 Nov 2026", "Ownership is not verified"],
          },
        }),
        { status: 409, headers: { "content-type": "application/json" } },
      ),
    );
    expect(alert).toHaveTextContent("The gate refused this scan");
    expect(alert).toHaveTextContent("The authorization window closed on 1 Nov 2026");
    expect(alert).toHaveTextContent("Ownership is not verified");
    expect(intoView.mock.contexts).toContain(alert);
  });

  it("does not put a refusal that is not the gate's under the gate's name", async () => {
    const alert = await buildPlan(apiError(409, "Scanning is halted by the kill switch"));
    expect(alert).toHaveTextContent("This scan was not planned");
    expect(alert).toHaveTextContent("Scanning is halted by the kill switch");
    expect(alert).not.toHaveTextContent("The gate refused");
    // The panel is the one place it is said.
    expect(toastStore.getSnapshot().some((t) => t.title === "Couldn't plan the scan")).toBe(false);
  });
});

describe("RunScanDialog · rendering the crawl's pages", () => {
  afterEach(() => vi.unstubAllGlobals());

  /** Opens the dialog; returns the bodies of the plans it asks for. */
  async function opened(engines: Record<string, unknown>) {
    const bodies: Record<string, unknown>[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/targets/t1/scans/preview") {
        bodies.push(body as Record<string, unknown>);
        return apiError(409, "not planned in this test");
      }
      if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
      if (path === "/system/scan-engines") return { nuclei: { available: false, templates: false }, ...engines };
      if (path === "/system/scan-presets") return [];
      if (path === "/projects/p1") return { id: "p1", allow_destructive: false };
      return undefined;
    });
    renderApp(
      <RunScanDialog
        target={TARGET}
        trigger={
          <DialogTrigger asChild>
            <Button>Run scan</Button>
          </DialogTrigger>
        }
      />,
      { permissions: ["scans:run"] },
    );
    await userEvent.click(screen.getByRole("button", { name: "Run scan" }));
    await screen.findByRole("button", { name: "Review the plan" });
    return bodies;
  }

  it("a Full scan crawls and renders unless a person switches either off", async () => {
    const bodies = await opened({ render: { available: true } });
    // Both are on before anything is touched: a Full scan that stays on the
    // first page covers almost nothing of an application.
    expect(screen.getByRole("switch", { name: "Crawl the site first" })).toBeChecked();
    expect(await screen.findByRole("switch", { name: "Render pages in a browser" })).toBeChecked();
    await userEvent.click(screen.getByRole("button", { name: "Review the plan" }));
    await vi.waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ crawl: true, render: true });
  });

  it("rendering is part of the crawl: switched off with it, and by itself", async () => {
    const bodies = await opened({ render: { available: true } });
    await userEvent.click(await screen.findByRole("switch", { name: "Render pages in a browser" }));
    await userEvent.click(screen.getByRole("button", { name: "Review the plan" }));
    await vi.waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ crawl: true, render: false });
  });

  it("a person who switches the crawl off is heard", async () => {
    const bodies = await opened({ render: { available: true } });
    await userEvent.click(screen.getByRole("switch", { name: "Crawl the site first" }));
    // Part of the crawl: not offered without one.
    expect(screen.queryByRole("switch", { name: "Render pages in a browser" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Review the plan" }));
    await vi.waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ crawl: false, render: false });
  });

  it("does not offer rendering where there is no browser", async () => {
    const bodies = await opened({});
    expect(screen.getByRole("switch", { name: "Crawl the site first" })).toBeChecked();
    expect(screen.queryByRole("switch", { name: "Render pages in a browser" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Review the plan" }));
    await vi.waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ crawl: true, render: false });
  });
});

describe("RunScanDialog · ZAP's active scan", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("is offered with ZAP, needs destructive testing switched on, and is asked for by name", async () => {
    const bodies: Record<string, unknown>[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/targets/t1/scans/preview") {
        bodies.push(body as Record<string, unknown>);
        return apiError(409, "not planned in this test");
      }
      if (path === "/system/scan-state") return { scanning_halted: false, halted_at: null, halt_reason: "" };
      if (path === "/system/scan-engines")
        return { nuclei: { available: false, templates: false }, zap: { available: true } };
      if (path === "/system/scan-presets") return [];
      if (path === "/projects/p1") return { id: "p1", allow_destructive: true };
      if (path === "/system/entitlements")
        return {
          edition: "enterprise",
          state: "valid",
          features: ["scan", "scan.zap", "scan.destructive", "scan.authenticated"],
          needs: {},
          limits: {},
        };
      return undefined;
    });
    renderApp(
      <RunScanDialog
        target={TARGET}
        trigger={
          <DialogTrigger asChild>
            <Button>Run scan</Button>
          </DialogTrigger>
        }
      />,
      { permissions: ["scans:run", "scans:approve"] },
    );
    await userEvent.click(screen.getByRole("button", { name: "Run scan" }));
    // Part of ZAP: not offered until ZAP is in the plan.
    expect(screen.queryByRole("switch", { name: "Have ZAP attack (active scan)" })).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole("switch", { name: "Include ZAP passive scan" }));
    const attack = await screen.findByRole("switch", { name: "Have ZAP attack (active scan)" });
    // An attack needs the destructive authorization: held until it is switched on.
    expect(attack).toBeDisabled();
    expect(screen.getByText(/Needs destructive testing switched on below/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("switch", { name: "Include destructive checks" }));
    expect(attack).toBeEnabled();
    await userEvent.click(attack);
    // That a form is sent many times stays on the screen; how the attack works is behind its ⓘ.
    expect(screen.getByText("A form sent by POST is sent many times, each time doing what it does.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Have ZAP attack (active scan)" }));
    expect(
      within(screen.getByRole("dialog", { name: "About Have ZAP attack (active scan)" })).getByText(
        /nothing it finds by itself — with a vetted list of rules/,
      ),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: "Review the plan" }));
    await vi.waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ use_zap: true, zap_active: true, destructive: true });
  });
});
