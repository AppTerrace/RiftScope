import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { Report } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { GenerateReportDialog, GenerateReportMenu } from "./GenerateReportDialog";
import { coversTargets, reportScope } from "./scope";

const target = (id: string, host: string, label = "") => ({ id, base_url: `https://${host}`, hostname: host, label });
const TARGETS = [target("t1", "www.example.test"), target("t2", "rift.example.test")];

const report = (over: Partial<Report> = {}): Report =>
  ({
    id: "r1",
    project_id: "p1",
    kind: "technical",
    format: "pdf",
    lang: "en",
    finding_count: 3,
    targets: [],
    base_report_id: null,
    created_at: "2026-11-01T00:00:00Z",
    ...over,
  }) as Report;

/** Opens the dialog from the project's menu; returns the bodies posted to the reports endpoint. */
async function open(targets: object[] = TARGETS, permissions = ["reports:generate", "targets:read"]) {
  const posted: Record<string, unknown>[] = [];
  const calls = stubApi((method, path, body) => {
    if (method === "GET" && path === "/projects/p1/targets") return targets;
    if (method === "POST" && path === "/projects/p1/reports") {
      posted.push(body as Record<string, unknown>);
      return report({ id: "r9", kind: "executive" });
    }
    return undefined;
  });
  renderApp(<GenerateReportMenu projectId="p1" reports={[]} />, { permissions });
  await userEvent.click(screen.getByRole("button", { name: /Generate report/ }));
  await userEvent.click(await screen.findByRole("menuitem", { name: /Executive summary/ }));
  return { posted, calls, dialog: within(await screen.findByRole("dialog")) };
}

afterEach(() => vi.unstubAllGlobals());

describe("GenerateReportDialog targets", () => {
  it("covers every target unless told otherwise", async () => {
    const { posted, dialog } = await open();
    expect(dialog.getByRole("combobox", { name: "Report" })).toHaveTextContent("Executive summary");
    expect(await dialog.findByRole("checkbox", { name: "All targets" })).toBeChecked();
    expect(dialog.getByRole("checkbox", { name: /rift\.example\.test/ })).toBeChecked();

    await userEvent.click(dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ kind: "executive", target_ids: null });
  });

  it("names each target by its name, its address beside it", async () => {
    const { dialog } = await open([target("t1", "shop.example.test", "Shop web"), target("t2", "10.0.0.5")]);
    const shop = (await dialog.findByRole("checkbox", { name: /^Shop web/ })).closest("label")!;
    // The name first, then the address, set as an address.
    expect(shop).toHaveTextContent(/^Shop webshop\.example\.test$/);
    expect(within(shop).getByText("shop.example.test")).toHaveClass("font-mono");
    // No name: the address is the name.
    expect(dialog.getByRole("checkbox", { name: "10.0.0.5" })).toBeInTheDocument();
  });

  it("sends only the targets left ticked", async () => {
    const { posted, dialog } = await open();
    await userEvent.click(await dialog.findByRole("checkbox", { name: /www\.example\.test/ }));
    expect(dialog.getByRole("checkbox", { name: "All targets" })).toHaveAttribute("data-state", "indeterminate");
    expect(dialog.getByText("1 of 2")).toBeInTheDocument();

    await userEvent.click(dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ target_ids: ["t2"] });
  });

  it("goes back to the whole project once every target is ticked again", async () => {
    const { posted, dialog } = await open();
    const www = await dialog.findByRole("checkbox", { name: /www\.example\.test/ });
    await userEvent.click(www);
    await userEvent.click(www);
    await userEvent.click(dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ target_ids: null });
  });

  it("will not generate a report on no targets", async () => {
    const { dialog } = await open();
    await userEvent.click(await dialog.findByRole("checkbox", { name: "All targets" }));
    expect(dialog.getByRole("checkbox", { name: /rift\.example\.test/ })).not.toBeChecked();
    expect(dialog.getByText("Pick at least one target.")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Generate" })).toBeDisabled();

    await userEvent.click(dialog.getByRole("checkbox", { name: "All targets" }));
    expect(dialog.getByRole("button", { name: "Generate" })).toBeEnabled();
  });

  it("offers no choice when the project has a single target", async () => {
    const one = await open([TARGETS[0]!]);
    await vi.waitFor(() => expect(one.calls).toContain("GET /projects/p1/targets"));
    expect(one.dialog.queryByRole("checkbox")).not.toBeInTheDocument();
  });

  it("reports on the whole project for someone who cannot read the targets", async () => {
    const unread = await open(TARGETS, ["reports:generate"]);
    expect(unread.calls).not.toContain("GET /projects/p1/targets");
    await userEvent.click(unread.dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(unread.posted).toHaveLength(1));
    expect(unread.posted[0]).toMatchObject({ target_ids: null });
  });

  it("offers the new report to download in its toast", async () => {
    const { dialog } = await open();
    await userEvent.click(await dialog.findByRole("button", { name: "Generate" }));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({
          title: "Report generated",
          action: { label: "Download", href: "/api/reports/r9/download", download: true },
        }),
      ),
    );
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });
});

describe("GenerateReportDialog without a project", () => {
  it("asks for the project first, then its targets, and generates for it", async () => {
    const posted: Record<string, unknown>[] = [];
    stubApi((method, path, body) => {
      if (method === "GET" && path === "/projects")
        return [
          { id: "p2", name: "Old pilot", organization_name: "Acme", status: "closed" },
          { id: "p1", name: "Shipment Tracking", organization_name: "Brightwater", status: "active" },
        ];
      if (method === "GET" && path === "/projects/p1/targets") return TARGETS;
      if (method === "GET" && path === "/projects/p1/reports") return [];
      if (method === "POST" && path === "/projects/p1/reports") {
        posted.push(body as Record<string, unknown>);
        return report({ id: "r9", project_id: "p1", kind: "executive" });
      }
      return undefined;
    });
    renderApp(<GenerateReportDialog open onOpenChange={() => {}} />, {
      permissions: ["reports:generate", "targets:read"],
    });
    const dialog = within(await screen.findByRole("dialog", { name: "Generate report" }));
    // Project first; nothing to generate until one is picked.
    const fields = dialog.getAllByRole("combobox").map((c) => c.getAttribute("aria-label") ?? c.id);
    expect(fields[0]).toBe("Project");
    expect(dialog.getByRole("button", { name: "Generate" })).toBeDisabled();
    expect(dialog.getByText("Pick a project")).toBeInTheDocument();

    await userEvent.click(dialog.getByRole("combobox", { name: "Project" }));
    const options = (await screen.findAllByRole("option")).map((o) => o.textContent);
    // The live project first.
    expect(options).toEqual(["Shipment TrackingBrightwater", "Old pilotAcme · Closed"]);
    await userEvent.click(screen.getByRole("option", { name: /Shipment Tracking/ }));
    expect(await dialog.findByRole("checkbox", { name: "All targets" })).toBeChecked();
    await userEvent.click(dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({ title: "Report generated", description: "Shipment Tracking · Executive summary · PDF · All targets" }),
    );
  });
});

describe("report scope", () => {
  const narrowed = (...ids: string[]) => report({ targets: ids.map((id) => ({ id, hostname: `${id}.test` })) });

  it("names one target and counts several", () => {
    expect(reportScope(report())).toBeNull();
    expect(reportScope(narrowed("t1"))).toBe("t1.test");
    expect(reportScope(narrowed("t1", "t2"))).toBe("2 targets");
  });

  it("accepts as a delta base only a report that covered the targets", () => {
    expect(coversTargets(report(), null)).toBe(true);
    expect(coversTargets(report(), ["t1"])).toBe(true);
    expect(coversTargets(narrowed("t1", "t2"), ["t1"])).toBe(true);
    expect(coversTargets(narrowed("t1"), ["t2"])).toBe(false);
    expect(coversTargets(narrowed("t1"), null)).toBe(false);
  });
});
