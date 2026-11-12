import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Report } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { GenerateReportDialog } from "./GenerateReportDialog";
import { coversTargets, reportScope } from "./scope";

const target = (id: string, host: string) => ({ id, base_url: `https://${host}`, hostname: host, label: "" });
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

/** Opens the dialog; returns the bodies posted to the reports endpoint. */
async function open(targets = TARGETS, permissions = ["reports:generate", "targets:read"]) {
  const posted: Record<string, unknown>[] = [];
  const calls = stubApi((method, path, body) => {
    if (method === "GET" && path === "/projects/p1/targets") return targets;
    if (method === "POST" && path === "/projects/p1/reports") {
      posted.push(body as Record<string, unknown>);
      return report();
    }
    return undefined;
  });
  renderApp(<GenerateReportDialog projectId="p1" reports={[]} />, { permissions });
  await userEvent.click(screen.getByRole("button", { name: /Generate report/ }));
  await userEvent.click(await screen.findByRole("menuitem", { name: /Executive summary/ }));
  return { posted, calls, dialog: within(await screen.findByRole("dialog")) };
}

describe("GenerateReportDialog targets", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("covers every target unless told otherwise", async () => {
    const { posted, dialog } = await open();
    expect(await dialog.findByRole("checkbox", { name: "All targets" })).toBeChecked();
    expect(dialog.getByRole("checkbox", { name: /rift\.example\.test/ })).toBeChecked();

    await userEvent.click(dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ target_ids: null });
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
