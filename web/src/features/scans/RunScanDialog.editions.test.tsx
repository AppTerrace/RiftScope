/* The New-scan dialog says in one line what the edition lacks — Nuclei, ZAP,
   destructive checks, the Focus profile — where the option would be, and
   never asks for it. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Button, DialogTrigger } from "@/components/ui";
import type { Target } from "@/lib/types";
import type { Entitlements } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { RunScanDialog } from "./RunScanDialog";

// jsdom has no ResizeObserver, which the Radix switch measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const TARGET = {
  id: "t1",
  project_id: "p1",
  hostname: "shop.example.test",
  base_url: "https://shop.example.test",
  type: "web_app",
  auth_kind: "none",
} as Target;


function serve(license: Entitlements, target = TARGET) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const planned: Record<string, unknown>[] = [];
  stubApi((method, path, body) => {
    if (path === "/system/entitlements") return license;
    if (path === "/system/scan-engines") return { nuclei: { available: true, templates: true }, zap: { available: true } };
    if (path === "/system/scan-state") return { scanning_halted: false };
    if (path === "/system/scan-presets") return [];
    if (path === "/projects/p1") return { id: "p1", allow_destructive: true };
    if (method === "POST" && path === `/targets/${target.id}/scans/preview`) {
      planned.push(body as Record<string, unknown>);
      return {
        id: "s1",
        target_id: target.id,
        requested_by: "u1",
        profile: "full",
        intensity: "active",
        destructive: false,
        status: "pending_approval",
        plan: { test_classes: [], notes: [] },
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
  const dialog = within(await screen.findByRole("dialog"));
  // The engines are offered once the API says they are installed.
  await dialog.findByText(/Include Nuclei templates|Nuclei templates need/);
  return dialog;
}

/** The one line an option the edition lacks is shown as, and its link. */
function lockLine(dialog: ReturnType<typeof within>, text: string) {
  const line = dialog.getByText(text).closest("p")!;
  expect(within(line).getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
  return line;
}

describe("RunScanDialog · editions", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("on Community, says in a line each that Nuclei, ZAP, destructive checks and Focus need another edition, and plans without them", async () => {
    const planned = serve(entitlements("community"));
    const dialog = await open();

    // No switch that cannot be switched on: a line in its place, with where to license it.
    expect(await dialog.findByText("Nuclei templates need Standard.")).toBeInTheDocument();
    lockLine(dialog, "Nuclei templates need Standard.");
    expect(dialog.queryByRole("switch", { name: "Include Nuclei templates" })).not.toBeInTheDocument();
    lockLine(dialog, "ZAP scans need Standard.");
    expect(dialog.queryByRole("switch", { name: "Include ZAP passive scan" })).not.toBeInTheDocument();
    // Destructive checks: no switch, even on a project that authorizes them.
    lockLine(dialog, "Destructive tests need Standard.");
    expect(dialog.queryByRole("switch", { name: "Include destructive checks" })).not.toBeInTheDocument();
    // Focus is not offered as a profile; the line says which edition has it.
    lockLine(dialog, "Focus scans need Professional.");
    const profiles = within(dialog.getByRole("radiogroup", { name: "Scan profile" })).getAllByRole("radio");
    expect(profiles.map((p) => p.textContent)).toEqual(["Quick", "Full"]);
    // No marker or paragraph is left over from the old way of saying it.
    expect(dialog.queryByText(/This install runs Community/)).not.toBeInTheDocument();

    await userEvent.click(dialog.getByRole("button", { name: "Review the plan" }));
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ use_nuclei: false, use_zap: false, destructive: false });
  });

  it("on Standard, offers Nuclei with no lock and sends it", async () => {
    const planned = serve(entitlements("standard"));
    const dialog = await open();
    // Focus is still Professional's: once the license is read, its line says so.
    expect(await dialog.findByText("Focus scans need Professional.")).toBeInTheDocument();
    const nuclei = dialog.getByRole("switch", { name: "Include Nuclei templates" });
    await vi.waitFor(() => expect(nuclei).toBeEnabled());
    expect(dialog.queryByText(/need Standard\./)).not.toBeInTheDocument();
    expect(dialog.getByRole("switch", { name: "Include destructive checks" })).toBeEnabled();

    await userEvent.click(nuclei);
    await userEvent.click(dialog.getByRole("button", { name: "Review the plan" }));
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ use_nuclei: true });
  });

  it("says a target with login credentials needs authenticated scanning", async () => {
    serve(entitlements("community"), { ...TARGET, auth_kind: "cookie" } as Target);
    const dialog = await open();
    expect(await dialog.findByText("Authenticated scanning needs Standard.")).toBeInTheDocument();
    lockLine(dialog, "Authenticated scanning needs Standard.");
    // What can be done about it is a click away, beside the line.
    await userEvent.click(dialog.getByRole("button", { name: "About scanning this target" }));
    expect(
      within(screen.getByRole("dialog", { name: "About scanning this target" })).getByText(
        /Clear them on its page to scan it anonymously/,
      ),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(dialog.getByRole("button", { name: "Review the plan" })).toBeDisabled();
  });
});
