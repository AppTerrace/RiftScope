/* The Run-scan dialog marks what the edition lacks — Nuclei, ZAP, destructive
   checks, the Focus profile — and never asks for it. */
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

const NUCLEI = "The Nuclei engine needs Standard or above. This install runs Community.";

function serve(license: Entitlements, target = TARGET) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const planned: Record<string, unknown>[] = [];
  stubApi((method, path, body) => {
    if (path === "/system/entitlements") return license;
    if (path === "/system/scan-engines") return { nuclei: { available: true, templates: true }, zap: { available: true } };
    if (path === "/system/scan-state") return { scanning_halted: false };
    if (path === "/system/scan-presets") return [];
    if (path === "/projects/p1") return { id: "p1", allow_destructive: true };
    if (method === "POST" && path === `/targets/${target.id}/scans`) {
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
  // The engines' switches appear once the API says they are installed.
  await dialog.findByRole("switch", { name: "Include Nuclei templates" });
  return dialog;
}

describe("RunScanDialog · editions", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("on Community, marks Nuclei, ZAP, destructive checks and Focus, and plans without them", async () => {
    const planned = serve(entitlements("community"));
    const dialog = await open();

    expect(await dialog.findByRole("button", { name: `Standard: ${NUCLEI}` })).toHaveTextContent("Standard");
    expect(dialog.getByRole("switch", { name: "Include Nuclei templates" })).toBeDisabled();
    expect(dialog.getByRole("switch", { name: "Include ZAP passive scan" })).toBeDisabled();
    expect(
      dialog.getByRole("button", { name: "Standard: ZAP passive scans need Standard or above. This install runs Community." }),
    ).toBeInTheDocument();
    // Destructive checks: no switch, even on a project that authorizes them.
    expect(dialog.queryByRole("switch", { name: "Include destructive checks" })).not.toBeInTheDocument();
    expect(dialog.getByText("Destructive testing needs Standard or above. This install runs Community.")).toBeInTheDocument();
    expect(
      dialog.getByRole("button", {
        name: "Professional: Focus scans and function catalogs need Professional or above. This install runs Community.",
      }),
    ).toBeInTheDocument();

    // Focus can be looked at, not planned.
    await userEvent.click(dialog.getByRole("radio", { name: "Focus" }));
    expect(dialog.getByRole("button", { name: "Build plan" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("radio", { name: "Full" }));

    await userEvent.click(dialog.getByRole("button", { name: "Build plan" }));
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ use_nuclei: false, use_zap: false, destructive: false });
  });

  it("on Standard, offers Nuclei with no marker and sends it", async () => {
    const planned = serve(entitlements("standard"));
    const dialog = await open();
    const nuclei = dialog.getByRole("switch", { name: "Include Nuclei templates" });
    await vi.waitFor(() => expect(nuclei).toBeEnabled());
    expect(dialog.queryByRole("button", { name: /^Standard:/ })).not.toBeInTheDocument();
    expect(dialog.getByRole("switch", { name: "Include destructive checks" })).toBeEnabled();
    // Focus is still Professional's.
    expect(dialog.getByRole("button", { name: /^Professional: Focus scans/ })).toBeInTheDocument();

    await userEvent.click(nuclei);
    await userEvent.click(dialog.getByRole("button", { name: "Build plan" }));
    await vi.waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ use_nuclei: true });
  });

  it("says a target with login credentials needs authenticated scanning", async () => {
    serve(entitlements("community"), { ...TARGET, auth_kind: "cookie" } as Target);
    const dialog = await open();
    expect(
      await dialog.findByText(/Authenticated scanning needs Standard or above\. This install runs Community\./),
    ).toHaveTextContent("clear them on its page to scan it anonymously");
    expect(dialog.getByRole("button", { name: "Build plan" })).toBeDisabled();
  });
});
