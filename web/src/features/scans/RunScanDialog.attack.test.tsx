/* The Run-scan dialog as it is opened from an app's analysis to attack the
   app's backend: a Focus scan of the approved functions with the destructive
   checks asked for — and the same two keys as any other destructive scan. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Button, DialogTrigger } from "@/components/ui";
import type { Target } from "@/lib/types";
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
  id: "t-api",
  project_id: "p1",
  hostname: "api.example.test",
  base_url: "https://api.example.test",
  type: "api",
  auth_kind: "none",
} as Target;

function serve(allowDestructive: boolean) {
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  const planned: Record<string, unknown>[] = [];
  stubApi((method, path, body) => {
    if (path === "/system/entitlements") return entitlements("enterprise");
    if (path === "/system/scan-engines") return { nuclei: { available: false, templates: false } };
    if (path === "/system/scan-state") return { scanning_halted: false };
    if (path === "/system/scan-presets") return [];
    if (path === "/projects/p1") return { id: "p1", allow_destructive: allowDestructive };
    if (path === "/targets/t-api/catalog")
      return [
        { id: "f1", method: "GET", path: "/v1/users/{id}", name: "GET /v1/users/{id}", params: [], data_sensitivity: "internal" },
        { id: "f2", method: "POST", path: "/v1/auth/login", name: "POST /v1/auth/login", params: [], data_sensitivity: "internal" },
      ];
    if (method === "POST" && path === "/targets/t-api/scans/preview") {
      planned.push(body as Record<string, unknown>);
      return {
        id: "s1",
        target_id: "t-api",
        requested_by: "u1",
        profile: "focus",
        intensity: "active",
        destructive: allowDestructive,
        status: "pending_approval",
        plan: { test_classes: [], notes: [], destructive_classes: [] },
      };
    }
    return undefined;
  });
  renderApp(
    <RunScanDialog
      target={TARGET}
      attack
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

describe("RunScanDialog · attack scan of an app's backend", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens on a Focus scan of the approved functions with the destructive checks asked for", async () => {
    const planned = serve(true);
    // Open without a click — and nothing has been planned by that.
    const dialog = within(await screen.findByRole("dialog"));
    expect(await dialog.findByRole("switch", { name: "Include destructive checks" })).toBeChecked();
    // What a Focus attack does is behind the switch's ⓘ.
    await userEvent.click(dialog.getByRole("button", { name: "About Include destructive checks" }));
    expect(
      within(screen.getByRole("dialog", { name: "About Include destructive checks" })).getByText(
        /attacks its approved functions as an API's/,
      ),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(await dialog.findByText("/v1/users/{id}")).toBeInTheDocument();
    expect(planned).toEqual([]);

    await userEvent.click(dialog.getByRole("button", { name: "Review the plan" }));
    await waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ profile: "focus", function_ids: ["f1", "f2"], destructive: true });
  });

  it("asks for no attack on a project whose Rules of Engagement do not authorize one", async () => {
    const planned = serve(false);
    const dialog = within(await screen.findByRole("dialog"));
    await dialog.findByText("/v1/users/{id}");
    await userEvent.click(dialog.getByRole("button", { name: "Review the plan" }));
    await waitFor(() => expect(planned).toHaveLength(1));
    expect(planned[0]).toMatchObject({ profile: "focus", function_ids: ["f1", "f2"], destructive: false });
  });
});
