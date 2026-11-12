import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Button, DialogTrigger } from "@/components/ui";
import { toastStore } from "@/lib/toast";
import type { Target } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { RunScanDialog } from "./RunScanDialog";

const TARGET = { id: "t1", project_id: "p1", hostname: "shop.example", type: "web_app" } as Target;

/** Opens the dialog and presses "Build plan"; the server answers `refusal`. */
async function buildPlan(refusal: Response) {
  stubApi((method, path) => {
    if (method === "POST" && path === "/targets/t1/scans") return refusal;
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
  await userEvent.click(await screen.findByRole("button", { name: "Build plan" }));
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
    expect(toastStore.getSnapshot().some((t) => t.title === "Couldn't plan scan")).toBe(false);
  });
});
