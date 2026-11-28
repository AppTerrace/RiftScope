import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Button, DialogTrigger } from "@/components/ui";
import type { Target } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { crawlLimits } from "./crawlLimits";
import { RunScanDialog } from "./RunScanDialog";

const SETTINGS = {
  crawl_max_pages: 30,
  crawl_max_depth: 2,
  crawl_max_pages_passive: 20,
  crawl_max_depth_passive: 1,
  crawl_max_pages_thorough: 100,
  crawl_max_depth_thorough: 3,
};

describe("crawlLimits", () => {
  it("gives each intensity its own page cap and depth", () => {
    expect(crawlLimits(SETTINGS, "passive")).toEqual({ pages: 20, depth: 1 });
    expect(crawlLimits(SETTINGS, "active")).toEqual({ pages: 30, depth: 2 });
    expect(crawlLimits(SETTINGS, "safe")).toEqual({ pages: 30, depth: 2 });
    expect(crawlLimits(SETTINGS, "thorough")).toEqual({ pages: 100, depth: 3 });
  });

  it("reads the one pair for every intensity where a server names no other", () => {
    const old = { crawl_max_pages: 12, crawl_max_depth: 1 };
    expect(crawlLimits(old, "passive")).toEqual({ pages: 12, depth: 1 });
    expect(crawlLimits(old, "thorough")).toEqual({ pages: 12, depth: 1 });
  });
});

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

describe("New scan settings · how far the crawl reads", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says the chosen intensity's pages and depth, and what a crawl fills in", async () => {
    vi.stubGlobal("ResizeObserver", NoopResizeObserver);
    stubApi((_method, path) => {
      if (path === "/system/scan-settings") return { settings: SETTINGS, defaults: SETTINGS, checks: [], updated_at: null };
      if (path === "/system/scan-engines") return { nuclei: { available: false, templates: false } };
      if (path === "/system/scan-state") return { scanning_halted: false };
      if (path === "/system/scan-presets") return [];
      if (path === "/projects/p1") return { id: "p1", allow_destructive: false };
      return undefined;
    });
    renderApp(
      <RunScanDialog
        target={WEB}
        trigger={
          <DialogTrigger asChild>
            <Button>Run scan</Button>
          </DialogTrigger>
        }
      />,
      { permissions: ["scans:run"] },
    );
    await userEvent.click(screen.getByRole("button", { name: "Run scan" }));
    const dialog = within(await screen.findByRole("dialog"));
    const tip = async () => {
      await userEvent.click(dialog.getByRole("button", { name: "About Crawl the site first" }));
      const shown = (await screen.findByRole("dialog", { name: "About Crawl the site first" })).textContent ?? "";
      await userEvent.keyboard("{Escape}");
      return shown;
    };

    await userEvent.click(dialog.getByRole("radio", { name: "Thorough" }));
    await vi.waitFor(async () => expect(await tip()).toContain("up to 100 pages, 3 links deep at this intensity"));
    expect(await tip()).toContain("fills in a search or a filter sent by GET once");

    await userEvent.click(dialog.getByRole("radio", { name: "Passive" }));
    const passive = await tip();
    expect(passive).toContain("up to 20 pages, 1 links deep at this intensity");
    expect(passive).not.toContain("fills in");
  });
});
