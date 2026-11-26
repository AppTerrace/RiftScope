import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp, stubApi } from "@/test/harness";
import { AboutPage } from "./AboutPage";
import { supportText } from "./support";

const ABOUT = {
  version: "0.1.0",
  build: "a1b2c3d",
  engines: [
    { key: "baseline", name: "Built-in checks", available: true },
    { key: "nuclei", name: "Nuclei", available: false },
    { key: "zap", name: "ZAP", available: true },
  ],
};

describe("AboutPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says the version, the build and which engines can run, for anyone", async () => {
    stubApi((_method, path) => (path === "/system/about" ? ABOUT : undefined));
    renderApp(<AboutPage />, { permissions: [] });
    expect(await screen.findByText("Version 0.1.0 · build a1b2c3d")).toBeInTheDocument();
    const engines = screen.getByRole("list", { name: "Engines" });
    expect(within(engines).getByText("Nuclei").closest("li")).toHaveTextContent("Not available");
    expect(within(engines).getByText("ZAP").closest("li")).toHaveTextContent("Available");
    // The design system is for whoever administers the installation.
    expect(screen.queryByRole("link", { name: "Tokens and base components" })).not.toBeInTheDocument();
  });

  it("copies what support needs, and links the design system for an admin", async () => {
    stubApi((_method, path) => (path === "/system/about" ? ABOUT : undefined));
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    renderApp(<AboutPage />, { permissions: ["system:manage"] });
    expect(await screen.findByRole("link", { name: "Tokens and base components" })).toHaveAttribute("href", "/gallery");
    await userEvent.click(screen.getByRole("button", { name: "Copy for support" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const text = (writeText.mock.calls[0] as unknown as [string])[0];
    expect(text).toContain("RiftScope 0.1.0");
    expect(text).toContain("Build: a1b2c3d");
    expect(text).toContain("Engines: Built-in checks yes; Nuclei no; ZAP yes");
  });

  it("says when no build was recorded", () => {
    expect(supportText({ ...ABOUT, build: "" }, "Enterprise", new Date("2026-11-17T04:04:00"))).toMatch(
      /^RiftScope 0\.1\.0\nBuild: not recorded\nEdition: Enterprise\nEngines: .*\nBrowser: .*\nCopied: 17 Nov 2026, 04:04$/,
    );
  });
});
