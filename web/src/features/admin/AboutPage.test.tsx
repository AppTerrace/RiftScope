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

  it("lists the standards files the installation reads, each with its version and digest", async () => {
    const STANDARDS = {
      standards: [
        {
          id: "cwe",
          version: "5.0",
          kind: "catalogue",
          title: "CWE List Version 5.0",
          source: "https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip",
          published_at: "https://cwe.mitre.org/data/index.html",
          retrieved: "2026-12-11",
          file: "app/standards/cwe_5.0.json",
          sha256: "ab12cd34ef56".padEnd(64, "0"),
          ours: false,
        },
        {
          id: "riftscope_attack_crosswalk",
          version: "1",
          kind: "crosswalk",
          title: "Weakness classes to ATT&CK techniques (this product's own)",
          source: "docs/adr/0021-standards-registry.md",
          published_at: "docs/adr/0021-standards-registry.md",
          retrieved: "2026-12-11",
          file: "app/standards/riftscope_attack_crosswalk.json",
          sha256: "9".repeat(64),
          ours: true,
        },
      ],
      top10: { editions: ["2021", "2025"], new_projects_count_by: "2025", a_project_that_chose_nothing: "2021" },
    };
    stubApi((_method, path) =>
      path === "/system/about" ? ABOUT : path === "/system/standards" ? STANDARDS : undefined,
    );
    renderApp(<AboutPage />, { permissions: [] });
    const list = await screen.findByRole("list", { name: "Standards" });
    const cwe = within(list).getByText("CWE List Version 5.0").closest("li")!;
    expect(cwe).toHaveTextContent("5.0");
    expect(cwe).toHaveTextContent("cwe_5.0.json · ab12cd34ef56");
    expect(within(cwe).getByTitle(`SHA-256 ${"ab12cd34ef56".padEnd(64, "0")}`)).toBeInTheDocument();
    expect(within(list).getByText(/this product's own/)).toBeInTheDocument();
  });

  it("says when no build was recorded", () => {
    expect(supportText({ ...ABOUT, build: "" }, "Enterprise", new Date("2026-11-17T04:04:00"))).toMatch(
      /^RiftScope 0\.1\.0\nBuild: not recorded\nEdition: Enterprise\nEngines: .*\nBrowser: .*\nCopied: 17 Nov 2026, 04:04$/,
    );
  });
});
