import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Report } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ReportsPage } from "./ReportsPage";

const base: Report = {
  id: "r1",
  project_id: "pr1",
  project_name: "Q4 External Assessment",
  kind: "executive",
  format: "pdf",
  lang: "en",
  title: "Executive Summary",
  filename: "q4-executive-en.pdf",
  content_type: "application/pdf",
  size: 2048,
  finding_count: 1234,
  targets: [],
  base_report_id: null,
  generated_by_name: "Dana Lead",
  created_at: "2026-11-20T10:00:00Z",
  up_to_date: true,
};

const REPORTS: Report[] = [
  base,
  {
    ...base,
    id: "r2",
    kind: "technical",
    format: "docx",
    lang: "id",
    title: "Laporan Teknis",
    filename: "q4-technical-id.docx",
    finding_count: 19,
    up_to_date: false,
    targets: [{ id: "t1", hostname: "shop.acme-retail.test" }],
    created_at: "2026-11-18T10:00:00Z",
  },
  {
    ...base,
    id: "r3",
    project_id: "pr3",
    project_name: "Patient portal retest",
    kind: "closure",
    title: "Closure Letter",
    filename: "portal-closure-en.pdf",
    finding_count: 0,
    generated_by_name: "Riko Tester",
    created_at: "2026-10-26T10:00:00Z",
  },
];

function page(reports = REPORTS) {
  const calls = stubApi((_method, path) => (path === "/reports?limit=500" ? reports : undefined));
  renderApp(<ReportsPage />, { permissions: ["reports:read", "projects:read"], url: "/reports" });
  return calls;
}

const rows = () => within(screen.getByRole("table", { name: "Reports" })).getAllByRole("row").slice(1);

describe("ReportsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists every project's reports: project, kind, format, language, findings, who and when, and a download", async () => {
    page();
    expect(await screen.findByText("3 reports from 2 projects.")).toBeInTheDocument();
    expect(rows()).toHaveLength(3);

    const tech = within(screen.getByText("Laporan Teknis").closest("tr")!);
    expect(tech.getAllByRole("link", { name: "Q4 External Assessment" })[0]).toHaveAttribute("href", "/projects/pr1");
    expect(tech.getAllByText("Technical report").length).toBeGreaterThan(0);
    expect(tech.getAllByText("Word (DOCX)").length).toBeGreaterThan(0);
    expect(tech.getAllByText("Indonesian").length).toBeGreaterThan(0);
    expect(tech.getByText("Out of date")).toBeInTheDocument();
    expect(tech.getByText("shop.acme-retail.test")).toBeInTheDocument();
    expect(tech.getByRole("link", { name: "Download q4-technical-id.docx" })).toHaveAttribute(
      "href",
      "/api/reports/r2/download",
    );

    const exec = within(screen.getByText("Executive Summary").closest("tr")!);
    expect(exec.getByText("1,234")).toBeInTheDocument();
    expect(exec.getByText("by Dana Lead")).toBeInTheDocument();
    expect(exec.queryByText("Out of date")).not.toBeInTheDocument();
    // Never the language's code.
    expect(screen.queryByText("ID")).not.toBeInTheDocument();
  });

  it("filters by project, by kind, and by what is typed", async () => {
    page();
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    await screen.findByText("Executive Summary");

    await user.click(screen.getByRole("combobox", { name: "Project" }));
    await user.click(await screen.findByRole("option", { name: "Patient portal retest" }));
    expect(rows()).toHaveLength(1);
    expect(screen.getByText("Closure Letter")).toBeInTheDocument();

    await user.click(screen.getByRole("combobox", { name: "Project" }));
    await user.click(await screen.findByRole("option", { name: "All projects" }));
    await user.click(screen.getByRole("combobox", { name: "Kind" }));
    await user.click(await screen.findByRole("option", { name: "Technical report" }));
    expect(rows()).toHaveLength(1);
    expect(screen.getByText("Laporan Teknis")).toBeInTheDocument();

    await user.click(screen.getByRole("combobox", { name: "Kind" }));
    await user.click(await screen.findByRole("option", { name: "All kinds" }));
    await user.type(screen.getByRole("searchbox", { name: "Search reports" }), "riko");
    expect(rows()).toHaveLength(1);
    expect(screen.getByText("Closure Letter")).toBeInTheDocument();

    await user.clear(screen.getByRole("searchbox", { name: "Search reports" }));
    await user.type(screen.getByRole("searchbox", { name: "Search reports" }), "nothing like it");
    expect(await screen.findByText("No report matches")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(rows()).toHaveLength(3);
  });

  it("points to a project when there is no report yet", async () => {
    page([]);
    expect(await screen.findByText("No reports yet")).toBeInTheDocument();
    expect(screen.getByText("Reports are generated from a project.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open projects" })).toHaveAttribute("href", "/projects");
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });
});
