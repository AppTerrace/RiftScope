import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Route, Routes, useLocation } from "react-router-dom";

import { toastStore } from "@/lib/toast";
import type { Report } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { DRAFT, RELEASED } from "@/test/reports";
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
  ...RELEASED,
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
    expect(await screen.findByText("3 reports from 2 projects · 1 out of date")).toBeInTheDocument();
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

  it("says of each report whether it is a draft or released, and its version", async () => {
    page([base, { ...base, id: "r9", title: "Technical report", kind: "technical", ...DRAFT, version: 3 }]);
    const released = within((await screen.findByText("Executive Summary")).closest("tr")!);
    expect(released.getByText("Released")).toBeInTheDocument();
    const draft = within(screen.getByText("Technical report", { selector: "span.font-medium" }).closest("tr")!);
    expect(draft.getByText("Draft")).toBeInTheDocument();
    expect(draft.getByText("v3")).toBeInTheDocument();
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
    expect(screen.getByText("None is ready for you to read. A Lead or Tester generates them from a project.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open projects" })).toHaveAttribute("href", "/projects");
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });
});

/** What the address bar would show. */
function Where() {
  const location = useLocation();
  return <output aria-label="Address">{location.pathname + location.search}</output>;
}

describe("ReportsPage · generating", () => {
  afterEach(() => vi.unstubAllGlobals());

  const GENERATE = ["reports:read", "reports:generate", "projects:read"];

  function serve({ second = false, sample = false } = {}) {
    const posted: { path: string; body: unknown }[] = [];
    stubApi((method, path, body) => {
      if (path === "/reports?limit=500") return REPORTS;
      if (method === "GET" && path === "/projects")
        return [
          { id: "pr1", name: "Q4 External Assessment", organization_name: "Acme", status: "active" },
          ...(second ? [{ id: "pr2", name: "Mobile banking", organization_name: "Acme", status: "active" }] : []),
          ...(sample
            ? [{ id: "pr-sample", name: "Sample project", organization_name: "Practice (sample)", status: "active", is_sample: true }]
            : []),
        ];
      if (method === "GET" && path === "/projects/pr1/reports") return REPORTS.slice(0, 2);
      if (method === "POST") {
        posted.push({ path, body });
        return { ...base, id: "new", ...(body as object) };
      }
      return undefined;
    });
    return posted;
  }

  const renderReports = (permissions: string[], url = "/reports") =>
    renderApp(
      <Routes>
        <Route
          path="/reports"
          element={
            <>
              <ReportsPage />
              <Where />
            </>
          }
        />
      </Routes>,
      { permissions, url },
    );

  it("generates a report from here, the project its first field", async () => {
    const posted = serve();
    renderReports(GENERATE);
    await screen.findByText("Executive Summary");
    await userEvent.click(screen.getByRole("button", { name: "Generate report" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Generate report" }));
    expect(dialog.getAllByRole("combobox")[0]).toHaveAccessibleName("Project");
    expect(screen.getByLabelText("Address")).toHaveTextContent("/reports?new=1");

    // The only project is already chosen.
    await vi.waitFor(() =>
      expect(dialog.getByRole("combobox", { name: "Project" })).toHaveTextContent("Q4 External Assessment"),
    );
    expect(dialog.queryByText("Pick a project")).not.toBeInTheDocument();
    await userEvent.click(dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ path: "/projects/pr1/reports", body: { kind: "executive", format: "pdf" } });
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByLabelText("Address")).toHaveTextContent(/^\/reports$/);
  });

  it("never offers the sample project: no report is made from it", async () => {
    serve({ sample: true });
    renderReports(GENERATE, "/reports?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "Generate report" }));
    // The one real project is the only choice, and so already chosen.
    await vi.waitFor(() =>
      expect(dialog.getByRole("combobox", { name: "Project" })).toHaveTextContent("Q4 External Assessment"),
    );
    await userEvent.click(dialog.getByRole("combobox", { name: "Project" }));
    expect(screen.queryByRole("option", { name: /Sample project/ })).not.toBeInTheDocument();
  });

  it("asks which project when there is more than one", async () => {
    const posted = serve({ second: true });
    renderReports(GENERATE, "/reports?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "Generate report" }));
    expect(await dialog.findByText("Pick a project")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Generate" })).toBeDisabled();
    await userEvent.click(dialog.getByRole("combobox", { name: "Project" }));
    await userEvent.click(await screen.findByRole("option", { name: /Q4 External Assessment/ }));
    await userEvent.click(dialog.getByRole("button", { name: "Generate" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ path: "/projects/pr1/reports" });
  });

  it("opens Generate report from /reports?new=1", async () => {
    serve();
    renderReports(GENERATE, "/reports?new=1");
    expect(await screen.findByRole("dialog", { name: "Generate report" })).toBeInTheDocument();
  });

  it("offers nothing to generate to someone who may only read reports", async () => {
    page();
    await screen.findByText("Executive Summary");
    expect(screen.queryByRole("button", { name: "Generate report" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Regenerate/ })).not.toBeInTheDocument();
  });

  it("regenerates an out-of-date report with the same options, and offers the new one to download", async () => {
    const posted = serve();
    renderReports(GENERATE);
    const tech = within((await screen.findByText("Laporan Teknis")).closest("tr")!);
    // Only the out-of-date row offers it.
    expect(within(screen.getByText("Executive Summary").closest("tr")!).queryByRole("button", { name: /^Regenerate/ })).toBeNull();
    await userEvent.click(tech.getByRole("button", { name: "Regenerate Laporan Teknis" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toEqual({
      path: "/projects/pr1/reports",
      body: { kind: "technical", format: "docx", lang: "id", base_report_id: null, target_ids: ["t1"] },
    });
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({
        title: "Report generated",
        action: { label: "Download", href: "/api/reports/new/download", download: true },
      }),
    );
  });
});
