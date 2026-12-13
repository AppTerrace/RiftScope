import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { MethodologyItem, MethodologyMatrix, TargetRow } from "@/lib/types_ext";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { CoveragePanel } from "./CoveragePanel";

const TARGET = { id: "t1", project_id: "p1", project_status: "active", type: "web_app" } as unknown as TargetRow;

const item = (over: Partial<MethodologyItem>): MethodologyItem => ({
  id: "WSTG-INFO-02",
  framework: "wstg",
  area: "INFO",
  area_title: "Information gathering",
  title: "Which web server answers",
  status: "tested",
  status_label: "Tested, nothing found",
  left: "",
  needs: [],
  sources: [],
  finding_count: 0,
  findings: [],
  mark: null,
  ...over,
});

const ITEMS: MethodologyItem[] = [
  item({
    sources: [
      { kind: "check", label: "check", key: "banner_disclosure", depth: "full", state: "ran", scan_id: "s1", at: "2026-11-20T10:00:00Z", detail: "" },
    ],
  }),
  item({
    id: "WSTG-INPV-01",
    area: "INPV",
    area_title: "Input validation",
    title: "Reflected cross-site scripting",
    status: "finding",
    finding_count: 3,
    findings: [{ id: "f1", title: "Unescaped reflection of parameter 'q'", severity: "medium", status: "open" }],
  }),
  item({
    id: "WSTG-INPV-05",
    area: "INPV",
    area_title: "Input validation",
    title: "SQL injection",
    status: "partly",
    left: "Second-order injection.",
    needs: ["a scan with the destructive authorization"],
    sources: [
      { kind: "check", label: "check", key: "input_reflection", depth: "partly", state: "ran", scan_id: "s1", at: "2026-11-20T10:00:00Z", detail: "" },
      { kind: "attack", label: "destructive class", key: "active_sql_injection", depth: "partly", state: "cut_short", scan_id: "s2", at: "2026-11-20T11:00:00Z", detail: "stopped — the request budget of 10 was reached" },
      // Two parts of one class: each is named, and neither stands for the other.
      { kind: "check", label: "check", key: "graphql", subtest: "endpoint", name: "graphql (endpoint)", depth: "partly", state: "ran", scan_id: "s1", at: "2026-11-20T10:00:00Z", detail: "" },
      { kind: "model", label: "requests a model wrote", key: "sql", subtest: "", name: "sql", depth: "partly", state: "ran", scan_id: "s1", at: "2026-11-20T10:00:00Z", detail: "" },
    ],
  }),
  item({
    id: "WSTG-SESS-06",
    area: "SESS",
    area_title: "Session management",
    title: "Logout",
    status: "person",
    left: "Whether a session still works after logging out.",
  }),
];

const matrix = (items: MethodologyItem[]): MethodologyMatrix => ({
  target_id: "t1",
  applies: true,
  frameworks: { wstg: "OWASP Web Security Testing Guide v4.2" },
  summary: { finding: 1, incomplete: 0, not_tested: 0, person: 1, partly: 1, by_hand: 0, tested: 1, not_applicable: 0, total: 4 },
  items,
});

afterEach(() => vi.unstubAllGlobals());

describe("CoveragePanel", () => {
  it("opens on what is still to do, by area, and says what each case rests on", async () => {
    stubApi((method, path) => (method === "GET" && path === "/targets/t1/methodology" ? matrix(ITEMS) : undefined));
    renderApp(<CoveragePanel target={TARGET} />, { permissions: ["targets:read"] });

    expect(await screen.findByText("1 tested · 1 partly · 1 with findings · 4 cases")).toBeInTheDocument();
    expect(screen.getByText("OWASP Web Security Testing Guide v4.2")).toBeInTheDocument();
    // "To do" is the filter it opens on: the tested case and the finding are elsewhere.
    expect(screen.queryByRole("button", { name: /Information gathering/ })).not.toBeInTheDocument();
    const inputs = screen.getByRole("button", { name: /Input validation/ });
    // The count says what it counts: one to do, not "1 of 2".
    expect(inputs).toHaveTextContent("1 to do");
    expect(inputs).not.toHaveTextContent("of 2");
    expect(inputs).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(inputs);

    expect(screen.getByText("WSTG-INPV-05")).toBeInTheDocument();
    expect(screen.getByText("Partly tested")).toBeInTheDocument();
    expect(screen.getByText(/input reflection \(check, covers part\) — ran/)).toBeInTheDocument();
    expect(screen.getByText(/graphql \(endpoint\) \(check, covers part\) — ran/)).toBeInTheDocument();
    expect(screen.getByText(/sql \(requests a model wrote, covers part\) — ran/)).toBeInTheDocument();
    expect(
      screen.getByText(/active sql injection \(destructive class, covers part\) — did not finish: stopped — the request budget/),
    ).toBeInTheDocument();
    expect(screen.getByText("To test it: a scan with the destructive authorization.")).toBeInTheDocument();
    expect(screen.getByText("For a person: Second-order injection.")).toBeInTheDocument();
    // No right to record a test: no button to.
    expect(screen.queryByRole("button", { name: "Mark WSTG-INPV-05" })).not.toBeInTheDocument();
  });

  it("lists a case's findings, and how many more there are", async () => {
    stubApi(() => matrix(ITEMS));
    renderApp(<CoveragePanel target={TARGET} />, { permissions: ["targets:read"] });
    await userEvent.click(await screen.findByRole("radio", { name: /Findings/ }));
    await userEvent.click(screen.getByRole("button", { name: /Input validation/ }));
    const link = screen.getByRole("link", { name: "Unescaped reflection of parameter 'q'" });
    expect(link).toHaveAttribute("href", "/findings/f1");
    expect(screen.getByText("and 2 more")).toBeInTheDocument();
  });

  it("records a mark, and takes it back", async () => {
    const marked = ITEMS.map((i) =>
      i.id === "WSTG-SESS-06"
        ? {
            ...i,
            status: "by_hand" as const,
            mark: { revision: "r1", status: "tested" as const, note: "Ends at logout.", finding_id: null, marked_by: "u1", marked_by_name: "Sari", marked_at: "2026-11-21T08:00:00Z" },
          }
        : i,
    );
    let current = ITEMS;
    const bodies: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path !== "/targets/t1/methodology" && !path.startsWith("/targets/t1/methodology/WSTG-SESS-06?if_revision=")) return undefined;
      if (method === "PUT") {
        bodies.push(body);
        current = marked;
      }
      if (method === "DELETE") current = ITEMS;
      return matrix(current);
    });
    renderApp(<CoveragePanel target={TARGET} />, { permissions: ["targets:read", "findings:write"] });
    await userEvent.click(await screen.findByRole("button", { name: /Session management/ }));
    await userEvent.click(screen.getByRole("button", { name: "Mark WSTG-SESS-06" }));

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("For a person: Whether a session still works after logging out.")).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText("Note"), "Ends at logout.");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(calls).toContain("PUT /targets/t1/methodology/WSTG-SESS-06?if_revision=absent");
    expect(bodies).toEqual([{ status: "tested", note: "Ends at logout.", finding_id: null }]);

    // Done by hand: it left "To do" for "Done", with who recorded it.
    await userEvent.click(await screen.findByRole("radio", { name: /Done/ }));
    expect(await screen.findByText("Tested by hand")).toBeInTheDocument();
    expect(screen.getByText(/Sari, .* — Ends at logout\./)).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Mark WSTG-SESS-06" }));
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Remove mark" }));
    expect(calls).toContain("DELETE /targets/t1/methodology/WSTG-SESS-06?if_revision=r1");
    expect(await screen.findByRole("radio", { name: /To do/ })).toHaveTextContent("2");
  });

  it("automatically groups incomplete records without changing the recorded outcome", async () => {
    const saved = item({
      status: "not_applicable",
      mark: {
        revision: "r1", status: "not_applicable", note: "", finding_id: "f1",
        marked_by: "u1", marked_by_name: "Sari", marked_at: "2026-11-21T08:00:00Z",
        review_reasons: ["missing_note", "finding_conflict", "newer_record"],
      },
    });
    const calls = stubApi(() => matrix([saved, ...ITEMS.slice(1, 2)]));
    renderApp(<CoveragePanel target={TARGET} />, { permissions: ["targets:read"] });
    await userEvent.click(await screen.findByRole("radio", { name: "Review notes 1" }));
    await userEvent.click(screen.getByRole("button", { name: /Information gathering/ }));
    expect(screen.getByText(/reviewer left no explanation/)).toBeInTheDocument();
    expect(screen.getByText(/finding is associated/)).toBeInTheDocument();
    expect(screen.getByText(/newer record is available/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Mark WSTG/ })).not.toBeInTheDocument();
    expect(calls).toEqual(["GET /targets/t1/methodology"]);
  });

  it("keeps the draft and asks the reviewer to reconcile a competing save", async () => {
    const changed = item({
      ...ITEMS[3],
      status: "by_hand",
      mark: {
        revision: "r2", status: "tested", note: "Other review", finding_id: null,
        marked_by: "u2", marked_by_name: "Maya", marked_at: "2026-11-21T09:00:00Z",
      },
    });
    let current = ITEMS;
    const calls = stubApi((method, path) => {
      if (method === "PUT" && path.endsWith("if_revision=absent")) {
        current = [changed];
        return apiError(409, "Record changed");
      }
      return matrix(current);
    });
    renderApp(<CoveragePanel target={TARGET} />, { permissions: ["targets:read", "findings:write"] });
    await userEvent.click(await screen.findByRole("button", { name: /Session management/ }));
    await userEvent.click(screen.getByRole("button", { name: "Mark WSTG-SESS-06" }));
    const d = within(await screen.findByRole("dialog"));
    await userEvent.type(d.getByLabelText("Note"), "My draft");
    await userEvent.click(d.getByRole("button", { name: "Save" }));
    expect(await d.findByText("Other review")).toBeInTheDocument();
    expect(d.getByLabelText("Note")).toHaveValue("My draft");
    expect(d.getByRole("button", { name: "Save" })).toBeDisabled();
    await userEvent.click(d.getByRole("button", { name: "Keep my draft" }));
    await userEvent.click(d.getByRole("button", { name: "Save" }));
    expect(calls).toContain("PUT /targets/t1/methodology/WSTG-SESS-06?if_revision=r2");
  });

  it("offers no marking on a closed project, and nothing for a target the method does not apply to", async () => {
    stubApi(() => matrix(ITEMS));
    const closed = { ...TARGET, project_status: "closed" } as TargetRow;
    const { unmount } = renderApp(<CoveragePanel target={closed} />, { permissions: ["targets:read", "findings:write"] });
    await userEvent.click(await screen.findByRole("button", { name: /Session management/ }));
    expect(screen.queryByRole("button", { name: "Mark WSTG-SESS-06" })).not.toBeInTheDocument();
    unmount();

    stubApi(() => ({ ...matrix([]), applies: false }));
    const { container } = renderApp(<CoveragePanel target={TARGET} />, { permissions: ["targets:read"] });
    await vi.waitFor(() => expect(container).toBeEmptyDOMElement());
  });
});
