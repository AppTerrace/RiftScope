import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { SuppressionRule } from "@/lib/types_platform";
import { renderApp, stubApi } from "@/test/harness";
import { SuppressionRulesPage } from "./SuppressionRulesPage";

const rule = (over: Partial<SuppressionRule>): SuppressionRule => ({
  id: "r1",
  organization_id: "o1",
  organization_name: "Acme Retail",
  scope: "target",
  project_id: "p1",
  project_name: "Q4 External Assessment",
  target_id: "t1",
  target_label: "Shop web",
  endpoint_prefix: "",
  test_class: "security_headers",
  cwe: "CWE-693",
  param: "x-frame-options",
  title: "Missing security header: x-frame-options",
  reason: "Framing is blocked at the CDN",
  enabled: true,
  expires_on: null,
  active: true,
  source_finding_id: "f1",
  created_by_name: "Riko Tester",
  created_at: "2026-11-20T10:00:00Z",
  suppressed_findings: 3,
  ...over,
});

describe("SuppressionRulesPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sits under Findings, with what it is for behind its ⓘ", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/suppression-rules"
        ? [rule({}), rule({ id: "r2", title: "Old rule", active: false, suppressed_findings: 1, test_class: "nuclei" })]
        : undefined,
    );
    renderApp(<SuppressionRulesPage />, { permissions: ["findings:read", "findings:triage"], url: "/findings/rules" });
    expect(screen.getByRole("heading", { level: 1, name: "False-positive rules" })).toBeInTheDocument();
    expect(await screen.findByText("2 rules · 4 findings marked")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "About False-positive rules" }));
    expect(
      within(screen.getByRole("dialog", { name: "About False-positive rules" })).getByText(/When a rule expires/),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");

    // Checks by the names testers know, not the scanner's.
    const first = within(screen.getByRole("row", { name: /Missing security header/ }));
    expect(first.getByText("Security headers")).toBeInTheDocument();
    expect(screen.queryByText("security_headers")).not.toBeInTheDocument();
    const old = within(screen.getByRole("row", { name: /Old rule/ }));
    expect(old.getByText("Nuclei")).toBeInTheDocument();
    expect(old.getByText("Expired")).toBeInTheDocument();
  });

  it("says how a rule is made when there is none", async () => {
    stubApi((method, path) => (method === "GET" && path === "/suppression-rules" ? [] : undefined));
    renderApp(<SuppressionRulesPage />, { permissions: ["findings:read", "findings:triage"] });
    expect(await screen.findByText("No false-positive rules")).toBeInTheDocument();
    expect(screen.queryByText(/rules ·/)).not.toBeInTheDocument();
  });

  it("links what a rule marked to those findings", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/suppression-rules" ? [rule({}), rule({ id: "r2", title: "Unused", suppressed_findings: 0 })] : undefined,
    );
    renderApp(<SuppressionRulesPage />, { permissions: ["findings:read", "findings:triage"] });
    expect(
      await screen.findByRole("link", { name: "3 findings marked by the rule for Missing security header: x-frame-options" }),
    ).toHaveAttribute("href", "/findings?view=closed&rule=r1");
    expect(within(screen.getByRole("row", { name: /Unused/ })).queryByRole("link")).not.toBeInTheDocument();
  });

  it("asks before an expiry that opens the findings it marked again", async () => {
    const patches: unknown[] = [];
    stubApi((method, path, body) => {
      if (method === "GET" && path === "/suppression-rules") return [rule({})];
      if (method === "PATCH" && path === "/suppression-rules/r1") {
        patches.push(body);
        return rule({ expires_on: (body as { expires_on: string }).expires_on });
      }
      return undefined;
    });
    renderApp(<SuppressionRulesPage />, { permissions: ["findings:read", "findings:triage"] });
    const row = within(await screen.findByRole("row", { name: /Missing security header/ }));
    expect(row.getByText(/^Never/)).toBeInTheDocument();
    await userEvent.click(row.getByRole("button", { name: /Set an expiry of the rule/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "Set when the rule expires" }));
    // Nothing is saved on picking a day: the dialog asks first, and says what follows.
    await userEvent.type(dialog.getByLabelText("Last day the rule applies"), "2099-06-30");
    expect(patches).toEqual([]);
    expect(dialog.getByRole("status")).toHaveTextContent("the 3 findings it marked are open again");
    await userEvent.click(dialog.getByRole("button", { name: "Set expiry" }));
    await waitFor(() => expect(patches).toEqual([{ expires_on: "2099-06-30" }]));
  });

  it("leaves a rule for a whole project to a Lead or Admin", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/suppression-rules" ? [rule({ scope: "project", target_id: null, target_label: null })] : undefined,
    );
    const tester = renderApp(<SuppressionRulesPage />, { permissions: ["findings:read", "findings:triage"] });
    const row = within(await screen.findByRole("row", { name: /Missing security header/ }));
    expect(row.getByText(/Lead or Admin/)).toBeInTheDocument();
    expect(row.getByRole("switch")).toBeDisabled();
    expect(row.queryByRole("button", { name: /Delete/ })).not.toBeInTheDocument();
    expect(row.queryByRole("button", { name: /expiry/ })).not.toBeInTheDocument();
    tester.unmount();

    renderApp(<SuppressionRulesPage />, { permissions: ["findings:read", "findings:triage", "projects:manage"] });
    const lead = within(await screen.findByRole("row", { name: /Missing security header/ }));
    expect(lead.getByRole("switch")).toBeEnabled();
    expect(lead.getByRole("button", { name: /Delete/ })).toBeInTheDocument();
  });
});
