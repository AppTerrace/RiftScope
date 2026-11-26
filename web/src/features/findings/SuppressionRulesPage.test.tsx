import { screen, within } from "@testing-library/react";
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
    expect(screen.getByRole("link", { name: "Findings" })).toHaveAttribute("href", "/findings");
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
});
