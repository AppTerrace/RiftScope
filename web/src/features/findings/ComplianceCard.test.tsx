import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ComplianceControl, Finding } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ComplianceCard } from "./ComplianceCard";

const control = (framework_label: string, control: string, title: string): ComplianceControl => ({
  framework: framework_label,
  framework_label,
  framework_short: framework_label,
  control,
  title,
});

const finding = (compliance?: ComplianceControl[]) => ({ id: "f1", compliance }) as Finding;

describe("ComplianceCard", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists the mapped controls under their framework", async () => {
    renderApp(
      <ComplianceCard
        finding={finding([
          control("PCI DSS v4.0.1", "6.2.4", "Software is engineered to prevent common attacks"),
          control("PCI DSS v4.0.1", "9.9.9", ""),
          control("ISO/IEC 27001:2022 Annex A", "A.8.28", "Secure coding"),
        ])}
      />,
    );
    const pci = within(screen.getByRole("list", { name: "PCI DSS v4.0.1" })).getAllByRole("listitem");
    expect(pci).toHaveLength(2);
    expect(pci[0]).toHaveTextContent("6.2.4Software is engineered to prevent common attacks");
    // A control the catalog dropped since is still shown, and says so.
    expect(pci[1]).toHaveTextContent("9.9.9No longer in the catalog");
    expect(within(screen.getByRole("list", { name: "ISO/IEC 27001:2022 Annex A" })).getByText("Secure coding")).toBeInTheDocument();
    // Without ai:propose there is nothing to press but the card's ⓘ, which says what a mapping is worth.
    expect(screen.getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual(["About Compliance"]);
    await userEvent.click(screen.getByRole("button", { name: "About Compliance" }));
    expect(
      within(screen.getByRole("dialog", { name: "About Compliance" })).getByText(/depends on the system's scope/),
    ).toBeInTheDocument();
  });

  it("proposes a mapping, which changes nothing until it is approved", async () => {
    const calls = stubApi((method, path, body) => {
      if (method === "POST" && path === "/ai/proposals") {
        expect(body).toEqual({ agent: "compliance", subject_id: "f1" });
        return { id: "p1", agent: "compliance", title: "3 controls · PCI DSS, ISO 27001, ASVS" };
      }
      if (path.startsWith("/ai/proposals?")) return [];
      return undefined;
    });
    // An older server sends no `compliance` at all.
    renderApp(<ComplianceCard finding={finding(undefined)} />, { permissions: ["ai:propose"] });
    expect(screen.getByText(/Not mapped to a compliance control yet/)).toBeInTheDocument();
    // Where a proposal is decided is said behind the ⓘ, in the words Approvals uses.
    await userEvent.click(screen.getByRole("button", { name: "About Compliance" }));
    const about = within(screen.getByRole("dialog", { name: "About Compliance" }));
    expect(about.getByText(/a Lead or Admin approves it on this page or in Approvals/)).toBeInTheDocument();
    expect(about.queryByText(/AI Console/)).not.toBeInTheDocument();
    await userEvent.keyboard("{Escape}");

    await userEvent.click(await screen.findByRole("button", { name: "Propose a mapping" }));
    await waitFor(() => expect(calls).toContain("POST /ai/proposals"));
    // Still unmapped: the proposal waits for a decision.
    expect(screen.getByText(/Not mapped to a compliance control yet/)).toBeInTheDocument();
  });

  it("does not ask again while a mapping proposal waits", async () => {
    stubApi((_method, path) =>
      path.startsWith("/ai/proposals?")
        ? [{ id: "p1", agent: "compliance", status: "pending", subject_id: "f1", title: "2 controls" }]
        : undefined,
    );
    renderApp(<ComplianceCard finding={finding([])} />, { permissions: ["ai:propose"] });
    expect(await screen.findByText("A mapping proposal waits for a decision.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Propose/ })).not.toBeInTheDocument();
  });
});
