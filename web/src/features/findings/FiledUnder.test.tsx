import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { FindingMapping } from "@/lib/types";
import { howFiled } from "./filed";
import { FiledUnder } from "./FiledUnder";

const mapping = (over: Partial<FindingMapping>): FindingMapping => ({
  standard: "owasp_top10",
  version: "2025",
  item: "A05:2025",
  origin: "cwe",
  basis: "CWE-89",
  issued_at: "2026-12-11T08:00:00+00:00",
  ...over,
});

describe("FiledUnder", () => {
  it("is absent for a finding with no mapping", () => {
    const { container } = render(<FiledUnder finding={{ mappings: [], compliance: [] }} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("lists each mapping with its version and where it came from, behind a tip", async () => {
    const user = userEvent.setup();
    render(
      <FiledUnder
        finding={{
          mappings: [
            mapping({}),
            mapping({ version: "2021", item: "A03:2021", origin: "filed", basis: "" }),
            mapping({ standard: "pci_dss", version: "4.0.1", item: "6.2.4", origin: "ai_approved", basis: "ai_proposal:p1" }),
          ],
          compliance: [
            { framework: "pci_dss", framework_label: "PCI DSS v4.0.1", framework_short: "PCI DSS", control: "6.2.4", title: "" },
          ],
        }}
      />,
    );
    expect(screen.queryByText(/A05:2025/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "How this finding is mapped to standards" }));
    expect(await screen.findByText(/OWASP Top 10 2025/)).toBeInTheDocument();
    expect(screen.getByText(/from CWE-89, by the list's own weaknesses/)).toBeInTheDocument();
    expect(screen.getByText(/as the check filed it/)).toBeInTheDocument();
    expect(screen.getByText(/PCI DSS 4\.0\.1/)).toBeInTheDocument();
    expect(screen.getByText(/proposed by a model, approved by a person/)).toBeInTheDocument();
    expect(screen.getByText(/A mapping stays as it was filed\./)).toBeInTheDocument();
  });

  it("says why two editions of the Top 10 differ, where the server says they do", async () => {
    const user = userEvent.setup();
    const note = "A01:2021 is carried on as A01:2025 in the 2025 list, but that list puts CWE-269 in A06:2025: the weakness decides.";
    render(
      <FiledUnder
        finding={{
          mappings: [
            mapping({ version: "2021", item: "A01:2021", origin: "filed", basis: "" }),
            mapping({ item: "A06:2025", basis: "CWE-269", note }),
          ],
          compliance: [],
        }}
      />,
    );
    await user.click(screen.getByRole("button", { name: "How this finding is mapped to standards" }));
    expect(await screen.findByText(note)).toBeInTheDocument();
    // One that agrees carries no such line.
    expect(screen.getAllByText(/the weakness decides/)).toHaveLength(1);
  });

  it("names an ATT&CK technique and says what such a mapping means", async () => {
    const user = userEvent.setup();
    render(
      <FiledUnder
        finding={{
          mappings: [
            mapping({}),
            mapping({
              standard: "mitre_attack",
              version: "20.1",
              item: "T1190",
              origin: "ours",
              basis: "class:code_injection",
              title: "Exploit Public-Facing Application",
            }),
          ],
          compliance: [],
        }}
      />,
    );
    await user.click(screen.getByRole("button", { name: "How this finding is mapped to standards" }));
    expect(await screen.findByText(/MITRE ATT&CK 20\.1/)).toBeInTheDocument();
    expect(screen.getByText(/Exploit Public-Facing Application/)).toBeInTheDocument();
    expect(screen.getByText(/from its weakness class \(code injection\), by RiftScope's own table/)).toBeInTheDocument();
    expect(screen.getByText(/It does not say that anyone did\./)).toBeInTheDocument();
  });

  it("says nothing of ATT&CK where no technique is mapped", async () => {
    const user = userEvent.setup();
    render(<FiledUnder finding={{ mappings: [mapping({})], compliance: [] }} />);
    await user.click(screen.getByRole("button", { name: "How this finding is mapped to standards" }));
    expect(await screen.findByText(/OWASP Top 10 2025/)).toBeInTheDocument();
    expect(screen.queryByText(/It does not say that anyone did/)).toBeNull();
  });

  it("says of a mapping that is not on record that it was worked out now", () => {
    expect(howFiled(mapping({ origin: "computed", issued_at: "" }))).toBe(
      "not on record: worked out now, from this release's tables",
    );
    expect(howFiled(mapping({ origin: "continued", basis: "A02:2021" }))).toBe("carried on from A02:2021");
    expect(howFiled(mapping({ origin: "computed", basis: "class:xss", issued_at: "" }))).toBe(
      "not on record: worked out now, from its weakness class (xss), by RiftScope's own table",
    );
    expect(howFiled(mapping({ origin: "migration" }))).toBe("worked out at an upgrade, from that release's tables");
  });

  it("names the agentic list and the AI Testing Guide, and says a mapping made by its check is one", async () => {
    const user = userEvent.setup();
    const check = "check:injection_probes.ai_tool_call_from_data";
    render(
      <FiledUnder
        finding={{
          mappings: [
            mapping({ standard: "owasp_agentic_top10", version: "2026", item: "ASI01", origin: "ours", basis: check }),
            mapping({ standard: "owasp_aitg", version: "1.0", item: "AITG-APP-06", origin: "ours", basis: check }),
          ],
          compliance: [],
        }}
      />,
    );
    await user.click(screen.getByRole("button", { name: "How this finding is mapped to standards" }));
    expect(await screen.findByText(/OWASP Top 10 for Agentic Applications 2026/)).toBeInTheDocument();
    expect(screen.getByText(/OWASP AI Testing Guide 1\.0/)).toBeInTheDocument();
    expect(howFiled(mapping({ origin: "ours", basis: check }))).toBe(
      "from the check that filed it (injection_probes.ai_tool_call_from_data), by RiftScope's own table",
    );
    expect(howFiled(mapping({ origin: "computed", basis: check, issued_at: "" }))).toBe(
      "not on record: worked out now, from the check that filed it (injection_probes.ai_tool_call_from_data), " +
        "by RiftScope's own table",
    );
  });
});
