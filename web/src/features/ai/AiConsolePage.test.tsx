import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AiProposal, ProposalStatus } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { AiConsolePage } from "./AiConsolePage";

const proposal = (id: string, status: ProposalStatus, title: string): AiProposal => ({
  id,
  agent: "triage",
  status,
  subject_type: "finding",
  subject_id: "f1",
  project_id: "p1",
  title,
  summary: "",
  proposed: {},
  rationale: "",
  mode: "heuristic",
  model: "rules",
  redaction: {},
  usage: {},
  apply_ref: "",
  created_by_name: "Ana",
  reviewed_by_name: null,
  reviewed_at: null,
  decision_note: "",
  created_at: "2026-10-27T12:00:00Z",
});

describe("AiConsolePage · proposal tabs", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists under a tab exactly the proposals its count promises", async () => {
    stubApi((_method, path) => {
      if (path === "/ai") {
        return { enabled: true, mode: "heuristic", configured_mode: "heuristic", model_label: "Rules", offline: true, air_gapped: false, redact_pii: true, base_url_set: false, error: null };
      }
      if (path === "/ai/agents") return [];
      if (path.startsWith("/ai/proposals")) {
        return [
          proposal("a", "pending", "Waiting for review"),
          proposal("b", "applied", "Priority written to the finding"),
          proposal("c", "approved", "Advisory summary accepted"),
          proposal("d", "rejected", "Declined suggestion"),
        ];
      }
      return undefined;
    });
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"] });

    await screen.findByText("Waiting for review");
    // The tab's count: the applied proposal and the approved (advisory) one.
    await userEvent.click(screen.getByRole("radio", { name: /^Approved\s*2$/ }));
    expect(screen.getByText("Priority written to the finding")).toBeInTheDocument();
    expect(screen.getByText("Advisory summary accepted")).toBeInTheDocument();
    expect(screen.queryByText("Waiting for review")).not.toBeInTheDocument();
    expect(screen.queryByText("Declined suggestion")).not.toBeInTheDocument();
  });
});

const STATUS = { enabled: true, mode: "heuristic", configured_mode: "heuristic", model_label: "Rules", offline: true, air_gapped: false, redact_pii: true, base_url_set: false, error: null };

describe("AiConsolePage · an APK code review", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows what it proposes to file before anyone approves it", async () => {
    const review: AiProposal = {
      ...proposal("r", "pending", "2 findings proposed in com.example.shop"),
      agent: "apk_review",
      subject_type: "apk_analysis",
      proposed: {
        findings: [
          {
            title: "Certificate validation is overridden",
            severity: "high",
            confidence: "low",
            cwe: "CWE-295",
            file: "com/example/shop/net/TrustAll.java",
            line: 18,
            description: "A TrustManager whose checkServerTrusted does nothing accepts any certificate.",
            evidence: "18:     public void checkServerTrusted(X509Certificate[] chain, String type) {",
          },
          { title: "A system command is run", severity: "medium", cwe: "CWE-78", file: "com/example/shop/Boot.java", line: null },
        ],
        files_reviewed: 12,
      },
    };
    stubApi((_method, path) => {
      if (path === "/ai") return STATUS;
      if (path === "/ai/agents") return [];
      if (path.startsWith("/ai/proposals")) return [review];
      return undefined;
    });
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });

    // Open without a click: approving files these, so they are there to be read.
    const list = await screen.findByRole("list", { name: "Proposed findings" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    const first = items[0]!;
    const second = items[1]!;
    expect(within(first).getByText("Certificate validation is overridden")).toBeInTheDocument();
    expect(within(first).getByText(/TrustAll\.java:18 · CWE-295 · low confidence/)).toBeInTheDocument();
    expect(within(first).getByText(/public void checkServerTrusted/)).toBeInTheDocument();
    expect(within(second).getByText(/Boot\.java · CWE-78/)).toBeInTheDocument();
    expect(screen.queryByText("2 item(s)")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve" })).toBeInTheDocument();
  });

  it("offers no mobile app to plan a scan for", async () => {
    stubApi((_method, path) => {
      if (path === "/ai") return STATUS;
      if (path === "/ai/agents") {
        return [{ kind: "planner", title: "Planner", description: "", subject_type: "target", apply_permission: "scans:run" }];
      }
      if (path.startsWith("/ai/proposals")) return [];
      if (path === "/targets") {
        return [
          { id: "t1", type: "web_app", label: "", hostname: "shop.example.test" },
          { id: "t2", type: "mobile_app", label: "", hostname: "com.example.shop" },
        ];
      }
      if (path === "/findings" || path === "/projects") return [];
      return undefined;
    });
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"] });
    // Radix holds pointer events on the page while a list is open.
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    await user.click(await screen.findByRole("button", { name: /Propose with AI/ }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("combobox", { name: "Agent" }));
    await user.click(await screen.findByRole("option", { name: /Planner/ }));
    await user.click(await within(dialog).findByRole("combobox", { name: "Target" }));
    expect(await screen.findByRole("option", { name: "shop.example.test" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "com.example.shop" })).not.toBeInTheDocument();
  });
});
