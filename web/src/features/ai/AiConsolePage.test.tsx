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

describe("AiConsolePage · what approving applies", () => {
  afterEach(() => vi.unstubAllGlobals());

  const serve = (proposals: AiProposal[], extra: (path: string) => unknown = () => undefined) =>
    stubApi((_method, path) => {
      if (path === "/ai") return STATUS;
      if (path === "/ai/agents") return [];
      if (path.startsWith("/ai/proposals")) return proposals;
      return extra(path);
    });

  const triage: AiProposal = {
    ...proposal("s", "pending", "Catalog triage — 2 approve, 1 exclude"),
    agent: "spec",
    subject_type: "spec_document",
    subject_id: "spec1",
    proposed: {
      dispositions: [
        { function_id: "fn1", disposition: "approve", data_sensitivity: "confidential", reason: "Returns user records" },
        { function_id: "fn2", disposition: "approve", data_sensitivity: "restricted", reason: "Deletes an account" },
        { function_id: "fn3", disposition: "exclude", data_sensitivity: "public", reason: "Health probe" },
      ],
      notes: ["Two functions share a path prefix."],
    },
  };
  const fn = (id: string, method: string, path: string, name: string, status = "pending") => ({
    id,
    spec_document_id: "spec1",
    target_id: "t1",
    name,
    method,
    path,
    params: [],
    role_required: "",
    data_sensitivity: "internal",
    business_rules: "",
    source_section: "",
    status,
    created_at: "2026-10-27T12:00:00Z",
  });

  it("lists every function a pending catalog proposal would decide, without a click", async () => {
    const calls = serve([triage], (path) =>
      path === "/specs/spec1"
        ? {
            id: "spec1",
            functions: [
              fn("fn1", "GET", "/api/users", "List users"),
              fn("fn2", "DELETE", "/api/users/{id}", "Delete user", "excluded"),
              fn("fn3", "GET", "/healthz", "Health"),
            ],
          }
        : undefined,
    );
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });

    const table = await screen.findByRole("table", { name: "Proposed decisions" });
    await within(table).findByText("/api/users");
    expect(calls).toContain("GET /specs/spec1");
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent(/GET \/api\/users.*List users.*Approve.*Confidential.*Returns user records/);
    expect(rows[1]).toHaveTextContent(/DELETE \/api\/users\/\{id\}.*Approve.*Restricted.*Deletes an account/);
    // Somebody decided this one since: approving leaves it alone, and says so.
    expect(rows[1]).toHaveTextContent("Already excluded: left as it is");
    expect(rows[2]).toHaveTextContent(/GET \/healthz.*Exclude.*Public.*Health probe/);
    expect(screen.getByText("Two functions share a path prefix.")).toBeInTheDocument();
    expect(screen.queryByText(/item\(s\)/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve" })).toBeInTheDocument();
  });

  it("still lists the functions, by id, when the catalog cannot be read", async () => {
    serve([triage]);
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    const table = await screen.findByRole("table", { name: "Proposed decisions" });
    expect(await within(table).findByText("fn2")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("listed by id only");
  });

  it("shows the text a remediation proposal writes to the finding in full, and each reference as text", async () => {
    const fix = `Validate the invoice owner on the server. ${"Check the session's tenant against the invoice's. ".repeat(40)}End of fix.`;
    const references = [
      "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
      "javascript:alert(document.domain)",
    ];
    serve([
      {
        ...proposal("m", "pending", "Remediation — CWE-639"),
        agent: "remediation",
        proposed: { summary: "Enforce ownership.", short_term: "", permanent_fix: fix, references },
      },
    ]);
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });

    expect(fix.length).toBeGreaterThan(1600);
    const shown = await screen.findByText(fix);
    expect(shown).toHaveTextContent("End of fix.");
    // It is this field, not the summary, that approval writes.
    expect(screen.getByText(/approving writes this to the finding's fix note/).parentElement).toHaveTextContent(
      /^permanent fix/,
    );
    for (const url of references) expect(screen.getByText(url)).toBeInTheDocument();
    // Model output: never a link, whatever it claims to point at.
    expect(screen.queryAllByRole("link").filter((a) => references.includes(a.getAttribute("href") ?? ""))).toEqual([]);
    expect(screen.queryByText(/item\(s\)/)).not.toBeInTheDocument();
  });
});
