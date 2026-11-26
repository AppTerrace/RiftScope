import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Finding, FindingRemediation } from "@/lib/types";
import { RemediationCard } from "./RemediationCard";

const FINDING = {
  id: "f1",
  target_id: "t1",
  title: "Open redirect via parameter 'next'",
  description: "Supplying an off-site URL redirects to it.",
  severity: "medium",
  cvss4_score: 5.3,
  cwe: "CWE-601",
  cve: "",
  endpoint: "/login",
  param: "next",
} as Finding;

const ADVICE: FindingRemediation = {
  source: "playbook",
  source_label: "Tailored to this finding",
  title: "Validate the 'next' redirect target",
  summary: "",
  short_term: "Reject absolute URLs at the edge.",
  permanent_fix: "Redirect only to same-site relative paths.",
  code_example: "def safe_next(url): ...",
  code_language: "python",
  stack: "generic",
  target_stack: "generic",
  verify: [
    { run: "curl -sI 'https://shop.test/login?next=https://example.org/'", expect: "No off-site Location." },
    { run: "", expect: "Use Retest on the finding." },
  ],
  references: ["https://cheatsheetseries.owasp.org/cheatsheets/x.html"],
  action: "Accept only same-site relative paths in 'next'.",
  engine_advice: "",
};

function renderCard(advice: FindingRemediation, can: (p: string) => boolean = () => false) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      const stack = new URL(url, "http://x").searchParams.get("stack");
      const body = stack ? { ...advice, stack, code_example: `example for ${stack}` } : advice;
      return new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = { user: null, isLoading: false, can, refetch: vi.fn(), logout: vi.fn() };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <RemediationCard finding={FINDING} />
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

describe("RemediationCard", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the tailored fix, its example and how to verify it", async () => {
    renderCard(ADVICE);
    const card = await screen.findByRole("region", { name: "How to fix it" });
    expect(within(card).getByText("Validate the 'next' redirect target")).toBeInTheDocument();
    expect(within(card).getByText("Tailored to this finding")).toBeInTheDocument();
    expect(within(card).getByText("Reject absolute URLs at the edge.")).toBeInTheDocument();
    expect(within(card).getByText("def safe_next(url): ...")).toBeInTheDocument();
    expect(within(card).getByText(/curl -sI 'https:\/\/shop.test\/login/)).toBeInTheDocument();
    expect(within(card).getByText("No off-site Location.")).toBeInTheDocument();
    // The in-app step has no command to copy.
    expect(within(card).getByText("Use Retest on the finding.")).toBeInTheDocument();
    expect(within(card).getAllByRole("button", { name: "Copy command" })).toHaveLength(1);
  });

  it("lets a reader preview another stack without changing the target", async () => {
    const calls = renderCard(ADVICE);
    await screen.findByRole("region", { name: "How to fix it" });
    await userEvent.click(screen.getByRole("combobox", { name: "Technology stack for the example" }));
    await userEvent.click(await screen.findByRole("option", { name: ".NET" }));
    expect(await screen.findByText("example for dotnet")).toBeInTheDocument();
    expect(calls.some((c) => c.startsWith("PATCH"))).toBe(false);
  });

  it("records the stack on the target for someone who manages it", async () => {
    const calls = renderCard(ADVICE, (p) => p === "targets:manage");
    await screen.findByRole("region", { name: "How to fix it" });
    await userEvent.click(screen.getByRole("combobox", { name: "Technology stack for the example" }));
    await userEvent.click(await screen.findByRole("option", { name: "Python" }));
    await vi.waitFor(() => expect(calls).toContain("PATCH /api/targets/t1"));
  });

  it("offers no stack choice when the advice has no code to tailor", async () => {
    renderCard({ ...ADVICE, source: "component", source_label: "Vulnerable component", code_example: "" });
    await screen.findByRole("region", { name: "How to fix it" });
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });

  it("names a CVE reference by its id, not by the site it is on", async () => {
    renderCard({
      ...ADVICE,
      references: ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "https://nvd.nist.gov/vuln/detail/CVE-2021-42013"],
    });
    expect(await screen.findByRole("link", { name: "CVE-2021-41773" })).toHaveAttribute(
      "href",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
    );
    expect(screen.getByRole("link", { name: "CVE-2021-42013" })).toBeInTheDocument();
    expect(screen.queryByText("nvd.nist.gov")).not.toBeInTheDocument();
  });
});
