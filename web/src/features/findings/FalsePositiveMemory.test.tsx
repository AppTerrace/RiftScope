import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Finding } from "@/lib/types";
import { FalsePositiveMemory } from "./FalsePositiveMemory";

const OPEN = {
  id: "f1",
  title: "Missing security header: x-frame-options",
  status: "open",
  triage_note: "",
  suppressed_by_rule_id: null,
  allowed_transitions: ["confirmed", "false_positive", "risk_accepted"],
} as unknown as Finding;

// jsdom has no ResizeObserver, which the Radix checkbox measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function renderCard(finding: Finding, can: (p: string) => boolean = () => true) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ method: init?.method ?? "GET", url, body: init?.body ? JSON.parse(init.body as string) : undefined });
      const data = { finding, rule: { organization_name: "Acme Corp" }, also_marked: 2 };
      return new Response(JSON.stringify(data), { status: 201, headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = { user: null, isLoading: false, can, refetch: vi.fn(), logout: vi.fn() };
  render(
    <MemoryRouter>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <AuthContext value={auth}>
          <FalsePositiveMemory finding={finding} />
        </AuthContext>
      </QueryClientProvider>
    </MemoryRouter>,
  );
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("FalsePositiveMemory", () => {
  it("says when a rule, not a person, marked the finding", () => {
    renderCard({
      ...OPEN,
      status: "false_positive",
      suppressed_by_rule_id: "r1",
      triage_note: "Marked false positive by rule “Missing security header: x-frame-options” (rule 1234abcd): CDN",
      allowed_transitions: ["open"],
    } as unknown as Finding);
    expect(screen.getByText("suppressed by rule")).toBeInTheDocument();
    expect(screen.getByText(/nobody triaged it by hand/)).toBeInTheDocument();
    // One name for the rules, wherever they are linked from.
    expect(screen.getByRole("link", { name: "False-positive rules" })).toHaveAttribute("href", "/findings/rules");
  });

  it("is not there for a finding no rule holds: rules are made with Mark false positive…", () => {
    renderCard(OPEN);
    expect(screen.queryByText("False-positive rule")).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });
});
