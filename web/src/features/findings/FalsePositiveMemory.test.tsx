import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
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
  it("creates a rule only with the box ticked and a reason given", async () => {
    const user = userEvent.setup();
    const calls = renderCard(OPEN);
    // Nothing to submit until the box is ticked.
    expect(screen.queryByRole("button", { name: "Reject and remember" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: "Also apply to matching findings" }));
    const submit = screen.getByRole("button", { name: "Reject and remember" });
    expect(submit).toBeDisabled(); // the reason is required
    await user.type(screen.getByLabelText("Reason (required)"), "Blocked at the CDN");
    expect(submit).toBeEnabled();
    await user.click(submit);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({
      method: "POST",
      url: "/api/findings/f1/false-positive-rule",
      // The rule reaches the finding's own target unless more is asked for.
      body: { reason: "Blocked at the CDN", expires_on: null, scope: "target" },
    });
  });

  it("makes a wider rule only when that is chosen", async () => {
    const user = userEvent.setup();
    const calls = renderCard(OPEN);
    await user.click(screen.getByRole("checkbox", { name: "Also apply to matching findings" }));
    // How far a rule reaches is said behind the checkbox's ⓘ, and follows the choice.
    const reach = async () => {
      await user.click(screen.getByRole("button", { name: "About Also apply to matching findings" }));
      const tip = within(screen.getByRole("dialog", { name: "About Also apply to matching findings" }));
      const text = tip.getByText(/the open ones now/).textContent;
      await user.keyboard("{Escape}");
      return text;
    };
    expect(await reach()).toMatch(/on this target: the open ones now/);
    await user.click(screen.getByRole("radio", { name: "Whole organization" }));
    expect(await reach()).toMatch(/on any of the organization's targets: the open ones now/);
    await user.type(screen.getByLabelText("Reason (required)"), "Blocked at the CDN");
    await user.click(screen.getByRole("button", { name: "Reject and remember" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]?.body).toEqual({ reason: "Blocked at the CDN", expires_on: null, scope: "organization" });
  });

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
    expect(screen.getByRole("link", { name: "View rules" })).toHaveAttribute("href", "/findings/rules");
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });

  it("offers nothing to someone who cannot triage", () => {
    renderCard(OPEN, () => false);
    expect(screen.queryByText("False-positive rule")).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });
});
