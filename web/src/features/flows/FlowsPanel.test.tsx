import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { Flow } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { FlowsPanel } from "./FlowsPanel";

const target = { id: "t1", project_id: "p1", hostname: "shop.example.test" } as TargetRow;

function flow(over: Partial<Flow> = {}): Flow {
  return {
    id: "f1",
    target_id: "t1",
    name: "Checkout",
    status: "learned",
    recording: { steps: 10, starts_at: "https://shop.example.test/shop", clicks: 5, typed_into: [] },
    chain: [
      { index: 0, request: "GET /shop", writes: false, fields: [], status: 200, led_to: "" },
      {
        index: 1,
        request: "POST /cart/add",
        writes: true,
        fields: [
          { name: "csrf", kind: "text", value: "", comes_from: "request 1", secret: false, number: false },
          { name: "price", kind: "text", value: "40", comes_from: "", secret: false, number: true },
        ],
        status: 302,
        led_to: "/cart",
      },
      { index: 2, request: "POST /checkout/pay", writes: true, fields: [], status: 302, led_to: "/confirm" },
      { index: 3, request: "POST /checkout/confirm", writes: true, fields: [], status: 302, led_to: "/orders/1" },
    ],
    shows: "Thank you — your order is placed.",
    marks: { must: [], once: [], values: [], success: "" },
    tests: [],
    left_out: [],
    learned_at: "2026-11-21T10:00:00Z",
    approved_at: null,
    created_at: "2026-11-21T09:00:00Z",
    ...over,
  };
}

function renderPanel(flows: Flow[], can: (p: string) => boolean = () => true) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : null });
      const answer = url.endsWith("/entitlements")
        ? { features: ["scan.destructive"], edition: "enterprise", limits: {} }
        : url.endsWith("/flows")
          ? flows
          : { ...flows[0], tests: [{ kind: "control", title: "The flow as it was recorded", sends: ["GET /shop"], then_if_not_through: [] }] };
      return new Response(JSON.stringify(answer), { headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = { user: null, isLoading: false, can, refetch: vi.fn(), logout: vi.fn() };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <FlowsPanel target={target} />
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

describe("FlowsPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says that walking and testing place an order, and lists the flows", async () => {
    renderPanel([flow()]);
    expect(screen.getByText(/an order is placed each time/)).toBeInTheDocument();
    expect(await screen.findByText("Checkout")).toBeInTheDocument();
    expect(screen.getByText("Walked — to review")).toBeInTheDocument();
    expect(screen.getByText(/10 recorded steps · 3 requests that change something/)).toBeInTheDocument();
    // Nothing was marked yet: there is nothing to approve, and nothing to test.
    expect(screen.queryByRole("button", { name: "Approve for testing" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Test it" })).not.toBeInTheDocument();
  });

  it("plans a scan that walks the flow, with the destructive key", async () => {
    const calls = renderPanel([flow({ status: "recorded", chain: [] })]);
    await userEvent.click(await screen.findByRole("button", { name: "Walk it" }));
    await vi.waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    const sent = calls.find((c) => c.method === "POST");
    expect(sent?.url).toBe("/api/targets/t1/scans");
    expect(sent?.body).toEqual({ flow_id: "f1", flow_mode: "learn", destructive: true });
  });

  it("saves what the reviewer marks, and nothing they did not", async () => {
    const calls = renderPanel([flow()]);
    await userEvent.click(await screen.findByRole("button", { name: "Review" }));
    const dialog = screen.getByRole("dialog");
    // What an earlier answer gives is said to come from there; a number can be marked.
    expect(within(dialog).getByText("from the answer to request 1")).toBeInTheDocument();
    expect(within(dialog).getByText(/its last page said: “Thank you/)).toBeInTheDocument();
    // The flow's last request cannot be the step that is left out.
    expect(
      within(dialog).getByRole("checkbox", { name: "POST /checkout/confirm must not be left out" }),
    ).toBeDisabled();
    await userEvent.click(within(dialog).getByRole("checkbox", { name: "POST /checkout/pay must not be left out" }));
    await userEvent.click(
      within(dialog).getByRole("checkbox", { name: "price of POST /cart/add was settled by an earlier step" }),
    );
    await userEvent.type(within(dialog).getByLabelText("What success looks like"), "Thank you");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save review" }));
    await vi.waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const saved = calls.find((c) => c.method === "PUT");
    expect(saved?.url).toBe("/api/flows/f1/review");
    expect(saved?.body).toEqual({
      must: [2],
      once: [],
      values: [{ link: 1, field: "price" }],
      success: "Thank you",
    });
    expect(await within(dialog).findByText(/As saved: 1 runs of the flow/)).toBeInTheDocument();
  });

  it("offers the test only for an approved flow, and approval only once it has tests", async () => {
    const tests = [{ kind: "control", title: "The flow as it was recorded", sends: [], then_if_not_through: [] }];
    const calls = renderPanel([flow({ tests }), flow({ id: "f2", name: "Transfer", status: "approved", tests })]);
    expect(await screen.findByRole("button", { name: "Approve for testing" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Test it" }));
    await vi.waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      flow_id: "f2",
      flow_mode: "test",
      destructive: true,
    });
  });

  it("asks before it removes a flow, and says what goes", async () => {
    const calls = renderPanel([flow()]);
    await userEvent.click(await screen.findByRole("button", { name: "Remove Checkout" }));
    const question = within(screen.getByRole("dialog", { name: "Remove “Checkout”?" }));
    expect(question.getByText(/has to be recorded and uploaded again/)).toBeInTheDocument();
    await userEvent.click(question.getByRole("button", { name: "Cancel" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);

    await userEvent.click(screen.getByRole("button", { name: "Remove Checkout" }));
    await userEvent.click(screen.getByRole("button", { name: "Remove flow" }));
    await vi.waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.url.endsWith("/flows/f1"))).toBe(true));
  });

  it("shows flows to someone who may only read, without anything to press", async () => {
    renderPanel([flow()], (p) => p === "targets:read");
    expect(await screen.findByText("Checkout")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Walk it/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Upload recording" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove Checkout" })).not.toBeInTheDocument();
  });
});
