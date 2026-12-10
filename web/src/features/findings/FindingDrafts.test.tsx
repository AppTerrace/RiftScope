import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { FindingDraft } from "@/lib/types_platform";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { FindingDrafts } from "./FindingDrafts";

const draft = (over: Partial<FindingDraft> = {}): FindingDraft => ({
  id: "d1",
  project_id: "p1",
  project_name: "Shop pentest",
  target_id: "t1",
  target_label: "Shop",
  target_hostname: "shop.example",
  via_token: "rs_ab12cd",
  created_at: "2026-12-10T09:00:00Z",
  title: "Order of another customer can be read",
  description: "The order id is not checked against the session.",
  severity: "high",
  confidence: "medium",
  cwe: "CWE-639",
  cve: "",
  owasp_category: "A01:2021",
  endpoint: "/orders/1002",
  param: "id",
  evidence: "<script>alert(1)</script> HTTP/1.1 200 OK",
  steps_to_reproduce: "1. Sign in as A\n2. Open /orders/1002",
  impact: "",
  tester_remediation: "Check the owner of the order.",
  ...over,
});

const WRITER = ["findings:read", "findings:write"];

function serve(drafts: FindingDraft[], decide: (method: string, path: string) => unknown = () => undefined) {
  return stubApi((method, path) => {
    if (method === "GET" && path === "/finding-drafts") return drafts;
    return decide(method, path);
  });
}

describe("FindingDrafts", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("is nothing at all where no draft waits", async () => {
    const calls = serve([]);
    const { container } = renderApp(<FindingDrafts />, { permissions: WRITER });
    await waitFor(() => expect(calls).toContain("GET /finding-drafts"));
    expect(container).toBeEmptyDOMElement();
  });

  it("is nothing where the drafts could not be read", async () => {
    stubApi(() => apiError(500, "Away"));
    const { container } = renderApp(<FindingDrafts />, { permissions: WRITER });
    await new Promise((r) => setTimeout(r, 20));
    expect(container).toBeEmptyDOMElement();
  });

  it("shows each draft with the token it came through, and what it says once opened", async () => {
    serve([draft(), draft({ id: "d2", title: "Verbose error page", severity: "low", via_token: "rs_zz99" })]);
    renderApp(<FindingDrafts />, { permissions: WRITER });

    const panel = await screen.findByRole("region", { name: "Drafts written through an agent" });
    expect(within(panel).getByText("2 waiting")).toBeInTheDocument();
    const first = within(panel).getByRole("listitem", { name: "Draft: Order of another customer can be read" });
    expect(within(first).getByText("High")).toBeInTheDocument();
    expect(within(first).getByText("rs_ab12cd")).toBeInTheDocument();
    expect(within(first).getByText(/Shop · Shop pentest/)).toBeInTheDocument();
    // What it says is read before it is decided: closed until opened.
    expect(within(first).queryByText("Steps to reproduce")).not.toBeInTheDocument();
    await userEvent.click(within(first).getByRole("button", { expanded: false }));
    expect(within(first).getByText("Steps to reproduce")).toBeInTheDocument();
    expect(within(first).getByText("CWE-639 · A01:2021 · confidence medium")).toBeInTheDocument();
    // Evidence is text, never markup.
    expect(within(first).getByText("<script>alert(1)</script> HTTP/1.1 200 OK")).toBeInTheDocument();
    expect(first.querySelector("script")).toBeNull();
    // A part left empty is left out.
    expect(within(first).queryByText("Impact")).not.toBeInTheDocument();
  });

  it("confirms a draft into a finding and takes it off the list", async () => {
    const calls = serve([draft()], (method, path) =>
      method === "POST" && path === "/finding-drafts/d1/confirm"
        ? { id: "f9", title: "Order of another customer can be read" }
        : undefined,
    );
    renderApp(<FindingDrafts />, { permissions: WRITER });

    await userEvent.click(await screen.findByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(screen.queryByRole("region")).not.toBeInTheDocument());
    expect(calls).toContain("POST /finding-drafts/d1/confirm");
    const said = toastStore.getSnapshot().at(-1)!;
    expect(said.title).toBe("Draft confirmed: it is a finding now");
    expect(said.action).toEqual({ label: "Open the finding", href: "/findings/f9" });
  });

  it("discards a draft", async () => {
    const calls = serve([draft(), draft({ id: "d2", title: "Verbose error page" })], (method, path) =>
      method === "POST" && path === "/finding-drafts/d2/discard" ? new Response(null, { status: 204 }) : undefined,
    );
    renderApp(<FindingDrafts />, { permissions: WRITER });

    const second = await screen.findByRole("listitem", { name: "Draft: Verbose error page" });
    await userEvent.click(within(second).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByText("Verbose error page")).not.toBeInTheDocument());
    expect(calls).toContain("POST /finding-drafts/d2/discard");
    expect(screen.getByText("1 waiting")).toBeInTheDocument();
  });

  it("keeps the draft and says why when confirming is refused", async () => {
    serve([draft()], (method) => (method === "POST" ? apiError(404, "Target not found") : undefined));
    renderApp(<FindingDrafts />, { permissions: WRITER });

    await userEvent.click(await screen.findByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(toastStore.getSnapshot().at(-1)?.title).toBe("Draft not confirmed"));
    expect(toastStore.getSnapshot().at(-1)?.description).toBe("Target not found");
    expect(screen.getByText("Order of another customer can be read")).toBeInTheDocument();
  });

  it("offers only Discard to someone who may not add findings", async () => {
    serve([draft()]);
    renderApp(<FindingDrafts />, { permissions: ["findings:read"] });

    expect(await screen.findByRole("button", { name: "Discard" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
  });
});
