import { fireEvent, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import type { Target } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { TargetVerificationPanel } from "./TargetVerificationPanel";

const target = (over: Partial<Target> = {}): Target => ({
  id: "t1",
  project_id: "p1",
  type: "web_app",
  label: "",
  base_url: "https://shop.example",
  hostname: "shop.example",
  status: "draft",
  verification_status: "unverified",
  verification_method: null,
  verified_at: null,
  letter_document_id: null,
  created_at: "2026-01-01T00:00:00Z",
  auth_kind: "none",
  tech_stack: "generic",
  ...over,
});

const INSTRUCTIONS = {
  method: "dns_txt",
  token: "tok",
  dns_record_name: "_riftscope.shop.example",
  dns_record_value: "riftscope-verify=tok",
  well_known_url: "https://shop.example/.well-known/riftscope.txt",
  well_known_body: "tok",
};

const hasToast = (title: string) => toastStore.getSnapshot().some((t) => t.title === title && t.tone === "error");
const count = (calls: string[], call: string) => calls.filter((c) => c === call).length;

describe("TargetVerificationPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the attempt a failed ownership check left behind", async () => {
    const attempts: unknown[] = [];
    const calls = stubApi((method, path) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return attempts;
      if (path === "/targets/t1/verify/dns" && method === "POST") {
        // The API saves the attempt, then answers 422.
        attempts.push({ id: "a1", method: "dns_txt", outcome: "failed", detail: "TXT record not found", created_at: "2026-10-27T12:00:00Z" });
        return apiError(422, "TXT record not found");
      }
      return undefined;
    });
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: ["targets:read", "targets:verify"] });

    expect(await screen.findByText("No verification attempts yet.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Check DNS record" }));
    await vi.waitFor(() => expect(hasToast("Verification failed")).toBe(true));
    expect(await screen.findByText(/TXT record not found/)).toBeInTheDocument();
    expect(count(calls, "GET /targets/t1/attempts")).toBe(2);
  });

  it("links to the letter that is awaiting approval, beside the button that approves it", async () => {
    stubApi((_method, path) => (path === "/targets/t1/attempts" ? [] : undefined));
    renderApp(
      <TargetVerificationPanel
        target={target({ verification_status: "pending_review", verification_method: "signed_letter", letter_document_id: "d7" })}
      />,
      { permissions: ["targets:read", "targets:verify"] },
    );
    expect(await screen.findByRole("button", { name: "Approve letter" })).toBeInTheDocument();
    const letter = screen.getByRole("link", { name: "View letter" });
    expect(letter).toHaveAttribute("href", "/api/documents/d7");
    expect(letter).toHaveAttribute("target", "_blank");
  });

  it("uploads the same letter again after a failed upload", async () => {
    const calls = stubApi((method, path) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return [];
      if (path === "/targets/t1/verify/letter" && method === "PUT") return apiError(413, "File too large");
      return undefined;
    });
    renderApp(<TargetVerificationPanel target={target({ hostname: "10.0.0.5", base_url: "http://10.0.0.5" })} />, {
      permissions: ["targets:read", "targets:verify"],
    });
    const input = (await screen.findByLabelText("Authorization letter")) as HTMLInputElement;
    const letter = new File(["signed"], "letter.pdf", { type: "application/pdf" });

    await userEvent.upload(input, letter);
    await vi.waitFor(() => expect(count(calls, "PUT /targets/t1/verify/letter")).toBe(1));
    // Emptied, so the browser fires `change` when the same file is picked again.
    expect(input.value).toBe("");
    await userEvent.upload(input, letter);
    await vi.waitFor(() => expect(count(calls, "PUT /targets/t1/verify/letter")).toBe(2));
  });

  it("says so when revoking fails", async () => {
    stubApi((method, path) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return [];
      if (path === "/targets/t1/verification/revoke" && method === "POST") return apiError(409, "A scan is running");
      return undefined;
    });
    renderApp(
      <TargetVerificationPanel
        target={target({ status: "ready", verification_status: "verified", verification_method: "dns_txt", verified_at: "2026-10-01T00:00:00Z" })}
      />,
      { permissions: ["targets:read", "targets:manage"] },
    );
    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    await vi.waitFor(() => expect(hasToast("Couldn't revoke")).toBe(true));
  });
});
