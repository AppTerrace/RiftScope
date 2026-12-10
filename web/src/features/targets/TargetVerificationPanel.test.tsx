import { fireEvent, screen, within } from "@testing-library/react";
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

  it("offers a network range the signed letter only, and says why", async () => {
    const calls = stubApi((method, path) => {
      if (path === "/targets/t1/verification") return { ...INSTRUCTIONS, dns_record_name: null, well_known_url: null };
      if (path === "/targets/t1/attempts") return [];
      if (path === "/targets/t1/verify/letter" && method === "PUT") return target({ verification_status: "pending_review" });
      return undefined;
    });
    renderApp(
      <TargetVerificationPanel
        target={target({ type: "network_range", base_url: "10.0.0.0/24", hostname: "10.0.0.0/24" })}
      />,
      { permissions: ["targets:read", "targets:verify"] },
    );
    const letter = await screen.findByLabelText("Authorization letter");
    expect(screen.getByText("A range is verified by a signed authorization letter that names it.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About verifying a range" }));
    expect(
      within(screen.getByRole("dialog", { name: "About verifying a range" })).getByText(
        "A DNS record or a file on one host says nothing about the others.",
      ),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    // No choice of method, and neither check that the API would refuse.
    expect(screen.queryByRole("radiogroup", { name: "Verification method" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Check DNS record" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Fetch and check file" })).not.toBeInTheDocument();
    expect(screen.queryByText(/a bare IP has no DNS name/)).not.toBeInTheDocument();

    await userEvent.upload(letter, new File(["signed"], "letter.pdf", { type: "application/pdf" }));
    await vi.waitFor(() => expect(count(calls, "PUT /targets/t1/verify/letter")).toBe(1));
    expect(calls.some((c) => /verify\/(dns|well-known)/.test(c))).toBe(false);
  });

  it("offers the letter only even when a range's record names another method", async () => {
    stubApi((_method, path) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return [];
      return undefined;
    });
    renderApp(
      <TargetVerificationPanel
        target={target({
          type: "network_range",
          base_url: "10.0.0.0/24",
          hostname: "10.0.0.0/24",
          verification_status: "pending",
          verification_method: "dns_txt",
        })}
      />,
      { permissions: ["targets:read", "targets:verify"] },
    );
    expect(await screen.findByLabelText("Authorization letter")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Check DNS record" })).not.toBeInTheDocument();
  });

  it("still offers an ordinary target every method", async () => {
    stubApi((_method, path) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return [];
      return undefined;
    });
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: ["targets:read", "targets:verify"] });
    const methods = within(await screen.findByRole("radiogroup", { name: "Verification method" })).getAllByRole("radio");
    expect(methods.map((m) => m.textContent)).toEqual(["DNS TXT", "Well-known", "Letter"]);
    expect(screen.queryByText(/A range is verified by a signed authorization letter/)).not.toBeInTheDocument();
  });

  it("revokes a verification only after saying that what runs on the target stops", async () => {
    const calls = stubApi((method, path) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return [];
      if (path === "/targets/t1/scans") {
        return [
          { id: "s1", status: "running" },
          { id: "s2", status: "queued" },
          { id: "s3", status: "completed" },
        ];
      }
      if (path === "/targets/t1/verification/revoke" && method === "POST") return target({ verification_status: "revoked" });
      return undefined;
    });
    renderApp(
      <TargetVerificationPanel
        target={target({ status: "ready", verification_status: "verified", verification_method: "dns_txt", verified_at: "2026-10-01T00:00:00Z" })}
      />,
      { permissions: ["targets:read", "targets:manage", "targets:verify"] },
    );
    await userEvent.click(await screen.findByRole("button", { name: "Revoke verification…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Revoke the verification?" }));
    expect(dialog.getByText(/goes back to draft/)).toBeInTheDocument();
    expect(await dialog.findByText("1 running scan stops now. 1 approved or queued scan will not start.")).toBeInTheDocument();
    expect(calls).not.toContain("POST /targets/t1/verification/revoke");
    await userEvent.click(dialog.getByRole("button", { name: "Revoke verification" }));
    await vi.waitFor(() => expect(calls).toContain("POST /targets/t1/verification/revoke"));
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("offers Revoke only to who may revoke: a Lead or Admin", async () => {
    stubApi((_method, path) => (path === "/targets/t1/attempts" ? [] : undefined));
    renderApp(
      <TargetVerificationPanel
        target={target({ status: "ready", verification_status: "verified", verification_method: "dns_txt", verified_at: "2026-10-01T00:00:00Z" })}
      />,
      { permissions: ["targets:read"] },
    );
    await screen.findByText("Marked ready");
    expect(screen.queryByRole("button", { name: /Revoke/ })).not.toBeInTheDocument();
  });

  it("says so when revoking fails", async () => {
    stubApi((method, path) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return [];
      if (path === "/targets/t1/scans") return [];
      if (path === "/targets/t1/verification/revoke" && method === "POST") return apiError(409, "A scan is running");
      return undefined;
    });
    renderApp(
      <TargetVerificationPanel
        target={target({ status: "ready", verification_status: "verified", verification_method: "dns_txt", verified_at: "2026-10-01T00:00:00Z" })}
      />,
      { permissions: ["targets:read", "targets:manage", "targets:verify"] },
    );
    fireEvent.click(await screen.findByRole("button", { name: "Revoke verification…" }));
    fireEvent.click(await screen.findByRole("button", { name: "Revoke verification" }));
    await vi.waitFor(() => expect(hasToast("Couldn't revoke")).toBe(true));
  });

  it("says a letter is in review and who sent it, and disables Approve for its uploader with the reason", async () => {
    const calls = stubApi((_method, path) => (path === "/targets/t1/attempts" ? [] : undefined));
    renderApp(
      <TargetVerificationPanel
        target={{
          ...target({ verification_status: "pending_review", verification_method: "signed_letter", letter_document_id: "d7" }),
          letter_uploaded_by_name: "Priya Raman",
          can_approve_letter: false,
        }}
      />,
      { permissions: ["targets:read", "targets:verify"] },
    );
    expect(await screen.findByText("· uploaded by Priya Raman")).toBeInTheDocument();
    expect(screen.getAllByText("Letter in review").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Approve letter" })).toBeDisabled();
    expect(
      screen.getByText(/A second Lead or Admin approves it: not whoever uploaded the letter or registered its targets\./),
    ).toBeInTheDocument();
    // Where that person finds it; adding one is offered only to whoever manages users.
    expect(screen.getByRole("link", { name: "Approvals" })).toHaveAttribute("href", "/approvals?kind=letter");
    expect(screen.queryByRole("link", { name: "Add a Lead or Admin" })).not.toBeInTheDocument();
    expect(calls).not.toContain("POST /targets/t1/verify/letter/approve");
  });

  it("lets a second reviewer approve the letter", async () => {
    const calls = stubApi((method, path) => {
      if (path === "/targets/t1/attempts") return [];
      if (path === "/targets/t1/verify/letter/approve" && method === "POST") return target({ verification_status: "verified" });
      return undefined;
    });
    renderApp(
      <TargetVerificationPanel
        target={{
          ...target({ verification_status: "pending_review", verification_method: "signed_letter", letter_document_id: "d7" }),
          letter_uploaded_by_name: "Priya Raman",
          can_approve_letter: true,
        }}
      />,
      { permissions: ["targets:read", "targets:verify"] },
    );
    await userEvent.click(await screen.findByRole("button", { name: "Approve letter" }));
    await vi.waitFor(() => expect(calls).toContain("POST /targets/t1/verify/letter/approve"));
    expect(screen.queryByText(/A second Lead or Admin approves it/)).not.toBeInTheDocument();
  });
});

describe("TargetVerificationPanel · a letter and the approval policy", () => {
  afterEach(() => vi.unstubAllGlobals());

  const serve = (policy: { letter_second_approver: boolean; letter_other_reviewers: number }) =>
    stubApi((_method, path) => {
      if (path === "/targets/t1/verification") return { ...INSTRUCTIONS, ...policy };
      if (path === "/targets/t1/attempts") return [];
      return undefined;
    });
  const ADMIN = ["targets:read", "targets:verify", "targets:manage", "users:manage", "system:manage"];
  const letterTab = async () => userEvent.click(await screen.findByRole("radio", { name: "Letter" }));

  it("says before the upload that nobody else could approve a letter, and where that changes", async () => {
    serve({ letter_second_approver: true, letter_other_reviewers: 0 });
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: ADMIN });
    await letterTab();
    const note = await screen.findByRole("note");
    expect(note).toHaveTextContent("There is no other Lead or Admin to approve a letter. The other methods need nobody else.");
    expect(within(note).getByRole("link", { name: "Add a Lead or Admin" })).toHaveAttribute("href", "/admin/users");
    expect(within(note).getByRole("link", { name: "change the approval policy" })).toHaveAttribute(
      "href",
      "/admin/scan-configuration?tab=approval",
    );
  });

  it("starts a bare address on the file check, not the letter, when nobody else could approve one", async () => {
    serve({ letter_second_approver: true, letter_other_reviewers: 0 });
    renderApp(<TargetVerificationPanel target={target({ hostname: "203.0.113.9", base_url: "https://203.0.113.9" })} />, {
      permissions: ADMIN,
    });
    expect(await screen.findByRole("button", { name: "Fetch and check file" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Well-known" })).toBeChecked();
  });

  it("says nothing of it where someone else can approve", async () => {
    serve({ letter_second_approver: true, letter_other_reviewers: 2 });
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: ADMIN });
    await letterTab();
    expect(await screen.findByText(/A second reviewer must approve it\./)).toBeInTheDocument();
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
  });

  it("tells the uploader they approve it themselves where the policy asks for no second person", async () => {
    serve({ letter_second_approver: false, letter_other_reviewers: 0 });
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: ADMIN });
    await letterTab();
    expect(await screen.findByText(/Upload a signed authorization letter, then approve it\./)).toBeInTheDocument();
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
  });

  it("says an approval of one's own letter is recorded as such", async () => {
    serve({ letter_second_approver: false, letter_other_reviewers: 0 });
    renderApp(
      <TargetVerificationPanel
        target={{
          ...target({ verification_status: "pending_review", verification_method: "signed_letter", letter_document_id: "d7" }),
          can_approve_letter: true,
        }}
      />,
      { permissions: ADMIN },
    );
    expect(await screen.findByRole("button", { name: "Approve letter" })).toBeEnabled();
    expect(
      await screen.findByText("No second approver is asked for: if you uploaded it, the approval is recorded as your own."),
    ).toBeInTheDocument();
  });
});

describe("TargetVerificationPanel · verified and ready in one act", () => {
  afterEach(() => vi.unstubAllGlobals());

  const MANAGER = ["targets:read", "targets:verify", "targets:manage"];
  const READY = "Mark it ready to scan once it is verified";

  function serve() {
    const sent: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/targets/t1/verification") return INSTRUCTIONS;
      if (path === "/targets/t1/attempts") return [];
      if (method === "POST" && (path === "/targets/t1/verify/dns" || path === "/targets/t1/verify/letter/approve")) {
        sent.push(body);
        const ready = (body as { mark_ready?: boolean } | undefined)?.mark_ready !== false;
        return target({ verification_status: "verified", status: ready ? "ready" : "draft" });
      }
      return undefined;
    });
    return sent;
  }
  const said = (title: string) => toastStore.getSnapshot().some((t) => t.title === title);

  it("marks the target ready with the check, the box ticked from the start", async () => {
    const sent = serve();
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: MANAGER });
    expect(await screen.findByRole("checkbox", { name: READY })).toBeChecked();
    await userEvent.click(screen.getByRole("button", { name: "Check DNS record" }));
    await vi.waitFor(() => expect(sent).toEqual([{ mark_ready: true }]));
    await vi.waitFor(() => expect(said("Ownership verified — ready to scan")).toBe(true));
  });

  it("verifies only, when the box is unticked, and says it is not ready yet", async () => {
    const sent = serve();
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: MANAGER });
    await userEvent.click(await screen.findByRole("checkbox", { name: READY }));
    await userEvent.click(screen.getByRole("button", { name: "Check DNS record" }));
    await vi.waitFor(() => expect(sent).toEqual([{ mark_ready: false }]));
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Ownership verified", description: "shop.example · not marked ready yet" }),
      ),
    );
  });

  it("asks the letter's approver the same", async () => {
    const sent = serve();
    renderApp(
      <TargetVerificationPanel
        target={{
          ...target({ verification_status: "pending_review", verification_method: "signed_letter", letter_document_id: "d7" }),
          can_approve_letter: true,
        }}
      />,
      { permissions: MANAGER },
    );
    expect(await screen.findByRole("checkbox", { name: READY })).toBeChecked();
    await userEvent.click(screen.getByRole("button", { name: "Approve letter" }));
    await vi.waitFor(() => expect(sent).toEqual([{ mark_ready: true }]));
  });

  it("does not ask someone who may not mark targets ready", async () => {
    const sent = serve();
    renderApp(<TargetVerificationPanel target={target()} />, { permissions: ["targets:read", "targets:verify"] });
    await userEvent.click(await screen.findByRole("button", { name: "Check DNS record" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toBeUndefined();
    expect(screen.queryByRole("checkbox", { name: READY })).not.toBeInTheDocument();
  });
});

describe("the practice target of the sample project", () => {
  it("asks for no proof and offers none to give or revoke", async () => {
    stubApi(() => []);
    renderApp(
      <TargetVerificationPanel
        target={target({
          label: "Practice target",
          hostname: "practice",
          base_url: "http://practice:8000",
          status: "ready",
          verification_status: "verified",
          verification_method: "practice",
          verified_at: "2026-12-10T09:00:00Z",
          is_sample: true,
        })}
      />,
      { permissions: ["targets:read", "targets:manage", "targets:verify"] },
    );
    expect(await screen.findByText("Practice target of this install. No proof is needed.")).toBeInTheDocument();
    expect(screen.getByText("Verified")).toBeInTheDocument();
    for (const name of [/Check/, /Upload/, /Revoke/, /Approve/]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });
});
