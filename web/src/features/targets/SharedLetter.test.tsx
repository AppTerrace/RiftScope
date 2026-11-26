/* A project's letters in review: each letter once, with who sent it; the
   four-eyes rule decides who may approve it, and its uploader or a registrant
   of its targets sees Approve disabled with the reason. */
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Project } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { PendingLetters } from "./SharedLetter";

const PROJECT = { id: "p1", name: "Q4 Assessment" } as Project;

const inReview = (id: string, over: Partial<TargetRow> = {}) =>
  ({
    id,
    project_id: "p1",
    type: "web_app",
    label: "",
    base_url: `https://${id}.example`,
    hostname: `${id}.example`,
    verification_status: "pending_review",
    letter_document_id: "d1",
    letter_uploaded_by_name: "Priya Raman",
    can_approve_letter: true,
    ...over,
  }) as TargetRow;

describe("PendingLetters", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("names who sent a letter, and lets a second reviewer approve it for all its targets", async () => {
    const calls = stubApi((method, path) =>
      method === "POST" && path === "/projects/p1/verify/letter/d1/approve" ? [] : undefined,
    );
    renderApp(<PendingLetters project={PROJECT} targets={[inReview("a"), inReview("b")]} />, {
      permissions: ["targets:verify"],
    });
    expect(screen.getByText(/Letter in review · covers 2 targets/)).toHaveTextContent("uploaded by Priya Raman");
    await userEvent.click(screen.getByRole("button", { name: "Approve for all" }));
    await vi.waitFor(() => expect(calls).toContain("POST /projects/p1/verify/letter/d1/approve"));
  });

  it("disables Approve, with the reason, for whoever uploaded it or registered one of its targets", () => {
    stubApi(() => undefined);
    renderApp(
      <PendingLetters project={PROJECT} targets={[inReview("a"), inReview("b", { can_approve_letter: false })]} />,
      { permissions: ["targets:verify"] },
    );
    expect(screen.getByRole("button", { name: "Approve for all" })).toBeDisabled();
    expect(
      screen.getByText("A second Lead or Admin approves it: not whoever uploaded the letter or registered its targets."),
    ).toBeInTheDocument();
  });
});
