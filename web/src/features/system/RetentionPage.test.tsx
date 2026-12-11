import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { Retention, RetentionDue } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { dueText } from "./retention";
import { RetentionPage } from "./RetentionPage";

const NONE: Retention = {
  proof: 0,
  report: 0,
  finding: 0,
  ai_log: 0,
  updated_at: null,
  in_force_at: null,
  request_log_days: 30,
  due: {},
};

/** Serves the page: a preview counts what its numbers would remove, and a
 *  PUT saves what it was sent, in force a day later, as the API does. */
function serve(first: Retention, wouldRemove: RetentionDue = {}) {
  let held = first;
  const sent: unknown[] = [];
  const previews: string[] = [];
  stubApi((method, path, body) => {
    if (path.startsWith("/system/retention/preview")) {
      previews.push(path);
      return wouldRemove;
    }
    if (path !== "/system/retention") return undefined;
    if (method === "PUT") {
      sent.push(body);
      held = {
        ...held,
        ...(body as object),
        updated_at: "2026-12-11T09:00:00Z",
        in_force_at: "2099-12-12T09:00:00Z",
        due: wouldRemove,
      };
    }
    return held;
  });
  return { sent, previews };
}

const row = (label: string) => screen.getByLabelText(label).closest("tr") as HTMLElement;

describe("RetentionPage", () => {
  it("starts with nothing set, and says that nothing is removed", async () => {
    serve(NONE);
    renderApp(<RetentionPage />, { permissions: ["system:manage"] });

    expect(await screen.findByText("No period is set: nothing is removed.")).toBeInTheDocument();
    for (const label of ["Proof of findings", "Reports", "Findings", "AI logs"]) {
      expect(screen.getByLabelText(label)).toHaveValue(0);
      expect(within(row(label)).getByText("Kept for good")).toBeInTheDocument();
    }
    expect(screen.getByRole("button", { name: "Save periods" })).toBeDisabled();
    // The two classes set elsewhere, with what sets them.
    expect(screen.getByText("30 days after a scan ends")).toBeInTheDocument();
    expect(screen.getByText("RS_SCAN_REQUEST_LOG_DAYS")).toBeInTheDocument();
    expect(screen.getByText("RS_BACKUP_KEEP_DAYS")).toBeInTheDocument();
  });

  it("shows what a number would remove before it is saved, and saves only when confirmed", async () => {
    const { sent, previews } = serve(NONE, { proof: { exchanges: 12, screenshots: 1, attachments: 0 } });
    renderApp(<RetentionPage />, { permissions: ["system:manage"] });

    const proof = await screen.findByLabelText("Proof of findings");
    await userEvent.clear(proof);
    await userEvent.type(proof, "90");
    expect(within(row("Proof of findings")).getByText("90 days after the project is closed")).toBeInTheDocument();
    expect(await within(row("Proof of findings")).findByText("12 kept requests, 1 screenshot")).toBeInTheDocument();
    expect(previews.at(-1)).toBe("/system/retention/preview?proof=90&report=0&finding=0&ai_log=0");
    expect(sent).toEqual([]);

    await userEvent.click(screen.getByRole("button", { name: "Save periods" }));
    const dialog = await screen.findByRole("dialog", { name: "Save these periods?" });
    expect(within(dialog).getByText(/90 days · now past it: 12 kept requests, 1 screenshot/)).toBeInTheDocument();
    expect(within(dialog).getAllByText("kept for good")).toHaveLength(3);
    expect(sent).toEqual([]);

    await userEvent.click(within(dialog).getByRole("button", { name: "Save periods" }));
    await waitFor(() => expect(sent).toEqual([{ proof: 90, report: 0, finding: 0, ai_log: 0 }]));
    // Saved: the day of grace is said, with when it ends.
    expect(await screen.findByText(/Nothing is removed under these periods before/)).toBeInTheDocument();
    expect(screen.getByText(/^Proof of findings 90 days · Reports kept · Findings kept · AI logs kept$/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save periods" })).toBeDisabled();
  });

  it("does not save what is no number of days", async () => {
    const { sent, previews } = serve({ ...NONE, report: 365 });
    renderApp(<RetentionPage />, { permissions: ["system:manage"] });

    const reports = await screen.findByLabelText("Reports");
    expect(reports).toHaveValue(365);
    await userEvent.clear(reports);
    expect(screen.getByText("A whole number of days, 0 to 36,500")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save periods" })).toBeDisabled();
    await userEvent.type(reports, "99999");
    expect(screen.getByRole("button", { name: "Save periods" })).toBeDisabled();
    expect(sent).toEqual([]);
    expect(previews).toEqual([]);
  });

  it("shows what is past its period under the periods that are saved", async () => {
    serve({
      ...NONE,
      finding: 730,
      updated_at: "2026-01-01T09:00:00Z",
      in_force_at: "2026-01-02T09:00:00Z",
      due: { finding: { findings: 41 } },
    });
    renderApp(<RetentionPage />, { permissions: ["system:manage"] });

    await screen.findByLabelText("Findings");
    expect(await within(row("Findings")).findByText("41 findings")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Past its period now" })).toBeInTheDocument();
    // In force for a long time: no notice of a day of grace.
    expect(screen.queryByText(/Nothing is removed under these periods before/)).not.toBeInTheDocument();
  });

  it("says why the page cannot be shown", async () => {
    stubApi(() => apiError(500, "The database is not answering"));
    renderApp(<RetentionPage />, { permissions: ["system:manage"] });
    expect(await screen.findByText("The database is not answering")).toBeInTheDocument();
  });
});

describe("dueText", () => {
  it("counts by kind and leaves out what there is none of", () => {
    expect(dueText({ exchanges: 2, screenshots: 0, attachments: 1 })).toBe("2 kept requests, 1 attached file");
    expect(dueText({ reports: 0 })).toBe("Nothing");
    expect(dueText(undefined)).toBe("Nothing");
  });
});
