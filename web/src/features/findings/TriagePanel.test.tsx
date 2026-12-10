import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me } from "@/lib/types";
import { clearDrafts } from "@/lib/useDraft";
import { renderApp } from "@/test/harness";
import { TriagePanel } from "./TriagePanel";
import type { FindingActions } from "./useFindingActions";

const ME = { id: "u1", name: "Riko Tester", email: "riko@example.test", role: "Tester", permissions: [] } as unknown as Me;

/** The actions of one open finding; `decide` succeeds at once. */
function actions(id: string, decide = vi.fn()): FindingActions {
  return {
    finding: { id, title: `Finding ${id}`, status: "open", allowed_transitions: ["confirmed", "false_positive"] },
    decide: {
      isPending: false,
      mutate: (body: unknown, opts?: { onSuccess?: () => void }) => {
        decide(body);
        opts?.onSuccess?.();
      },
    },
  } as unknown as FindingActions;
}

const note = () => screen.getByLabelText("Note for the team");

describe("the triage note", () => {
  afterEach(() => clearDrafts());

  it("is kept per finding while moving on and back, and says so", async () => {
    const { rerender } = renderApp(<TriagePanel a={actions("f1")} />, { user: ME });
    expect(screen.queryByText(/Kept in this browser tab/)).not.toBeInTheDocument();
    await userEvent.type(note(), "Reproduced by hand");
    expect(screen.getByText("Kept in this browser tab until a decision is saved.")).toBeInTheDocument();

    // Next: another finding has its own, empty note.
    rerender(<TriagePanel a={actions("f2")} />);
    expect(note()).toHaveValue("");
    await userEvent.type(note(), "Not reachable");

    // Back: each finds its own text again.
    rerender(<TriagePanel a={actions("f1")} />);
    expect(note()).toHaveValue("Reproduced by hand");
    rerender(<TriagePanel a={actions("f2")} />);
    expect(note()).toHaveValue("Not reachable");
  });

  it("is found again when the page is opened anew", async () => {
    const first = renderApp(<TriagePanel a={actions("f1")} />, { user: ME });
    await userEvent.type(note(), "Reproduced by hand");
    first.unmount();
    renderApp(<TriagePanel a={actions("f1")} />, { user: ME });
    expect(note()).toHaveValue("Reproduced by hand");
  });

  it("is sent with the decision and then forgotten", async () => {
    const decide = vi.fn();
    const onDecided = vi.fn();
    const first = renderApp(<TriagePanel a={actions("f1", decide)} onDecided={onDecided} />, { user: ME });
    await userEvent.type(note(), "Reproduced by hand");
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    expect(decide).toHaveBeenCalledWith([{ status: "confirmed", triage_note: "Reproduced by hand" }]);
    expect(onDecided).toHaveBeenCalledOnce();
    first.unmount();
    renderApp(<TriagePanel a={actions("f1")} />, { user: ME });
    expect(note()).toHaveValue("");
  });

  it("can be cleared, is not shown to another person, and goes at sign-out", async () => {
    const first = renderApp(<TriagePanel a={actions("f1")} />, { user: ME });
    await userEvent.type(note(), "Reproduced by hand");
    first.unmount();

    // Someone else at the same browser tab.
    const other = renderApp(<TriagePanel a={actions("f1")} />, { user: { ...ME, id: "u2" } });
    expect(note()).toHaveValue("");
    other.unmount();

    const mine = renderApp(<TriagePanel a={actions("f1")} />, { user: ME });
    expect(note()).toHaveValue("Reproduced by hand");
    await userEvent.click(screen.getByRole("button", { name: "Clear the note" }));
    expect(note()).toHaveValue("");
    await userEvent.type(note(), "Again");
    mine.unmount();

    clearDrafts(); // what signing out does
    renderApp(<TriagePanel a={actions("f1")} />, { user: ME });
    expect(note()).toHaveValue("");
  });
});
