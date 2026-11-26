import { Check, UserRound } from "lucide-react";
import { useState } from "react";

import { Button, Field, Panel, PanelBody, PanelHeader } from "@/components/ui";
import { toast } from "@/lib/toast";
import type { FindingStatus } from "@/lib/types";
import { AssignDialog } from "./AssignDialog";
import { FalsePositiveDialog } from "./FalsePositiveDialog";
import { TextArea } from "./fields";
import type { FindingActions } from "./useFindingActions";

/** The triage decisions in one place: is it real (Confirm, with a note the
 *  team reads on Details), is it not (Mark false positive…, with the reason
 *  and how far that reaches), and who fixes it (Assign…). `onDecided` hears
 *  each decision once saved: the page moves on to the next finding. */
export function TriagePanel({
  a,
  onDecided,
  className,
}: {
  a: FindingActions;
  onDecided?: () => void;
  className?: string;
}) {
  const f = a.finding;
  const [note, setNote] = useState("");
  const [marking, setMarking] = useState(false);
  const [assigning, setAssigning] = useState(false);
  const may = (to: FindingStatus) => f.allowed_transitions.includes(to);
  const canConfirm = f.status === "open" && may("confirmed");
  // From open, assigning confirms first (open cannot go to Assigned itself).
  const canAssign = canConfirm || may("assigned");
  const canDismiss = may("false_positive");

  function confirm() {
    const body: Record<string, unknown> = { status: "confirmed" };
    if (note.trim()) body.triage_note = note.trim();
    a.decide.mutate([body], {
      onSuccess: () => {
        toast("Confirmed", { tone: "success", description: f.title });
        onDecided?.();
      },
    });
  }

  return (
    <Panel aria-label="Triage" className={className}>
      <PanelHeader
        title="Triage"
        info={
          <>
            <p>Confirm a finding that is real: it goes to the team to fix. The note is shown on Details.</p>
            <p>
              Mark a false positive with the reason; a rule can mark the matching findings too, now and as scans find
              them.
            </p>
            <p>Each decision moves on to the next finding of the list you opened it from.</p>
          </>
        }
      />
      <PanelBody className="space-y-3">
        <Field id="triage-note" label="Note for the team" hint="Shown on Details">
          <TextArea
            id="triage-note"
            rows={2}
            maxLength={2000}
            placeholder="Reproduced by hand: …"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </Field>
        <div className="flex flex-wrap gap-2">
          {canConfirm && (
            <Button variant="primary" loading={a.decide.isPending} onClick={confirm}>
              <Check /> Confirm
            </Button>
          )}
          {canDismiss && (
            <Button disabled={a.decide.isPending} onClick={() => setMarking(true)}>
              Mark false positive…
            </Button>
          )}
          {canAssign && (
            <Button
              variant={canConfirm ? "secondary" : "primary"}
              disabled={a.decide.isPending}
              onClick={() => setAssigning(true)}
            >
              <UserRound /> Assign…
            </Button>
          )}
        </div>
      </PanelBody>
      {marking && (
        <FalsePositiveDialog finding={f} reason={note} onClose={() => setMarking(false)} onDone={onDecided} />
      )}
      {assigning && <AssignDialog a={a} note={note} onClose={() => setAssigning(false)} onDone={onDecided} />}
    </Panel>
  );
}
