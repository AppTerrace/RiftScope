import { useQueryClient } from "@tanstack/react-query";
import { ClipboardCheck, Ellipsis, ListChecks, RotateCw } from "lucide-react";
import { useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  Field,
  Input,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { UNRESOLVED_STATUSES } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { FindingStatus } from "@/lib/types";
import { AssignDialog } from "./AssignDialog";
import { EditFindingDialog, RemoveFindingDialog } from "./EditFindingDialog";
import { FalsePositiveDialog } from "./FalsePositiveDialog";
import { TextArea } from "./fields";
import { RetestDialog } from "./RetestDialog";
import {
  actionLabel,
  findingPath,
  isAutoRetestable,
  isFixerMove,
  nextStep,
  showsTriage,
  type NextStep,
} from "./lifecycle";
import { copyTicket, remediationQuery } from "./remediation";
import type { FindingActions } from "./useFindingActions";

/** The order the other steps are listed in the More menu: onward first, back
 *  after, then leaving the path. */
const MENU_ORDER: FindingStatus[] = [
  "closed", "reopened", "retest", "in_progress", "fix_claimed", "assigned", "confirmed", "open",
  "false_positive", "risk_accepted",
];

/** The decisions the Triage area holds, while it is shown. */
const TRIAGE_DECISIONS: FindingStatus[] = ["confirmed", "assigned", "false_positive"];

/** The moves this person may make from where the finding is, beside the main
 *  step: everything for a triager (accepting a risk only with that right),
 *  the fixing moves for the person it is assigned to. */
function otherMoves(a: FindingActions, step: NextStep | null): FindingStatus[] {
  const f = a.finding;
  const auto = isAutoRetestable(f) && !a.autoRefused;
  const triage = showsTriage(a);
  return f.allowed_transitions
    .filter((t) => (a.canTriage ? t !== "risk_accepted" || a.canAcceptRisk : a.fixer && isFixerMove(f.status, t)))
    .filter((t) => !(step?.kind === "status" && step.to === t))
    .filter((t) => !(triage && TRIAGE_DECISIONS.includes(t)))
    .filter((t) => !(t === "retest" && auto))
    .sort((x, y) => MENU_ORDER.indexOf(x) - MENU_ORDER.indexOf(y));
}

/** The finding's actions: ONE main button for the step suggested where it is
 *  (the triage decisions are the Triage area's), the retest its kind takes —
 *  "Retest this check" where its check can be re-run, "Plan a retest" where
 *  it was found by changing the target — and the rest under More, a retest
 *  recorded by hand among them. The person fixing a finding starts the fix
 *  and claims it; on a finding not started they may claim it straight away. */
export function FindingActionBar({ a }: { a: FindingActions }) {
  const f = a.finding;
  const qc = useQueryClient();
  const step = nextStep(f, a);
  const [assigning, setAssigning] = useState(false);
  const [accepting, setAccepting] = useState(false);
  const [marking, setMarking] = useState(false);
  const [editing, setEditing] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [recording, setRecording] = useState(false);
  const { can } = useAuth();
  // A plan of its retest, beside the main step, while it is open.
  const canPlan =
    a.retestKind === "plan" && a.canRun && !a.pendingPlan && UNRESOLVED_STATUSES.includes(f.status) && step?.kind !== "plan";
  // A retest done by hand can be recorded for any finding, by those who triage.
  const canRecord = a.canTriage && step?.kind !== "record";
  // Signing off an open finding is confirming it, which the Triage area
  // offers. Past open, a finding nobody vouched for is signed off here.
  const canSignOff = a.canTriage && f.awaiting === "sign_off" && f.status !== "open";
  // Its text is changed by those who may write findings. Only a finding a
  // person wrote is removed, and by a Lead or an Admin.
  const canEdit = can("findings:write") && (f.editable_fields ?? []).length > 0;
  const canRemove = f.is_manual && can("findings:delete");
  const others = otherMoves(a, step);
  // Not started yet: the person fixing it may claim the fix in one go.
  const claimToo =
    step?.kind === "status" && step.to === "in_progress" && (f.status === "assigned" || f.status === "reopened");

  function take(to: FindingStatus) {
    if (to === "risk_accepted") setAccepting(true);
    else if (to === "false_positive") setMarking(true);
    // Assigned needs someone to be assigned.
    else if (to === "assigned" && !f.assignee) setAssigning(true);
    else a.transition(to);
  }

  function run(s: NextStep) {
    if (s.kind === "assign") setAssigning(true);
    else if (s.kind === "retest") a.retest.mutate();
    else if (s.kind === "plan") a.planRetest.mutate();
    else if (s.kind === "record") setRecording(true);
    else take(s.to);
  }

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(new URL(findingPath(f.id), window.location.origin).href);
      toast("Link copied", { tone: "success" });
    } catch {
      toast("Couldn't copy", { tone: "error", description: "The browser blocked clipboard access." });
    }
  };
  const ticket = async () => {
    try {
      await copyTicket(f, await qc.fetchQuery(remediationQuery(f.id)));
    } catch {
      toast("Couldn't copy", { tone: "error", description: "The fix advice did not load." });
    }
  };

  const busy = a.patch.isPending || a.decide.isPending || a.rerunning || a.planRetest.isPending;

  return (
    <div className="flex flex-wrap items-center gap-2">
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="icon" aria-label="More actions">
            <Ellipsis />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent>
          {others.map((t) => (
            <DropdownMenuItem key={t} disabled={busy} onSelect={() => take(t)}>
              {t === "false_positive" ? "Mark false positive…" : actionLabel(f.status, t)}
            </DropdownMenuItem>
          ))}
          {a.canTriage && f.status === "false_positive" && !f.suppressed_by_rule_id && (
            <DropdownMenuItem onSelect={() => setMarking(true)}>Apply to matching findings…</DropdownMenuItem>
          )}
          {(others.length > 0 || (a.canTriage && f.status === "false_positive")) && <DropdownMenuSeparator />}
          {canSignOff && (
            <DropdownMenuItem disabled={a.signOff.isPending} onSelect={() => a.signOff.mutate()}>
              Sign off
            </DropdownMenuItem>
          )}
          {canRecord && <DropdownMenuItem onSelect={() => setRecording(true)}>Record retest…</DropdownMenuItem>}
          {canEdit && <DropdownMenuItem onSelect={() => setEditing(true)}>Edit…</DropdownMenuItem>}
          <DropdownMenuItem onSelect={() => void ticket()}>Copy as ticket</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void copyLink()}>Copy link</DropdownMenuItem>
          {canRemove && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => setRemoving(true)}>Remove…</DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {a.rerunKind && step?.kind !== "retest" && (
        <Button loading={a.rerunning} disabled={busy} onClick={a.rerun}>
          <RotateCw /> Retest this check
        </Button>
      )}
      {canPlan && (
        <Button loading={a.planRetest.isPending} disabled={busy} onClick={() => a.planRetest.mutate()}>
          <ListChecks /> Plan a retest
        </Button>
      )}
      {claimToo && (
        <Button loading={a.decide.isPending} disabled={busy} onClick={a.claimNow}>
          Claim fix
        </Button>
      )}
      {step && (
        <Button
          variant="primary"
          loading={
            step.kind === "retest" ? a.retest.isPending : step.kind === "plan" ? a.planRetest.isPending : a.patch.isPending
          }
          disabled={busy}
          onClick={() => run(step)}
        >
          {step.kind === "retest" ? (
            <>
              <RotateCw /> Retest this check
            </>
          ) : step.kind === "plan" ? (
            <>
              <ListChecks /> Plan a retest
            </>
          ) : step.kind === "record" ? (
            <>
              <ClipboardCheck /> Record retest…
            </>
          ) : step.kind === "assign" ? (
            "Assign to a developer"
          ) : (
            actionLabel(f.status, step.to)
          )}
        </Button>
      )}
      {assigning && <AssignDialog a={a} onClose={() => setAssigning(false)} />}
      {accepting && <RiskAcceptDialog a={a} onClose={() => setAccepting(false)} />}
      {marking && (
        <FalsePositiveDialog finding={f} remember={f.status === "false_positive"} onClose={() => setMarking(false)} />
      )}
      {editing && <EditFindingDialog finding={f} onClose={() => setEditing(false)} />}
      {removing && <RemoveFindingDialog finding={f} onClose={() => setRemoving(false)} />}
      {recording && <RetestDialog finding={f} onClose={() => setRecording(false)} />}
    </div>
  );
}

/** Accept the risk until a date, with the reason on record (both required);
 *  the person is recorded as the one who accepted it. Whom at the client it
 *  is accepted for may be named: only then does a letter say the client
 *  accepted. */
function RiskAcceptDialog({ a, onClose }: { a: FindingActions; onClose: () => void }) {
  const f = a.finding;
  const [until, setUntil] = useState("");
  const [reason, setReason] = useState("");
  const [onBehalfOf, setOnBehalfOf] = useState("");
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title="Accept the risk"
        description={f.title}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={!until || !reason.trim()}
              loading={a.riskAccept.isPending}
              onClick={() =>
                a.riskAccept.mutate(
                  // Named only where it was stated: an empty one says nothing.
                  { until, reason: reason.trim(), ...(onBehalfOf.trim() && { on_behalf_of: onBehalfOf.trim() }) },
                  { onSuccess: onClose },
                )
              }
            >
              Accept risk
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="risk-until" label="Expires" tip="After this day the finding is open again.">
            <Input id="risk-until" type="date" value={until} onChange={(e) => setUntil(e.target.value)} />
          </Field>
          <Field id="risk-reason" label="Why is the risk accepted?" hint="Required · kept on record with your name">
            <TextArea
              id="risk-reason"
              maxLength={2000}
              placeholder="Compensating control…"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
          <Field
            id="risk-behalf"
            label="Accepted on behalf of"
            hint="Optional · the client's person, as stated to you"
            tip="Reports name you as the one who accepted, with your role. Name the client's person here — their name and position — and the closure letter says the client accepted, in that person, as stated to you. Left empty, no report says the client accepted."
          >
            <Input
              id="risk-behalf"
              maxLength={200}
              placeholder="Name, position"
              value={onBehalfOf}
              onChange={(e) => setOnBehalfOf(e.target.value)}
            />
          </Field>
        </div>
      </DialogContent>
    </Dialog>
  );
}
