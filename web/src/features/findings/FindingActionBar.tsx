import { useQueryClient } from "@tanstack/react-query";
import { Ellipsis, RotateCw } from "lucide-react";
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { toast } from "@/lib/toast";
import type { FindingStatus } from "@/lib/types";
import { actionLabel, findingPath, isAutoRetestable, nextStep, type NextStep } from "./lifecycle";
import { copyTicket, remediationQuery } from "./remediation";
import { useAssignees, type FindingActions } from "./useFindingActions";

/** The order the other steps are listed in the More menu: onward first, back
 *  after, then leaving the path. */
const MENU_ORDER: FindingStatus[] = [
  "closed", "reopened", "retest", "in_progress", "fix_claimed", "assigned", "confirmed", "open",
  "false_positive", "risk_accepted",
];

/** The finding's actions: ONE main button for the step suggested where it is,
 *  "Retest this check" where its check can be re-run, and the rest under More. */
export function FindingActionBar({ a }: { a: FindingActions }) {
  const f = a.finding;
  const qc = useQueryClient();
  const step = nextStep(f, a);
  const [assigning, setAssigning] = useState(false);
  const [accepting, setAccepting] = useState(false);
  // The automated retest stands in for the hand-over to a manual one.
  const auto = isAutoRetestable(f) && !a.autoRefused;

  const others = a.canTriage
    ? f.allowed_transitions
        .filter((t) => !(step?.kind === "status" && step.to === t))
        .filter((t) => !(step?.kind === "assign" && t === "assigned"))
        .filter((t) => !(t === "retest" && auto))
        .sort((x, y) => MENU_ORDER.indexOf(x) - MENU_ORDER.indexOf(y))
    : [];

  function take(to: FindingStatus) {
    if (to === "risk_accepted") setAccepting(true);
    // Assigned needs someone to be assigned.
    else if (to === "assigned" && !f.assignee) setAssigning(true);
    else a.transition(to);
  }

  function run(s: NextStep) {
    if (s.kind === "assign") setAssigning(true);
    else if (s.kind === "retest") a.retest.mutate();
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

  const busy = a.patch.isPending || a.rerunning;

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
              {actionLabel(f.status, t)}
            </DropdownMenuItem>
          ))}
          {others.length > 0 && <DropdownMenuSeparator />}
          <DropdownMenuItem onSelect={() => void ticket()}>Copy as ticket</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void copyLink()}>Copy link</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {a.rerunKind && step?.kind !== "retest" && (
        <Button loading={a.rerunning} disabled={busy} onClick={a.rerun}>
          <RotateCw /> Retest this check
        </Button>
      )}
      {step && (
        <Button
          variant="primary"
          loading={step.kind === "retest" ? a.retest.isPending : a.patch.isPending}
          disabled={busy}
          onClick={() => run(step)}
        >
          {step.kind === "retest" ? (
            <>
              <RotateCw /> Retest this check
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
    </div>
  );
}

/** Choose who fixes the finding; it moves to Assigned in the same request. */
function AssignDialog({ a, onClose }: { a: FindingActions; onClose: () => void }) {
  const f = a.finding;
  const people = useAssignees(true);
  const [who, setWho] = useState(f.assignee?.id ?? "");
  const chosen = people.data?.find((u) => u.id === who) ?? (f.assignee?.id === who ? f.assignee : null);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title="Assign to a developer"
        description={f.title}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={!chosen}
              loading={a.patch.isPending}
              onClick={() => chosen && a.assign(chosen, true, onClose)}
            >
              Assign
            </Button>
          </>
        }
      >
        <Field id="assign-to" label="Assignee">
          <Select value={who} onValueChange={setWho}>
            <SelectTrigger id="assign-to">
              <SelectValue placeholder={people.isPending ? "Loading people…" : "Choose someone"} />
            </SelectTrigger>
            <SelectContent>
              {(people.data ?? []).map((u) => (
                <SelectItem key={u.id} value={u.id}>
                  {u.name} · {u.role}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
      </DialogContent>
    </Dialog>
  );
}

/** Accept the risk until a date, with the reason; the person is recorded as
 *  the one who accepted it. */
function RiskAcceptDialog({ a, onClose }: { a: FindingActions; onClose: () => void }) {
  const f = a.finding;
  const [until, setUntil] = useState("");
  const [reason, setReason] = useState("");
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
              disabled={!until}
              loading={a.riskAccept.isPending}
              onClick={() => a.riskAccept.mutate({ until, reason }, { onSuccess: onClose })}
            >
              Accept risk
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="risk-until" label="Expires" hint="After this day the finding is open again.">
            <Input id="risk-until" type="date" value={until} onChange={(e) => setUntil(e.target.value)} />
          </Field>
          <Field id="risk-reason" label="Reason" aside={<span className="text-xs text-fg-subtle">Optional</span>}>
            <Input
              id="risk-reason"
              placeholder="Compensating control…"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
          <p className="text-xs text-fg-muted">You are recorded as the person who accepted it.</p>
        </div>
      </DialogContent>
    </Dialog>
  );
}
