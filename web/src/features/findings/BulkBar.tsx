import { useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Sparkles } from "lucide-react";
import { useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  Field,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { PRIORITY, ROLE_LABEL } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { FindingRow, Priority } from "@/lib/types";
import {
  BULK_STEPS,
  bulkMessage,
  canMove,
  exportFindingsCsv,
  proposeTriage,
  runBulk,
  triageable,
  type BulkChange,
  type BulkStep,
} from "./bulk";
import { TextArea } from "./fields";
import { invalidateFindings, useAssignees } from "./useFindingActions";

const PRIORITIES: Priority[] = ["p1", "p2", "p3", "p4"];
const findings = (n: number) => `${n.toLocaleString()} finding${n === 1 ? "" : "s"}`;

/** Selecting beyond the page on screen: every finding the list holds. */
export interface SelectAll {
  /** How many findings the list holds, and its name. */
  total: number;
  view: string;
  /** Every one of them is selected. */
  everything: boolean;
  /** The page on screen is all ticked: the rest can be. */
  offered: boolean;
  busy: boolean;
  onSelect: () => void;
}

type Asking = { kind: "step"; step: BulkStep } | { kind: "propose" };

/** What to do with the ticked findings: give them to someone, move them on,
 *  set how urgent they are, ask the triage agent about them, or take them out
 *  as a spreadsheet. A step asks first, with a reason where it needs one.
 *  Changing them takes findings:triage, as on a finding's own page;
 *  proposing, ai:propose. */
export function BulkBar({ rows, onDone, all }: { rows: FindingRow[]; onDone: () => void; all?: SelectAll }) {
  const { can } = useAuth();
  const canTriage = can("findings:triage");
  const canPropose = can("ai:propose");
  const qc = useQueryClient();
  const assignees = useAssignees(canTriage);
  const [busy, setBusy] = useState<BulkChange["kind"] | "propose" | null>(null);
  const [asking, setAsking] = useState<Asking | null>(null);

  async function apply(change: BulkChange) {
    setBusy(change.kind);
    try {
      const m = bulkMessage(change, await runBulk(rows, change));
      toast(m.title, { tone: m.tone, description: m.description });
    } finally {
      setBusy(null);
      invalidateFindings(qc);
      onDone();
    }
  }

  async function propose() {
    setBusy("propose");
    try {
      const o = await proposeTriage(rows);
      const notes = [
        o.skipped > 0 ? `${o.skipped.toLocaleString()} left out: rated already, or no longer open.` : "",
        o.failed > 0 ? `${o.failed.toLocaleString()} failed: ${o.error ?? "the server refused"}` : "",
      ].filter(Boolean);
      toast(o.changed > 0 ? `Triage proposed for ${findings(o.changed)}` : "Nothing proposed", {
        tone: o.failed > 0 ? "error" : o.changed > 0 ? "success" : "default",
        description:
          [o.changed > 0 ? (can("ai:approve") ? "Approve each on its finding or in Approvals." : "They wait for a Lead or Admin.") : "", ...notes]
            .filter(Boolean)
            .join(" ") || undefined,
      });
    } finally {
      setBusy(null);
      void qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      onDone();
    }
  }

  const n = rows.length;
  const menu = (kind: BulkChange["kind"], label: string) => (
    <DropdownMenuTrigger asChild>
      <Button size="sm" loading={busy === kind} disabled={busy !== null}>
        {label} <ChevronDown />
      </Button>
    </DropdownMenuTrigger>
  );

  return (
    <div
      role="region"
      aria-label="Selected findings"
      className="sticky top-0 z-10 flex flex-wrap items-center gap-2 rounded-[var(--radius-lg)] bg-inverse px-3 py-2 text-inverse-fg"
    >
      <span className="mr-2 text-sm font-medium tabular-nums">
        {all?.everything ? `All ${n.toLocaleString()} in ${all.view} selected` : `${n.toLocaleString()} selected`}
      </span>
      {all && all.offered && !all.everything && all.total > n && (
        <Button size="sm" variant="ghost" loading={all.busy} className="text-inverse-fg underline" onClick={all.onSelect}>
          Select all {all.total.toLocaleString()} in {all.view}
        </Button>
      )}
      {canTriage && (
        <>
          <DropdownMenu>
            {menu("assign", "Assign…")}
            <DropdownMenuContent align="start" className="max-h-80 overflow-y-auto">
              <DropdownMenuLabel>Assign to</DropdownMenuLabel>
              {(assignees.data ?? []).map((u) => (
                <DropdownMenuItem key={u.id} onSelect={() => void apply({ kind: "assign", who: u })}>
                  {u.name}
                  <span className="ml-auto pl-4 text-xs text-fg-subtle">{ROLE_LABEL[u.role] ?? u.role}</span>
                </DropdownMenuItem>
              ))}
              {assignees.isPending && <DropdownMenuItem disabled>Loading people…</DropdownMenuItem>}
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => void apply({ kind: "assign", who: null })}>Nobody</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <DropdownMenu>
            {menu("status", "Change status…")}
            <DropdownMenuContent align="start">
              {BULK_STEPS.map((step) => {
                // How many of the selection the step is open to; the rest are skipped.
                const able = rows.filter((r) => canMove(r, step.to)).length;
                return (
                  <DropdownMenuItem
                    key={step.to}
                    disabled={able === 0}
                    onSelect={() => setAsking({ kind: "step", step })}
                  >
                    {step.action}
                    <span className="ml-auto pl-4 font-mono text-2xs text-fg-subtle tabular-nums">
                      {able === n ? "all" : `${able} of ${n}`}
                    </span>
                  </DropdownMenuItem>
                );
              })}
            </DropdownMenuContent>
          </DropdownMenu>
          <DropdownMenu>
            {menu("priority", "Set priority…")}
            <DropdownMenuContent align="start">
              {PRIORITIES.map((p) => (
                <DropdownMenuItem key={p} onSelect={() => void apply({ kind: "priority", priority: p })}>
                  {PRIORITY[p].label} · {PRIORITY[p].short}
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        </>
      )}
      {canPropose && (
        <Button
          size="sm"
          loading={busy === "propose"}
          disabled={busy !== null || !rows.some(triageable)}
          onClick={() => setAsking({ kind: "propose" })}
        >
          <Sparkles /> Propose triage for selected
        </Button>
      )}
      <Button
        size="sm"
        disabled={busy !== null}
        onClick={() => {
          exportFindingsCsv(rows);
          toast(`Exported ${findings(n)}`, { tone: "success" });
        }}
      >
        Export
      </Button>
      <button
        type="button"
        onClick={onDone}
        disabled={busy !== null}
        className="ml-auto h-[26px] rounded-[var(--radius-md)] px-2 text-xs text-inverse-fg/80 hover:text-inverse-fg hover:underline focus-visible:outline-2 focus-visible:outline-[var(--ring)] disabled:opacity-45"
      >
        Clear selection
      </button>
      {asking?.kind === "step" && (
        <StepConfirm
          step={asking.step}
          rows={rows}
          onClose={() => setAsking(null)}
          onConfirm={(note) => {
            setAsking(null);
            void apply({ kind: "status", to: asking.step.to, note });
          }}
        />
      )}
      {asking?.kind === "propose" && (
        <ProposeConfirm
          rows={rows}
          onClose={() => setAsking(null)}
          onConfirm={() => {
            setAsking(null);
            void propose();
          }}
        />
      )}
    </div>
  );
}

/** "Mark 25 findings false positive?": what the step does to how many, with
 *  the reason it is saved with where it needs one. */
function StepConfirm({
  step,
  rows,
  onClose,
  onConfirm,
}: {
  step: BulkStep;
  rows: FindingRow[];
  onClose: () => void;
  onConfirm: (note: string) => void;
}) {
  const [note, setNote] = useState("");
  const able = rows.filter((r) => canMove(r, step.to)).length;
  const left = rows.length - able;
  const ready = able > 0 && (!step.note?.required || note.trim().length >= 3);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title={step.ask(able)}
        description={
          left > 0
            ? `${left.toLocaleString()} of the ${rows.length.toLocaleString()} selected can't take this step from where they are, and stay as they are.`
            : undefined
        }
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={!ready} onClick={() => onConfirm(note)}>
              {step.button}
            </Button>
          </>
        }
      >
        {step.note && (
          <Field id="bulk-note" label={step.note.label} hint={step.note.required ? "Required" : "Optional · shown on each finding"}>
            <TextArea id="bulk-note" maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
        )}
      </DialogContent>
    </Dialog>
  );
}

/** Asking the triage agent about many findings at once sends each to it:
 *  said before it is done. */
function ProposeConfirm({ rows, onClose, onConfirm }: { rows: FindingRow[]; onClose: () => void; onConfirm: () => void }) {
  const able = rows.filter(triageable).length;
  const left = rows.length - able;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title={`Propose triage for ${findings(able)}?`}
        description={
          "The triage agent reads each one, secrets redacted, and proposes a rating. Nothing changes until a Lead or Admin approves." +
          (left > 0 ? ` ${left.toLocaleString()} rated already or no longer open are left out.` : "")
        }
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={able === 0} onClick={onConfirm}>
              Propose triage
            </Button>
          </>
        }
      >
        {null}
      </DialogContent>
    </Dialog>
  );
}
