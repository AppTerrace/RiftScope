import { useQueryClient } from "@tanstack/react-query";
import { ChevronDown } from "lucide-react";
import { useState } from "react";

import {
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { FINDING_STATUS, PRIORITY } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { FindingRow, Priority } from "@/lib/types";
import { BULK_STATUSES, bulkMessage, canMove, exportFindingsCsv, runBulk, type BulkChange } from "./bulk";
import { invalidateFindings, useAssignees } from "./useFindingActions";

const PRIORITIES: Priority[] = ["p1", "p2", "p3", "p4"];

/** What to do with the ticked findings: give them to someone, move them on,
 *  set how urgent they are, or take them out as a spreadsheet. Changing them
 *  takes findings:triage, as on a finding's own page. */
export function BulkBar({ rows, onDone }: { rows: FindingRow[]; onDone: () => void }) {
  const { can } = useAuth();
  const canTriage = can("findings:triage");
  const qc = useQueryClient();
  const assignees = useAssignees(canTriage);
  const [busy, setBusy] = useState<BulkChange["kind"] | null>(null);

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
      <span className="mr-2 text-sm font-medium tabular-nums">{n.toLocaleString()} selected</span>
      {canTriage && (
        <>
          <DropdownMenu>
            {menu("assign", "Assign…")}
            <DropdownMenuContent align="start" className="max-h-80 overflow-y-auto">
              <DropdownMenuLabel>Assign to</DropdownMenuLabel>
              {(assignees.data ?? []).map((u) => (
                <DropdownMenuItem key={u.id} onSelect={() => void apply({ kind: "assign", who: u })}>
                  {u.name}
                  <span className="ml-auto pl-4 text-xs text-fg-subtle">{u.role}</span>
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
              <DropdownMenuLabel>Move to</DropdownMenuLabel>
              {BULK_STATUSES.map((to) => {
                // How many of the selection the step is open to; the rest are skipped.
                const able = rows.filter((r) => canMove(r, to)).length;
                return (
                  <DropdownMenuItem
                    key={to}
                    disabled={able === 0}
                    onSelect={() => void apply({ kind: "status", to })}
                  >
                    {FINDING_STATUS[to].label}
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
      <Button
        size="sm"
        disabled={busy !== null}
        onClick={() => {
          exportFindingsCsv(rows);
          toast(`Exported ${n.toLocaleString()} finding${n === 1 ? "" : "s"}`, { tone: "success" });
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
    </div>
  );
}
