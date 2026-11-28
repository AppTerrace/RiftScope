import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import {
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
} from "@/components/ui";
import { shownTitle } from "@/features/findings/work";
import { projectFindingsQuery, projectReportsQuery, projectTargetsQuery } from "@/features/projects/queries";
import { api, type ApiError } from "@/lib/api";
import { dayDate } from "@/lib/format";
import { SEVERITY_ORDER, UNRESOLVED_STATUSES } from "@/lib/labels";
import { toast } from "@/lib/toast";
import { projectRoundsKey, type RetestRound, type RoundStart } from "./rounds";

/** How a round's findings are chosen: those whose fix is claimed (of every
 *  target or one), those a report listed that are still open, or by hand. */
type Choice = "claimed" | "report" | "chosen";

const CHOICES: { value: Choice; label: string }[] = [
  { value: "claimed", label: "Fix claimed" },
  { value: "report", label: "From a report" },
  { value: "chosen", label: "Chosen" },
];

/** The most findings one round takes (api/app/retests.py). */
export const ROUND_MAX = 200;

/** Start a retest round of the project. */
export function StartRoundDialog({
  projectId,
  onStarted,
  onClose,
}: {
  projectId: string;
  onStarted: (round: RetestRound) => void;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [choice, setChoice] = useState<Choice>("claimed");
  const [name, setName] = useState("");
  const [target, setTarget] = useState("all");
  const [report, setReport] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const targets = useQuery({ ...projectTargetsQuery(projectId) });
  const reports = useQuery({ ...projectReportsQuery(projectId), enabled: choice === "report" });
  const findings = useQuery({ ...projectFindingsQuery(projectId), enabled: choice === "chosen" });
  // Open findings, the worst first: a closed one is not looked at again.
  const open = useMemo(
    () =>
      (findings.data ?? [])
        .filter((f) => UNRESOLVED_STATUSES.includes(f.status))
        .sort((x, y) => SEVERITY_ORDER.indexOf(x.severity) - SEVERITY_ORDER.indexOf(y.severity)),
    [findings.data],
  );

  const body = (): RoundStart => {
    const base: RoundStart = name.trim() ? { name: name.trim() } : {};
    if (choice === "report") return { ...base, report_id: report };
    if (choice === "chosen") return { ...base, finding_ids: [...picked] };
    return target === "all" ? base : { ...base, target_id: target };
  };
  const ready = choice === "report" ? !!report : choice === "chosen" ? picked.size > 0 : true;

  const start = useMutation({
    mutationFn: () => api.post<RetestRound>(`/projects/${projectId}/retest-rounds`, body()),
    onSuccess: (round) => {
      void qc.invalidateQueries({ queryKey: projectRoundsKey(projectId) });
      toast("Retest round started", { tone: "success", description: `${round.total.toLocaleString()} findings` });
      onStarted(round);
    },
    onError: (e) => toast("Couldn't start the round", { tone: "error", description: (e as ApiError).message }),
  });

  const toggle = (id: string) =>
    setPicked((had) => {
      const next = new Set(had);
      if (next.has(id)) next.delete(id);
      else if (next.size < ROUND_MAX) next.add(id);
      return next;
    });

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title="Start a retest round"
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={!ready} loading={start.isPending} onClick={() => start.mutate()}>
              Start round
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="round-name" label="Name" hint="Optional">
            <Input
              id="round-name"
              maxLength={200}
              placeholder="After release 4.2"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <div className="space-y-1.5">
            <Segmented label="Findings" value={choice} onChange={setChoice} options={CHOICES} />
          </div>
          {choice === "claimed" && (
            <Field
              id="round-target"
              label="Target"
              tip="The findings whose fix is claimed. The engine retests what it can by itself, one after the other; a finding found by changing the target gets a plan that waits for approval; one only a person can retest is listed as theirs."
            >
              <Select value={target} onValueChange={setTarget}>
                <SelectTrigger id="round-target" aria-label="Target">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">Every target</SelectItem>
                  {(targets.data ?? []).map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.label || t.hostname}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          {choice === "report" && (
            <Field
              id="round-report"
              label="Report"
              hint="Its findings that are still open"
              tip="Every finding the report listed that is still open is retested, whatever its state."
            >
              <Select value={report} onValueChange={setReport}>
                <SelectTrigger id="round-report" aria-label="Report">
                  <SelectValue placeholder={reports.isPending ? "Loading…" : "Choose a report"} />
                </SelectTrigger>
                <SelectContent>
                  {(reports.data ?? []).map((r) => (
                    <SelectItem key={r.id} value={r.id}>
                      {r.title || r.filename} · {dayDate(r.created_at)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          {choice === "chosen" && (
            <div className="space-y-1.5">
              <p className="text-xs text-fg-muted">
                {picked.size.toLocaleString()} chosen · open findings only, {ROUND_MAX} at most
              </p>
              <ul
                aria-label="Open findings"
                className="max-h-64 divide-y divide-border overflow-y-auto rounded-[var(--radius-md)] border border-border"
              >
                {findings.isPending && <li className="px-3 py-2 text-xs text-fg-muted">Loading…</li>}
                {!findings.isPending && open.length === 0 && (
                  <li className="px-3 py-2 text-xs text-fg-muted">No open finding</li>
                )}
                {open.map((f) => (
                  <li key={f.id}>
                    <label className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm">
                      <Checkbox
                        checked={picked.has(f.id)}
                        onCheckedChange={() => toggle(f.id)}
                        aria-label={shownTitle(f)}
                      />
                      <SeverityBadge severity={f.severity} />
                      <span className="min-w-0 flex-1 truncate text-fg">{shownTitle(f)}</span>
                      <span className="shrink-0 text-xs text-fg-muted">{f.target_label || f.target_hostname}</span>
                    </label>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
