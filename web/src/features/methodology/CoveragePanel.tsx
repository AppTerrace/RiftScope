import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, ClipboardCheck, Plus } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  ErrorState,
  Field,
  Panel,
  PanelHeader,
  PanelToolbar,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Skeleton,
  inputClass,
} from "@/components/ui";
import { useUnsavedChanges } from "@/components/layout/useUnsavedChanges";
import { useAuth } from "@/features/auth/useAuth";
import { ManualFindingDialog } from "@/features/findings/ManualFindingDialog";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import type {
  MarkReviewReason,
  MethodologyItem,
  MethodologyMark,
  MethodologyMatrix,
  MethodologySource,
  MethodologyStatus,
  TargetRow,
} from "@/lib/types_ext";

/** How a status is shown: a dot, never colour alone — the label is always beside it. */
const STATUS: Record<MethodologyStatus, { label: string; dot: string }> = {
  finding: { label: "Finding", dot: "bg-danger" },
  incomplete: { label: "Incomplete", dot: "border border-danger bg-transparent" },
  not_tested: { label: "Not tested", dot: "border border-fg-subtle bg-transparent" },
  person: { label: "Needs a person", dot: "border border-fg-subtle bg-transparent" },
  partly: { label: "Partly tested", dot: "border border-accent-line bg-accent-weak" },
  by_hand: { label: "Tested by hand", dot: "bg-accent-line" },
  tested: { label: "Tested, nothing found", dot: "bg-accent-line" },
  not_applicable: { label: "Not applicable", dot: "bg-fg-subtle" },
};

type Filter = "all" | "open" | "finding" | "tested" | "review";

const REVIEW: Record<MarkReviewReason, string> = {
  missing_note: "The reviewer left no explanation.",
  finding_conflict: "A finding is associated with a case marked not applicable.",
  newer_record: "A newer record is available since the last manual review.",
};

const IN_FILTER: Record<Filter, (s: MethodologyStatus, item: MethodologyItem) => boolean> = {
  all: () => true,
  review: (_, item) => !!item.mark?.review_reasons?.length,
  // What still asks something of someone: a scan to run, or a person to test.
  open: (s) => s === "not_tested" || s === "person" || s === "incomplete" || s === "partly",
  finding: (s) => s === "finding",
  tested: (s) => s === "tested" || s === "by_hand" || s === "not_applicable",
};

/** What an area's count is of, under each filter: "7 to do", never "7 of 10". */
const IN_AREA: Record<Exclude<Filter, "all">, string> = {
  open: "to do",
  review: "to review",
  finding: "with findings",
  tested: "done",
};

const pretty = (key: string) => key.replace(/_/g, " ");

function sourceLine(s: MethodologySource): string {
  const what = `${pretty(s.name ?? s.key)} (${s.label}${s.depth === "partly" ? ", covers part" : ""})`;
  if (s.state === "ran") return `${what} — ran ${dateTime(s.at, "")}`;
  if (s.state === "cut_short") return `${what} — did not finish${s.detail ? `: ${s.detail}` : ""}`;
  return `${what} — not run`;
}

/** The coverage matrix of a target: every test case of the method, where the
 *  target stands on it, what that rests on, and what is left for a person.
 *  Nothing here is stored but the marks a person makes; the rest is read off
 *  the target's scans and findings each time. */
export function CoveragePanel({ target }: { target: TargetRow }) {
  const { can } = useAuth();
  const [filter, setFilter] = useState<Filter>("open");
  const [openAreas, setOpenAreas] = useState<Set<string>>(new Set());
  const [marking, setMarking] = useState<MethodologyItem | null>(null);

  const query = useQuery({
    queryKey: ["methodology", target.id],
    queryFn: () => api.get<MethodologyMatrix>(`/targets/${target.id}/methodology`),
  });
  const items = useMemo(() => query.data?.items ?? [], [query.data]);
  const counts = useMemo(() => {
    const out: Record<Filter, number> = { all: 0, open: 0, finding: 0, tested: 0, review: 0 };
    for (const item of items) {
      for (const key of Object.keys(out) as Filter[]) if (IN_FILTER[key](item.status, item)) out[key] += 1;
    }
    return out;
  }, [items]);
  const areas = useMemo(() => {
    const out: { area: string; title: string; all: MethodologyItem[]; shown: MethodologyItem[] }[] = [];
    for (const item of items) {
      let group = out.find((g) => g.area === item.area);
      if (!group) out.push((group = { area: item.area, title: item.area_title, all: [], shown: [] }));
      group.all.push(item);
      if (IN_FILTER[filter](item.status, item)) group.shown.push(item);
    }
    return out.filter((g) => g.shown.length > 0);
  }, [items, filter]);

  if (query.data && !query.data.applies) return null;
  const canMark = can("findings:write") && target.project_status !== "closed";
  const toggle = (area: string) =>
    setOpenAreas((cur) => {
      const next = new Set(cur);
      if (next.has(area)) next.delete(area);
      else next.add(area);
      return next;
    });

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Method"
        title="Test coverage"
        actions={
          query.data && (
            <span className="font-mono text-2xs text-fg-subtle tabular-nums">
              {query.data.summary.tested + query.data.summary.by_hand} tested ·{" "}
              {query.data.summary.partly} partly · {query.data.summary.finding} with findings ·{" "}
              {query.data.summary.total} cases
            </span>
          )
        }
      />
      <PanelToolbar>
        <Segmented<Filter>
          label="Which test cases"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "open", label: "To do", count: counts.open },
            { value: "finding", label: "Findings", count: counts.finding },
            { value: "tested", label: "Done", count: counts.tested },
            { value: "review", label: "Review notes", count: counts.review },
            { value: "all", label: "All", count: counts.all },
          ]}
        />
        <p className="text-xs text-fg-subtle">
          {Object.values(query.data?.frameworks ?? {}).join(" · ")}
        </p>
      </PanelToolbar>
      {filter === "review" && query.isSuccess && counts.review > 0 && (
        <p className="border-b border-border px-3.5 py-2 text-xs text-fg-muted">
          These notes may need another look. A reviewer decides whether to change or confirm each record.
        </p>
      )}
      {query.isLoading ? (
        <div className="space-y-2 p-3.5">
          <Skeleton className="h-5 w-2/3" />
          <Skeleton className="h-5 w-1/2" />
          <Skeleton className="h-5 w-3/5" />
        </div>
      ) : query.isError ? (
        <ErrorState title="Couldn't load the coverage" message={(query.error as ApiError).message} onRetry={() => query.refetch()} />
      ) : areas.length === 0 ? (
        <p className="px-3.5 py-6 text-center text-sm text-fg-subtle">
          {filter === "review" ? "No manual notes need review." : "No test case stands here."}
        </p>
      ) : (
        <ul>
          {areas.map((group) => {
            const open = openAreas.has(group.area);
            return (
              <li key={group.area} className="border-b border-border last:border-b-0">
                <button
                  type="button"
                  aria-expanded={open}
                  onClick={() => toggle(group.area)}
                  className="flex w-full items-center gap-2 px-3.5 py-2 text-left hover:bg-surface-hover"
                >
                  {open ? <ChevronDown className="size-3.5 text-fg-subtle" /> : <ChevronRight className="size-3.5 text-fg-subtle" />}
                  <span className="text-sm font-medium text-fg">{group.title}</span>
                  <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                    {group.shown.length.toLocaleString()}
                    {filter === "all" ? "" : ` ${IN_AREA[filter]}`}
                  </span>
                </button>
                {open && (
                  <ul className="border-t border-border">
                    {group.shown.map((item) => (
                      <CaseRow key={item.id} item={item} canMark={canMark} onMark={() => setMarking(item)} />
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {marking && (
        <MarkDialog
          target={target}
          item={marking}
          latest={items.find((row) => row.id === marking.id)?.mark ?? null}
          onClose={() => setMarking(null)}
        />
      )}
    </Panel>
  );
}

function CaseRow({ item, canMark, onMark }: { item: MethodologyItem; canMark: boolean; onMark: () => void }) {
  const status = STATUS[item.status];
  const ran = item.sources.filter((s) => s.state !== "not_run");
  return (
    <li className="grid grid-cols-[7.5rem_minmax(0,1fr)_auto] items-start gap-x-3 gap-y-1 border-b border-border px-3.5 py-2.5 last:border-b-0">
      <span className="pt-0.5 font-mono text-2xs text-fg-muted">{item.id}</span>
      <div className="min-w-0 space-y-1">
        <p className="text-sm text-fg">{item.title}</p>
        <p className="inline-flex items-center gap-1.5 text-xs text-fg-muted">
          <span aria-hidden className={cn("size-1.5 rounded-full", status.dot)} />
          {status.label}
        </p>
        {item.findings.length > 0 && (
          <ul className="space-y-0.5">
            {item.findings.map((f) => (
              <li key={f.id} className="truncate text-xs">
                <Link to={`/findings/${f.id}`} className="text-fg underline-offset-2 hover:underline">
                  {f.title}
                </Link>{" "}
                <span className="font-mono text-2xs text-fg-subtle uppercase">{f.severity}</span>
              </li>
            ))}
            {item.finding_count > item.findings.length && (
              <li className="text-xs text-fg-subtle">and {item.finding_count - item.findings.length} more</li>
            )}
          </ul>
        )}
        {ran.map((s) => (
          <p key={`${s.kind}:${s.key}:${s.subtest ?? ""}`} className="text-xs text-fg-subtle">
            {sourceLine(s)}
          </p>
        ))}
        {item.needs.length > 0 && (
          <p className="text-xs text-fg-subtle">To test it: {item.needs.join("; ")}.</p>
        )}
        {item.left && item.status !== "not_applicable" && (
          <p className="text-xs text-fg-subtle">For a person: {item.left}</p>
        )}
        {item.mark?.review_reasons?.map((reason) => (
          <p key={reason} className="flex items-start gap-1.5 text-xs text-fg-muted">
            <ClipboardCheck aria-hidden className="size-3.5 shrink-0" /> {REVIEW[reason]}
          </p>
        ))}
        {item.mark && (
          <p className="text-xs text-fg-muted">
            <Badge tone="outline" mono>
              {item.mark.status === "tested" ? "By hand" : "Not applicable"}
            </Badge>{" "}
            {item.mark.marked_by_name || "Someone"}, {dateTime(item.mark.marked_at, "")}
            {item.mark.note ? ` — ${item.mark.note}` : ""}
          </p>
        )}
      </div>
      {canMark && (
        <Button size="sm" variant="ghost" onClick={onMark} aria-label={`Mark ${item.id}`}>
          <ClipboardCheck /> {item.mark ? "Change" : "Mark"}
        </Button>
      )}
    </li>
  );
}

/** Record what a person did about one case: tested it by hand, or found that
 *  it does not apply here — and, from the same place, the finding it led to. */
function MarkDialog({ target, item, latest, onClose }: {
  target: TargetRow;
  item: MethodologyItem;
  latest: MethodologyMark | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [status, setStatus] = useState<"tested" | "not_applicable">(item.mark?.status ?? "tested");
  const [note, setNote] = useState(item.mark?.note ?? "");
  const [findingId, setFindingId] = useState<string | null>(item.mark?.finding_id ?? null);
  const [base, setBase] = useState(item.mark);
  const conflict = latest?.revision !== base?.revision;
  const dirty = note !== (base?.note ?? "") || status !== (base?.status ?? "tested")
    || findingId !== (base?.finding_id ?? null);
  const revision = base?.revision ?? "absent";
  const url = `/targets/${target.id}/methodology/${encodeURIComponent(item.id)}?if_revision=${encodeURIComponent(revision)}`;
  const refresh = () => qc.invalidateQueries({ queryKey: ["methodology", target.id] });
  const failed = async (error: Error) => {
    if (error instanceof ApiError && error.status === 409) await refresh();
    toast("Couldn't update the mark", { tone: "error", description: error.message });
  };
  const done = async (matrix: MethodologyMatrix, message: string) => {
    await qc.cancelQueries({ queryKey: ["methodology", target.id] });
    qc.setQueryData(["methodology", target.id], matrix);
    qc.invalidateQueries({ queryKey: ["audit", "target", target.id] });
    toast(message, { tone: "success" });
    onClose();
  };
  const save = useMutation({
    mutationFn: () => api.putJson<MethodologyMatrix>(url, { status, note, finding_id: status === "tested" ? findingId : null }),
    onSuccess: (matrix) => done(matrix, "Coverage recorded"),
    onError: failed,
  });
  const remove = useMutation({
    mutationFn: () => api.del<MethodologyMatrix>(url),
    onSuccess: (matrix) => done(matrix, "Mark removed"),
    onError: failed,
  });
  const busy = save.isPending || remove.isPending;
  useUnsavedChanges({ dirty, saving: busy, what: "the manual review note" });
  const tooLong = Array.from(note).length > 2000;
  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent
        dirty={dirty && !busy}
        style={{ maxWidth: "32rem" }}
        title={`${item.id} · ${item.title}`}
        description="What you record here goes into the report beside what the scans say."
        footer={
          <>
            {base && (
              <Button size="sm" variant="ghost" disabled={busy || conflict || dirty} loading={remove.isPending} onClick={() => remove.mutate()}>
                Remove mark
              </Button>
            )}
            <DialogClose asChild>
              <Button size="sm" disabled={busy}>{dirty ? "Discard changes" : "Cancel"}</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={busy || conflict || tooLong} loading={save.isPending} onClick={() => save.mutate()}>
              Save
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {conflict && (
            <div role="alert" className="space-y-2 rounded-md border border-border p-3 text-sm">
              <p>This record changed while you were editing. Compare it with your draft below.</p>
              {latest ? (
                <>
                  <p className="font-medium">
                    {latest.marked_by_name || "Reviewer"} · {latest.status === "tested" ? "Tested by hand" : "Not applicable"}
                    {latest.finding_id && " · Finding linked"}
                  </p>
                  <p className="max-h-40 overflow-auto whitespace-pre-wrap break-words">{latest.note || "No note"}</p>
                </>
              ) : <p>The saved mark was removed.</p>}
              <div className="flex flex-wrap gap-2">
                <Button size="sm" disabled={busy} onClick={() => setBase(latest)}>Keep my draft</Button>
                <Button size="sm" disabled={busy} onClick={() => {
                  setBase(latest);
                  setStatus(latest?.status ?? "tested");
                  setNote(latest?.note ?? "");
                  setFindingId(latest?.finding_id ?? null);
                }}>Use latest record</Button>
              </div>
            </div>
          )}
          {item.left && <p className="text-xs text-fg-subtle">For a person: {item.left}</p>}
          <Field id="mm-status" label="What you found">
            <Select disabled={busy} value={status} onValueChange={(v) => setStatus(v as "tested" | "not_applicable")}>
              <SelectTrigger id="mm-status">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="tested">Tested by hand</SelectItem>
                <SelectItem value="not_applicable">Does not apply to this target</SelectItem>
              </SelectContent>
            </Select>
          </Field>
          <Field id="mm-note" label="Note" hint="What you tested and what you saw, or why it does not apply.">
            <textarea
              id="mm-note"
              rows={4}
              readOnly={busy}
              aria-invalid={tooLong}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              className={cn(inputClass, "h-auto py-2")}
            />
          </Field>
          {tooLong && <p role="alert" className="text-xs text-danger">Shorten the note to 2,000 characters to save it.</p>}
          {status === "not_applicable" && findingId && (
            <p className="text-xs text-fg-muted">Saving will unlink the finding from this mark. The finding will be kept.</p>
          )}
          {status === "tested" && (
            <div className="flex items-center justify-between gap-3">
              <p className="text-xs text-fg-subtle">
                {findingId ? "A finding is recorded with this mark." : "Found something? Record it as a finding."}
              </p>
              <ManualFindingDialog
                preset={{
                  target_id: target.id,
                  description: `${item.id} — ${item.title}. `,
                  // The finding belongs to the case it was recorded from.
                  test_case_id: item.id,
                }}
                trigger={
                  <Button size="sm" variant="secondary" disabled={busy}>
                    <Plus /> Record a finding
                  </Button>
                }
                onCreated={(f: Finding) => setFindingId(f.id)}
              />
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
