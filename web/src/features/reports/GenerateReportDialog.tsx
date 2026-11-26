import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, FilePlus2, Stamp } from "lucide-react";
import { useState } from "react";

import {
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Field,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { dateTime, displayAddress } from "@/lib/format";
import { REPORT_FORMAT, REPORT_FORMATS, REPORT_KIND } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Report, ReportFormat, ReportKind, ReportLang } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { REPORT_LANGS, REPORT_LANGUAGE } from "./language";
import { coversTargets, reportScope } from "./scope";

export function GenerateReportDialog({
  projectId,
  reports,
}: {
  projectId: string;
  reports: Report[];
}) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<ReportKind>("executive");
  const [format, setFormat] = useState<ReportFormat>("pdf");
  const [lang, setLang] = useState<ReportLang>("en");
  const [baseId, setBaseId] = useState<string>("latest");
  // null = every target registered in the project, including ones added later.
  const [picked, setPicked] = useState<Set<string> | null>(null);

  const { can } = useAuth();
  // The same list the project page shows, so it is usually already loaded.
  const targetsQ = useQuery({
    queryKey: ["project-targets", projectId],
    queryFn: () => api.get<TargetSummary[]>(`/projects/${projectId}/targets`),
    enabled: open && can("targets:read"),
  });
  const targets = targetsQ.data ?? [];
  // Community and trial licenses mark PDF and Word reports; data exports never.
  const ent = useEntitlements({ enabled: open });
  const watermark = format === "pdf" || format === "docx" ? (ent.data?.watermark ?? null) : null;
  // Targets can be deleted under a selection; only the ones still there count.
  const chosen = picked === null ? targets : targets.filter((t) => picked.has(t.id));
  const allTargets = picked === null || chosen.length === targets.length;
  const targetIds = allTargets ? null : chosen.map((t) => t.id);
  const noneChosen = targetIds !== null && targetIds.length === 0;

  function toggleTarget(id: string, on: boolean) {
    const next = new Set(chosen.map((t) => t.id));
    if (on) next.add(id);
    else next.delete(id);
    setPicked(next.size === targets.length ? null : next);
  }

  // A delta needs a base that looked at every target it reports on.
  const bases = reports.filter((r) => coversTargets(r, targetIds));
  const base = bases.some((r) => r.id === baseId) ? baseId : "latest";

  function pickKind(k: ReportKind) {
    setKind(k);
    if (!REPORT_FORMATS[k].includes(format)) setFormat(REPORT_FORMATS[k][0] ?? "pdf");
  }

  const generate = useMutation({
    mutationFn: () =>
      api.post<Report>(`/projects/${projectId}/reports`, {
        kind,
        format,
        lang,
        base_report_id: kind === "delta" && base !== "latest" ? base : null,
        target_ids: targetIds,
      }),
    onSuccess: (r) => {
      // This project's list, and the Reports page's list of every project.
      qc.invalidateQueries({ queryKey: ["reports"] });
      setOpen(false);
      toast("Report generated", {
        tone: "success",
        description: [REPORT_KIND[r.kind].label, REPORT_FORMAT[r.format], reportScope(r) ?? "All targets"].join(" · "),
      });
    },
    onError: (e) => toast("Couldn't generate", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      {/* Which report first; the dialog then asks for the rest. */}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm" variant="primary">
            <FilePlus2 /> Generate report <ChevronDown />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent className="w-64">
          {(Object.keys(REPORT_KIND) as ReportKind[]).map((k) => (
            <DropdownMenuItem
              key={k}
              className="h-auto flex-col items-start gap-0 py-1.5 leading-snug"
              onSelect={() => {
                pickKind(k);
                setOpen(true);
              }}
            >
              <span>{REPORT_KIND[k].label}</span>
              <span className="text-xs text-fg-subtle">{REPORT_KIND[k].hint}</span>
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <DialogContent
        style={{ maxWidth: "32rem" }}
        title="Generate report"
        description="Every report is built from the same stored findings."
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            <Button
              size="sm"
              variant="primary"
              loading={generate.isPending}
              disabled={noneChosen}
              onClick={() => generate.mutate()}
            >
              Generate
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field
            id="r-kind"
            label="Report"
            tip={
              kind === "closure"
                ? "A formal letter stating the assessment is complete. Best generated once findings are resolved or risk-accepted."
                : undefined
            }
          >
            <Select value={kind} onValueChange={(v) => pickKind(v as ReportKind)}>
              <SelectTrigger id="r-kind"><SelectValue /></SelectTrigger>
              <SelectContent>
                {(Object.keys(REPORT_KIND) as ReportKind[]).map((k) => (
                  <SelectItem key={k} value={k}>{REPORT_KIND[k].label} — {REPORT_KIND[k].hint}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          {targets.length > 1 && (
            <Field
              id="r-targets"
              label="Targets"
              aside={
                <span className="text-xs text-fg-subtle tabular-nums">
                  {chosen.length} of {targets.length}
                </span>
              }
              error={noneChosen ? "Pick at least one target." : null}
              hint={
                allTargets
                  ? "Covers every target registered in this project."
                  : "Covers only the selected targets and their findings."
              }
            >
              <div
                id="r-targets"
                role="group"
                aria-label="Targets"
                className="rounded-[var(--radius-md)] border border-border"
              >
                <label
                  htmlFor="r-targets-all"
                  className="flex cursor-pointer items-center gap-2.5 border-b border-border bg-bg-subtle px-3 py-2 text-sm text-fg"
                >
                  <Checkbox
                    id="r-targets-all"
                    checked={allTargets ? true : noneChosen ? false : "indeterminate"}
                    onCheckedChange={() => setPicked(allTargets ? new Set() : null)}
                  />
                  All targets
                </label>
                <ul className="max-h-44 divide-y divide-border overflow-y-auto overscroll-contain">
                  {targets.map((t) => (
                    <li key={t.id}>
                      <label className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-surface-hover">
                        <Checkbox
                          checked={chosen.includes(t)}
                          onCheckedChange={(on) => toggleTarget(t.id, on === true)}
                        />
                        <span className="min-w-0 flex-1 truncate font-mono text-xs text-fg">
                          {displayAddress(t.base_url)}
                        </span>
                        {t.label && <span className="max-w-[40%] truncate text-xs text-fg-subtle">{t.label}</span>}
                      </label>
                    </li>
                  ))}
                </ul>
              </div>
            </Field>
          )}
          <div className="grid grid-cols-2 gap-3">
            <Field id="r-format" label="Format">
              <Select value={format} onValueChange={(v) => setFormat(v as ReportFormat)}>
                <SelectTrigger id="r-format"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {REPORT_FORMATS[kind].map((f) => (
                    <SelectItem key={f} value={f}>{REPORT_FORMAT[f]}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field id="r-lang" label="Language">
              <Select value={lang} onValueChange={(v) => setLang(v as ReportLang)}>
                <SelectTrigger id="r-lang"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {REPORT_LANGS.map((l) => (
                    <SelectItem key={l} value={l}>{REPORT_LANGUAGE[l]}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          </div>

          {kind === "delta" && (
            <Field
              id="r-base"
              label="Compare against"
              tip={
                allTargets
                  ? "The delta diffs against this prior report."
                  : "The delta diffs against this prior report. Only reports that cover the selected targets are listed."
              }
            >
              <Select value={base} onValueChange={setBaseId}>
                <SelectTrigger id="r-base"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="latest">Most recent report</SelectItem>
                  {bases.map((r) => (
                    <SelectItem key={r.id} value={r.id}>
                      {[REPORT_KIND[r.kind].label, reportScope(r), dateTime(r.created_at)]
                        .filter(Boolean)
                        .join(" · ")}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          {watermark && (
            <p className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-fg-muted">
              <Stamp className="size-3 shrink-0 text-fg-subtle" aria-hidden />
              Every page will carry the watermark “{watermark}”.
              {ent.data?.term !== "trial" && <EditionBadge feature="reports.unwatermarked" />}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
