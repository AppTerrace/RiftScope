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
import { dayTime, displayAddress } from "@/lib/format";
import { PROJECT_STATUS, REPORT_FORMAT, REPORT_FORMATS, REPORT_KIND } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Project, Report, ReportFormat, ReportKind, ReportLang } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { REPORT_LANGS, REPORT_LANGUAGE } from "./language";
import { downloadAction } from "./regenerate";
import { coversTargets, reportScope } from "./scope";

const KINDS = Object.keys(REPORT_KIND) as ReportKind[];
// Live projects first: a closure letter is for a closed one, a draft has no findings yet.
const STATUS_ORDER = { active: 0, closed: 1, draft: 2 } as const;

/** Generate a report from the stored findings. On a project's page the
 *  project is given; on the Reports page the dialog asks for it first. */
export function GenerateReportDialog({
  open,
  onOpenChange,
  projectId,
  reports,
  kind,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The project, when the dialog is opened from it. */
  projectId?: string;
  /** The project's reports, for a delta's base; read here when not given. */
  reports?: Report[];
  /** The report chosen before the dialog opened. */
  kind?: ReportKind;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* Mounted while open, so each opening starts from the report chosen. */}
      {open && (
        <GenerateReport projectId={projectId} reports={reports} kind={kind} onDone={() => onOpenChange(false)} />
      )}
    </Dialog>
  );
}

/** A project's Generate report: which report first, from a menu, then the
 *  dialog for the rest. */
export function GenerateReportMenu({ projectId, reports }: { projectId: string; reports: Report[] }) {
  const [kind, setKind] = useState<ReportKind | null>(null);
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm" variant="primary">
            <FilePlus2 /> Generate report <ChevronDown />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent className="w-64">
          {KINDS.map((k) => (
            <DropdownMenuItem
              key={k}
              className="h-auto flex-col items-start gap-0 py-1.5 leading-snug"
              onSelect={() => setKind(k)}
            >
              <span>{REPORT_KIND[k].label}</span>
              <span className="text-xs text-fg-subtle">{REPORT_KIND[k].hint}</span>
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <GenerateReportDialog
        open={kind !== null}
        onOpenChange={(o) => !o && setKind(null)}
        projectId={projectId}
        reports={reports}
        kind={kind ?? undefined}
      />
    </>
  );
}

function GenerateReport({
  projectId: fixed,
  reports: given,
  kind: chosenKind = "executive",
  onDone,
}: {
  projectId?: string;
  reports?: Report[];
  kind?: ReportKind;
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [pickedProject, setProject] = useState(fixed ?? "");
  const [kind, setKind] = useState<ReportKind>(chosenKind);
  const [format, setFormat] = useState<ReportFormat>(REPORT_FORMATS[chosenKind][0] ?? "pdf");
  const [lang, setLang] = useState<ReportLang>("en");
  const [baseId, setBaseId] = useState<string>("latest");
  // null = every target registered in the project, including ones added later.
  const [picked, setPicked] = useState<Set<string> | null>(null);

  // The projects to choose from, when none is given.
  const projectsQ = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: !fixed,
  });
  // No report is made from the sample project.
  const projects = [...(projectsQ.data ?? [])].filter((p) => !p.is_sample).sort(
    (a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || a.name.localeCompare(b.name),
  );
  // The only project is the answer until another is chosen.
  const project = pickedProject || (projects.length === 1 ? projects[0]!.id : "");
  const projectName = projectsQ.data?.find((p) => p.id === project)?.name;

  // The same lists the project page shows, so they are usually already loaded.
  const targetsQ = useQuery({
    queryKey: ["project-targets", project],
    queryFn: () => api.get<TargetSummary[]>(`/projects/${project}/targets`),
    enabled: !!project && can("targets:read"),
  });
  const reportsQ = useQuery({
    queryKey: ["reports", project],
    queryFn: () => api.get<Report[]>(`/projects/${project}/reports`),
    enabled: !!project && !given,
  });
  const reports = given ?? reportsQ.data ?? [];
  const targets = targetsQ.data ?? [];
  // Community and trial licenses mark PDF and Word reports; data exports never.
  const ent = useEntitlements();
  const paged = format === "pdf" || format === "html" || format === "docx";
  const watermark = paged ? (ent.data?.watermark ?? null) : null;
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

  function pickProject(id: string) {
    setProject(id);
    // Another project's targets and reports.
    setPicked(null);
    setBaseId("latest");
  }

  const generate = useMutation({
    mutationFn: () =>
      api.post<Report>(`/projects/${project}/reports`, {
        kind,
        format,
        lang,
        base_report_id: kind === "delta" && base !== "latest" ? base : null,
        target_ids: targetIds,
      }),
    onSuccess: (r) => {
      // This project's list, and the Reports page's list of every project.
      void qc.invalidateQueries({ queryKey: ["reports"] });
      onDone();
      toast("Report generated", {
        tone: "success",
        description: [fixed ? null : projectName, REPORT_KIND[r.kind].label, REPORT_FORMAT[r.format], reportScope(r) ?? "All targets"]
          .filter(Boolean)
          .join(" · "),
        action: downloadAction(r),
      });
    },
    onError: (e) => toast("Couldn't generate", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <DialogContent
      style={{ maxWidth: "32rem" }}
      title="Generate report"
      description="Every report is built from the same stored findings."
      footer={
        <>
          {!project && <span className="mr-auto text-xs text-fg-muted">Pick a project</span>}
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            size="sm"
            variant="primary"
            loading={generate.isPending}
            disabled={!project || noneChosen}
            onClick={() => generate.mutate()}
          >
            Generate
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {!fixed && (
          <Field id="r-project" label="Project">
            <Select value={project} onValueChange={pickProject}>
              <SelectTrigger id="r-project" aria-label="Project">
                <SelectValue placeholder={projectsQ.isPending ? "Loading…" : "Select a project"} />
              </SelectTrigger>
              <SelectContent>
                {projects.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name}
                    <span className="ml-1.5 text-xs text-fg-subtle">
                      {p.organization_name}
                      {p.status !== "active" && ` · ${PROJECT_STATUS[p.status].label}`}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
        )}
        <Field
          id="r-kind"
          label="Report"
          tip={
            kind === "closure"
              ? "A closure letter only when no finding is open: it then states the assessment is complete. While findings remain open it is headed a status letter and says so. Either way it counts what is open, fixed and verified, and accepted."
              : undefined
          }
        >
          <Select value={kind} onValueChange={(v) => pickKind(v as ReportKind)}>
            <SelectTrigger id="r-kind">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {KINDS.map((k) => (
                <SelectItem key={k} value={k}>
                  {REPORT_KIND[k].label} — {REPORT_KIND[k].hint}
                </SelectItem>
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
            hint={allTargets ? "Covers every target registered in this project." : "Covers only the selected targets and their findings."}
          >
            <div id="r-targets" role="group" aria-label="Targets" className="rounded-[var(--radius-md)] border border-border">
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
                {targets.map((t) => {
                  const address = displayAddress(t.base_url);
                  return (
                    <li key={t.id}>
                      <label
                        htmlFor={`r-target-${t.id}`}
                        className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-surface-hover"
                      >
                        <Checkbox
                          id={`r-target-${t.id}`}
                          checked={chosen.includes(t)}
                          onCheckedChange={(on) => toggleTarget(t.id, on === true)}
                        />
                        {/* The target's name first; its address beside it when it has one. */}
                        <span className={t.label ? "min-w-0 flex-1 truncate text-sm text-fg" : "min-w-0 flex-1 truncate font-mono text-xs text-fg"}>
                          {t.label || address}
                        </span>
                        {t.label && (
                          <span className="max-w-[45%] truncate font-mono text-xs text-fg-subtle">{address}</span>
                        )}
                      </label>
                    </li>
                  );
                })}
              </ul>
            </div>
          </Field>
        )}
        <div className="grid grid-cols-2 gap-3">
          <Field
            id="r-format"
            label="Format"
            tip={
              format === "sysreptor"
                ? "The findings as a file SysReptor's own client reads: `cat file | reptor finding` creates each one in the SysReptor project it points at, as in progress. For a team that writes its report there."
                : undefined
            }
          >
            <Select value={format} onValueChange={(v) => setFormat(v as ReportFormat)}>
              <SelectTrigger id="r-format">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {REPORT_FORMATS[kind].map((f) => (
                  <SelectItem key={f} value={f}>
                    {REPORT_FORMAT[f]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <Field id="r-lang" label="Language">
            <Select value={lang} onValueChange={(v) => setLang(v as ReportLang)}>
              <SelectTrigger id="r-lang">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {REPORT_LANGS.map((l) => (
                  <SelectItem key={l} value={l}>
                    {REPORT_LANGUAGE[l]}
                  </SelectItem>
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
              <SelectTrigger id="r-base">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="latest">Most recent report</SelectItem>
                {bases.map((r) => (
                  <SelectItem key={r.id} value={r.id}>
                    {[REPORT_KIND[r.kind].label, reportScope(r), dayTime(r.created_at)].filter(Boolean).join(" · ")}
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
  );
}
