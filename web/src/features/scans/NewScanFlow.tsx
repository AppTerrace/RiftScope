/* One New scan flow, from anywhere (Home, the Scans page, a target's page
   and its Runs tab, the command palette): what to test, its settings, then
   the plan to review and send. Sending is not running: the plan waits in
   Approvals until someone approves it. Where the policy leaves a plan to one
   approver, the person who just read it may approve it on the last step. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Check, Play, Route, Search, ShieldAlert } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  InfoTip,
  Input,
  inputClass,
  Label,
  Segmented,
  Skeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionLock } from "@/features/licensing/EditionLock";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError, errorReasons } from "@/lib/api";
import { cn } from "@/lib/cn";
import { SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { isAppTarget, targetState, type TargetState } from "@/lib/targetState";
import { browserZone } from "@/lib/timezones";
import { toast } from "@/lib/toast";
import type { Project, Scan, SystemState, Target } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import type { ScanPlanPreview, ScanScheduleBody } from "@/lib/types_scans";
import { TimeZoneSelect } from "@/features/targets/TimeZoneSelect";
import { planFacts } from "./planFacts";
import { PlanNotesSection, PlanSummary } from "./PlanSummary";
import { approvedToast } from "./queue";
import { ChangingPlanConfirm } from "./ScanActions";
import { PlanRefusal, ScanSettingsForm } from "./ScanSettingsForm";
import { useScanForm, type ScanForm } from "./useScanForm";
import { nameOf, targetTitle, whoCanAllow, type Person } from "./scanWords";
import { fetchTargets, TARGETS_KEY } from "./targets";
import { usePeople } from "./usePeople";

export type ScanKind = "scan" | "pentest";
type Step = "what" | "settings" | "review";

/** Opened by a page: the Scans page reads ?new=1&target=…, a target's page
 *  passes its target. `start`: "what" shows the first step (filled when a
 *  target is given); "settings" goes straight to the settings of the target.
 *  `attack`: from an app's analysis, a Focus scan of the approved functions
 *  with the destructive checks asked for. `trigger`: a DialogTrigger that
 *  opens it. Each opening starts afresh. */
export function NewScanFlow({
  open,
  onOpenChange,
  target = null,
  targetId = null,
  kind = "scan",
  start = "what",
  attack = false,
  trigger,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The target, where the opener has it; else it is found by `targetId`. */
  target?: Target | null;
  targetId?: string | null;
  kind?: ScanKind;
  start?: "what" | "settings";
  attack?: boolean;
  trigger?: ReactNode;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {trigger}
      {open && (
        <FlowBody
          given={target}
          targetId={targetId ?? target?.id ?? null}
          initialKind={kind}
          start={start}
          attack={attack}
          onClose={() => onOpenChange(false)}
        />
      )}
    </Dialog>
  );
}

function FlowBody({
  given,
  targetId,
  initialKind,
  start,
  attack,
  onClose,
}: {
  given: Target | null;
  targetId: string | null;
  initialKind: ScanKind;
  start: "what" | "settings";
  attack: boolean;
  onClose: () => void;
}) {
  const [picked, setChosen] = useState<string | null>(targetId);
  const [kind, setKind] = useState<ScanKind>(initialKind);
  // Straight to the settings: an attack, or an opener that asked for them with its target.
  const direct = attack || (start === "settings" && !!targetId);
  const [step, setStep] = useState<Step>(direct ? "settings" : "what");
  const targets = useQuery({ queryKey: TARGETS_KEY, queryFn: fetchTargets, enabled: !direct || !given });
  // The opener's own target is among them, even before the list has come.
  const list = useMemo(() => {
    const rows = targets.data ?? [];
    return given && "actionable" in given && !rows.some((t) => t.id === given.id) ? [given as TargetRow, ...rows] : rows;
  }, [targets.data, given]);
  // The only target that can be scanned is the answer until another is
  // chosen: it shows as chosen, and stays changeable.
  const onlyReady = useMemo(() => {
    const ready = list.filter((t) => !isAppTarget(t) && targetState(t).key === "ready");
    return ready.length === 1 ? ready[0]!.id : null;
  }, [list]);
  const chosen = picked ?? onlyReady;
  const target: Target | null =
    (given && given.id === chosen ? given : null) ?? list.find((t) => t.id === chosen) ?? null;

  if (step === "what" || !target) {
    return (
      <WhatToTest
        targets={{ ...targets, data: list, isPending: targets.isPending && list.length === 0 }}
        chosen={chosen}
        onChoose={setChosen}
        kind={kind}
        onKind={setKind}
        loadingTarget={step !== "what" && !target}
        onNext={() => setStep("settings")}
      />
    );
  }
  return kind === "pentest" && target.type !== "network_range" ? (
    // Back to the first step, whichever way it was opened: there the kind is chosen.
    <PentestStep target={target} onBack={() => setStep("what")} onDone={onClose} />
  ) : (
    <ScanSteps
      key={target.id}
      target={target}
      step={step === "review" ? "review" : "settings"}
      onStep={setStep}
      onBack={direct ? undefined : () => setStep("what")}
      onDone={onClose}
      attack={attack}
    />
  );
}

/* ── Step 1: what to test ───────────────────────────────────────────────── */

/** The answer a greyed target gives: what is missing, and who can lift it. */
function liftWords(state: TargetState, canFix: (permission: string) => boolean, who: string): string {
  switch (state.key) {
    case "project_closed":
      return "Its project is closed.";
    case "retired":
      return "This target was retired.";
    case "needs_verification":
      return canFix("targets:verify") ? "Verify its ownership on its page." : `Ask ${who} to verify its ownership.`;
    case "project_draft":
      return canFix("projects:manage") ? "Activate its project first." : `Ask ${who} to activate its project.`;
    case "outside_window":
      return canFix("projects:manage") ? "Move its project's window." : `Ask ${who} to move its project's window.`;
    case "not_marked_ready":
      return canFix("targets:manage") ? "Mark it ready on its page." : `Ask ${who} to mark it ready.`;
    case "letter_in_review":
      // Someone who may verify and is still told to wait is the one who sent it.
      return canFix("targets:verify") ? "A second Lead or Admin approves the letter." : "A Lead or Admin approves the letter.";
    default:
      return canFix("projects:manage") ? "" : `Ask ${who}.`;
  }
}

/** Where whoever may lift it does so: the page a greyed target sends them to,
 *  so the answer is a link and not a place to remember. */
function liftLink(
  state: TargetState,
  t: Pick<TargetRow, "id" | "project_id">,
  canFix: (permission: string) => boolean,
): { to: string; label: string } | null {
  switch (state.key) {
    case "needs_verification":
      return canFix("targets:verify") ? { to: `/targets/${t.id}?tab=settings`, label: "Open its verification" } : null;
    case "not_marked_ready":
      return canFix("targets:manage") ? { to: `/targets/${t.id}?tab=settings`, label: "Open its page to mark it ready" } : null;
    case "project_draft":
      return canFix("projects:manage") ? { to: `/projects/${t.project_id}`, label: "Open its project" } : null;
    case "outside_window":
      return canFix("projects:manage") ? { to: `/projects/${t.project_id}`, label: "Open its project" } : null;
    // Whoever may approve finds the letter under Approvals; for its uploader the page says who can.
    case "letter_in_review":
      return canFix("targets:verify") ? { to: "/approvals?kind=letter", label: "Open the letters to approve" } : null;
    default:
      return null;
  }
}

/** The gate's reason, unless it only says the state again ("Not marked
 *  ready: Target is not marked ready"). */
function reasonBeyond(state: TargetState): string {
  // The letter is what it waits for: the gate's first reason is about a later step.
  if (state.key === "letter_in_review") return "A second Lead or Admin approves it";
  const reason = state.reasons[0] ?? "";
  return reason && !reason.toLowerCase().includes(state.label.toLowerCase()) ? reason : "";
}

function WhatToTest({
  targets,
  chosen,
  onChoose,
  kind,
  onKind,
  loadingTarget,
  onNext,
}: {
  targets: { data?: TargetRow[]; isPending: boolean; isError: boolean; error: unknown; refetch: () => unknown };
  chosen: string | null;
  onChoose: (id: string) => void;
  kind: ScanKind;
  onKind: (k: ScanKind) => void;
  loadingTarget: boolean;
  onNext: () => void;
}) {
  const { can } = useAuth();
  const people = usePeople();
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects") });
  const pic = useMemo(() => new Map((projects.data ?? []).map((p) => [p.id, p.pic])), [projects.data]);
  const [search, setSearch] = useState("");
  // An app is analysed, not scanned: it is not listed.
  const all = useMemo(
    () =>
      (targets.data ?? [])
        .filter((t) => !isAppTarget(t))
        .map((t) => ({ t, state: targetState(t) }))
        // Those that can be scanned first, then the rest; each by name.
        .sort(
          (a, b) =>
            Number(b.state.key === "ready") - Number(a.state.key === "ready") ||
            nameOf(a.t).localeCompare(nameOf(b.t)),
        ),
    [targets.data],
  );
  const q = search.trim().toLowerCase();
  const shown = q
    ? all.filter(({ t }) => [t.label, t.hostname, t.project_name].some((v) => (v ?? "").toLowerCase().includes(q)))
    : all;
  const picked = all.find(({ t }) => t.id === chosen);
  const ready = picked?.state.key === "ready";
  const range = picked?.t.type === "network_range";

  return (
    <DialogContent
      style={{ maxWidth: "34rem" }}
      title="New scan"
      description="What to test · step 1 of 3"
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button size="sm" variant="primary" disabled={!ready || loadingTarget} onClick={onNext}>
            <ArrowRight /> Next
          </Button>
        </>
      }
    >
      {targets.isPending ? (
        <div className="space-y-2" role="status" aria-label="Loading targets">
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-12 w-full" />
        </div>
      ) : targets.isError ? (
        <ErrorState
          title="Couldn't load the targets"
          message={(targets.error as Error).message}
          onRetry={() => void targets.refetch()}
        />
      ) : all.length === 0 ? (
        <EmptyState
          title="No target to scan yet"
          description="Add a target to a project first."
          action={
            <Button size="sm" asChild>
              <Link to="/targets?add=1">Add targets</Link>
            </Button>
          }
        />
      ) : (
        <div className="space-y-4">
          <Input
            // The step is opened to search it.
            // eslint-disable-next-line jsx-a11y/no-autofocus
            autoFocus
            type="search"
            aria-label="Search targets"
            placeholder="Name, address or project"
            leading={<Search />}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          {shown.length === 0 ? (
            <p className="px-1 text-sm text-fg-muted">No target matches “{search.trim()}”.</p>
          ) : (
            <ul
              role="radiogroup"
              aria-label="Targets"
              className="max-h-[min(22rem,45dvh)] space-y-1.5 overflow-y-auto"
            >
              {shown.map(({ t, state }) => {
                const can_ = state.key === "ready";
                const who = whoCanAllow(people.data, pic.get(t.project_id));
                const lift = can_ ? "" : liftWords(state, can, who);
                const fix = can_ ? null : liftLink(state, t, can);
                const reason = can_ ? "" : reasonBeyond(state);
                return (
                  <li key={t.id}>
                    <label
                      className={cn(
                        "flex items-start gap-2.5 rounded-[var(--radius-md)] border px-3 py-2",
                        can_ ? "cursor-pointer border-border hover:bg-surface-hover" : "border-border bg-bg-subtle",
                        chosen === t.id && "border-accent-line bg-accent-weak",
                      )}
                    >
                      <input
                        type="radio"
                        name="new-scan-target"
                        className="mt-1 accent-[var(--accent)]"
                        checked={chosen === t.id}
                        disabled={!can_}
                        onChange={() => onChoose(t.id)}
                        aria-describedby={can_ ? undefined : `why-${t.id}`}
                      />
                      <span className="min-w-0 flex-1">
                        <span className={cn("block text-sm", can_ ? "text-fg" : "text-fg-muted")}>
                          {nameOf(t)}
                          <span className="ml-1.5 text-xs text-fg-subtle">{t.project_name}</span>
                        </span>
                        {!can_ && (
                          <span id={`why-${t.id}`} className="mt-0.5 block text-xs text-sev-medium">
                            {state.label}
                            {reason ? `: ${reason}` : ""}
                            {fix ? (
                              <Link to={fix.to} className="block w-fit text-accent-text underline underline-offset-2">
                                {fix.label}
                              </Link>
                            ) : (
                              lift && <span className="block text-fg-muted">{lift}</span>
                            )}
                          </span>
                        )}
                      </span>
                      {can_ && (
                        <Badge tone="accent" className="shrink-0">
                          Ready
                        </Badge>
                      )}
                    </label>
                  </li>
                );
              })}
            </ul>
          )}
          <fieldset>
            <legend className="mb-1.5 text-xs font-medium text-fg-muted">Kind</legend>
            <div className="space-y-1.5">
              <KindOption
                value="scan"
                current={kind}
                onChange={onKind}
                label="Single scan"
                tip="One plan of checks against the target, approved once and run once."
              />
              <KindOption
                value="pentest"
                current={kind}
                onChange={onKind}
                label="Pentest in rounds"
                disabled={range}
                why={range ? "A network range has no application to test in rounds" : undefined}
                tip="The target is tested in rounds: the first looks at it (a crawl and the checks that change nothing), each later one is designed from what the earlier ones found. Every round waits for approval."
              />
            </div>
          </fieldset>
        </div>
      )}
    </DialogContent>
  );
}

function KindOption({
  value,
  current,
  onChange,
  label,
  tip,
  disabled,
  why,
}: {
  value: ScanKind;
  current: ScanKind;
  onChange: (k: ScanKind) => void;
  label: string;
  tip: string;
  disabled?: boolean;
  why?: string;
}) {
  return (
    <div className="flex items-center gap-2">
      <label className={cn("flex items-center gap-2 text-sm", disabled ? "text-fg-subtle" : "cursor-pointer text-fg")}>
        <input
          type="radio"
          name="new-scan-kind"
          className="accent-[var(--accent)]"
          checked={current === value && !disabled}
          disabled={disabled}
          onChange={() => onChange(value)}
        />
        {label}
      </label>
      <InfoTip label={`About ${label}`}>{tip}</InfoTip>
      {why && <span className="text-xs text-fg-subtle">{why}</span>}
    </div>
  );
}

/* ── Pentest in rounds ──────────────────────────────────────────────────── */

/** Starting a pentest: its first round, a reconnaissance, is planned and
 *  waits for approval like any plan (the existing pentest flow). */
function PentestStep({ target, onBack, onDone }: { target: Target; onBack: () => void; onDone: () => void }) {
  const qc = useQueryClient();
  const start = useMutation({
    mutationFn: () => api.post(`/targets/${target.id}/pentests`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["pentests", target.id] });
      qc.invalidateQueries({ queryKey: ["target", target.id] });
      qc.invalidateQueries({ queryKey: ["scans"] });
      toast("Pentest started", { tone: "success", description: "Round 1, a reconnaissance, waits for approval." });
      onDone();
    },
  });
  const reasons = start.error ? errorReasons(start.error) : [];
  return (
    <DialogContent
      style={{ maxWidth: "34rem" }}
      title={`Pentest in rounds · ${targetTitle(target)}`}
      description="Step 2 of 2 · nothing is sent until round 1 is approved"
      footer={
        <>
          <Button size="sm" onClick={onBack}>
            <ArrowLeft /> Back
          </Button>
          <Button size="sm" variant="primary" loading={start.isPending} onClick={() => start.mutate()}>
            <Route /> Start pentest
          </Button>
        </>
      }
    >
      <ul className="list-disc space-y-1 pl-5 text-sm text-fg">
        <li>Round 1 looks at the target: a crawl, and the checks that change nothing.</li>
        <li>Each later round is designed from what the earlier ones found, by the round designer or by hand.</li>
        <li>Every round waits for approval in Approvals.</li>
      </ul>
      {start.isError && (
        <div role="alert" className="mt-3 rounded-[var(--radius-md)] bg-danger-weak p-3 text-xs text-fg">
          {(start.error as Error).message}
          {reasons.length > 0 && (
            <ul className="mt-1 space-y-0.5">
              {reasons.map((r) => (
                <li key={r}>— {r}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </DialogContent>
  );
}

/* ── Steps 2 and 3: settings, then review and send ──────────────────────── */

type Repeat = "never" | "daily" | "weekly";
const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const;

function ScanSteps({
  target,
  step,
  onStep,
  onBack,
  onDone,
  attack,
}: {
  target: Target;
  step: "settings" | "review";
  onStep: (s: Step) => void;
  onBack?: () => void;
  onDone: () => void;
  attack: boolean;
}) {
  const form = useScanForm(target, { attack });
  const halted = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
  });
  const preview = useMutation({
    mutationFn: () => api.post<ScanPlanPreview>(`/targets/${target.id}/scans/preview`, form.body()),
    onSuccess: () => onStep("review"),
    onError: (e) => {
      // A 409 is a refusal with reasons: the form shows it (PlanRefusal).
      if (!(e instanceof ApiError && e.status === 409)) {
        toast("Couldn't plan the scan", { tone: "error", description: (e as ApiError).message });
      }
    },
  });
  const refused = preview.error instanceof ApiError && preview.error.status === 409 ? preview.error : null;
  const isHalted = !!halted.data?.scanning_halted;

  if (step === "review" && preview.data) {
    return <ReviewAndSend form={form} preview={preview.data} onBack={() => onStep("settings")} onDone={onDone} />;
  }
  return (
    <DialogContent
      className="max-w-md"
      title={targetTitle(target)}
      description="Settings · step 2 of 3"
      footer={
        <>
          {onBack ? (
            <Button size="sm" onClick={onBack}>
              <ArrowLeft /> Back
            </Button>
          ) : (
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
          )}
          <Button
            size="sm"
            variant="primary"
            loading={preview.isPending}
            disabled={isHalted || !!form.problem}
            title={form.problem || undefined}
            onClick={() => preview.mutate()}
          >
            <ArrowRight /> Review the plan
          </Button>
        </>
      }
    >
      {isHalted ? (
        <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
          <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" />
          <div className="text-sm text-fg">Scanning is halted. Nothing can be planned until it resumes.</div>
        </div>
      ) : (
        <ScanSettingsForm
          form={form}
          refusal={refused && <PlanRefusal key={String(preview.submittedAt)} error={refused} projectId={target.project_id} pic={form.project?.pic} />}
        />
      )}
    </DialogContent>
  );
}

/** "Mondays 02:00 Asia/Jakarta" and the like: the schedule a Repeat makes. */
function repeatBody(
  form: ScanForm,
  repeat: Exclude<Repeat, "never">,
  time: string,
  zone: string,
  weekdays: number[],
  name: string,
): ScanScheduleBody {
  const f = form;
  const options: Record<string, unknown> = {};
  if (f.crawl && f.profile !== "focus") options.crawl = true;
  if (f.crawl && f.render && f.renderAvailable) options.render = true;
  if (f.withZap) options.zap = true;
  if (f.range || f.withPortScan) {
    options.port_scan = true;
    options.ports = f.ports.trim();
  }
  return {
    name: name.trim(),
    profile: f.profile,
    intensity: f.intensity,
    checks: f.customChecks ? f.selectedChecks : null,
    rate_per_second: f.rateNumber !== null && !f.rateInvalid ? f.rateNumber : null,
    use_nuclei: f.withNuclei,
    options,
    cadence: repeat,
    interval_hours: null,
    time_of_day: time,
    weekdays: repeat === "weekly" ? [...weekdays].sort((a, b) => a - b) : null,
    timezone: zone,
    enabled: true,
  };
}

/** Step 3: the facts the approver will read, the approval policy as it
 *  stands, an optional note — and Repeat, which makes a schedule instead. */
function ReviewAndSend({
  form,
  preview,
  onBack,
  onDone,
}: {
  form: ScanForm;
  preview: ScanPlanPreview;
  onBack: () => void;
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const { can } = useAuth();
  const ent = useEntitlements();
  const people = usePeople();
  const target = form.target;
  const [confirming, setConfirming] = useState(false);
  const [repeat, setRepeat] = useState<Repeat>("never");
  const [time, setTime] = useState("02:00");
  // The reader's own zone: 02:00 means 02:00 where they are.
  const [zone, setZone] = useState(browserZone);
  const [weekdays, setWeekdays] = useState<number[]>([0]);
  const [note, setNote] = useState("");
  const kind = form.range
    ? SCAN_PROFILE[form.profile].label
    : `${SCAN_PROFILE[form.profile].label} · ${SCAN_INTENSITY[form.intensity].label}`;
  const [name, setName] = useState(`${kind.split(" · ")[0]} scan of ${nameOf(target)}`);

  // A schedule runs unattended: never destructive, never a Focus selection.
  const noRepeat = form.mayAttack
    ? "A schedule never runs destructive checks"
    : form.profile === "focus"
      ? "A Focus scan does not repeat: its functions are chosen each time"
      : "";
  const schedulesLocked = !!ent.needs("scan.schedules");
  const timeOk = /^([01]\d|2[0-3]):[0-5]\d$/.test(time);
  const repeating = repeat !== "never";
  const blocked = repeating && (!timeOk || (repeat === "weekly" && weekdays.length === 0) || !name.trim());

  const policy = form.settings?.settings.second_approver ?? "off";
  // A schedule is never destructive: the policy's "destructive" leaves it to one approver.
  const secondPerson = repeating ? policy === "always" : !!preview.plan.second_approver_required;
  // One person may ask and approve where the policy leaves it to one approver:
  // then the plan just read is approved here, not found again in Approvals.
  // A schedule is approved where its runs are listed, never from here.
  const mayApprove = !repeating && !secondPerson && can("scans:run");
  const changes = planFacts(preview.plan, preview.destructive).changes;

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["scans"] });
    qc.invalidateQueries({ queryKey: ["target", target.id] });
    qc.invalidateQueries({ queryKey: ["schedules"] });
    qc.invalidateQueries({ queryKey: ["project-targets"] });
  };
  const send = useMutation({
    mutationFn: () =>
      repeating
        ? api.post(`/targets/${target.id}/schedules`, repeatBody(form, repeat, time, zone, weekdays, name))
        : api.post<Scan>(`/targets/${target.id}/scans`, { ...form.body(), note: note.trim() }),
    onSuccess: () => {
      refresh();
      toast(repeating ? "Schedule sent for approval" : "Sent for approval", {
        tone: "success",
        description: repeating
          ? "It runs only once someone approves it in Approvals."
          : "It waits in Approvals; nothing is sent until someone approves it.",
      });
      onDone();
    },
    onError: (e) => toast("Couldn't send it", { tone: "error", description: (e as ApiError).message }),
  });
  // Two requests, as from Approvals: the plan is recorded as asked for, then
  // as approved, both under this person's name.
  const run = useMutation({
    mutationFn: async () => {
      const plan = await api.post<Scan>(`/targets/${target.id}/scans`, { ...form.body(), note: note.trim() });
      try {
        return { scan: await api.post<Scan>(`/scans/${plan.id}/approve`, {}), refused: null };
      } catch (e) {
        // The plan exists: it waits in Approvals, with the reason said here.
        return { scan: plan, refused: (e as ApiError).message };
      }
    },
    onSuccess: ({ scan, refused }) => {
      refresh();
      if (refused === null) {
        const { title, description } = approvedToast(scan);
        toast(title, { tone: "success", description });
      } else {
        toast("Sent for approval, not approved", { tone: "error", description: refused });
      }
      setConfirming(false);
      onDone();
      navigate(`/scans/${scan.id}`);
    },
    onError: (e) => {
      setConfirming(false);
      toast("Couldn't send it", { tone: "error", description: (e as ApiError).message });
    },
  });

  return (
    <DialogContent
      style={{ maxWidth: "48rem" }}
      title="Review and send"
      description={`${targetTitle(target)} · ${kind} · step 3 of 3`}
      footer={
        // One child that wraps: three buttons do not fit a phone's width on one row.
        <div className="flex min-w-0 flex-wrap items-center justify-end gap-2">
          <Button size="sm" onClick={onBack}>
            <ArrowLeft /> Back
          </Button>
          {mayApprove ? (
            <>
              <Button size="sm" loading={send.isPending} disabled={run.isPending} onClick={() => send.mutate()}>
                <Check /> Send for someone else to approve
              </Button>
              <Button
                size="sm"
                variant="primary"
                loading={run.isPending && !confirming}
                disabled={send.isPending}
                onClick={() => (changes.length > 0 ? setConfirming(true) : run.mutate())}
              >
                <Play /> Approve and run
              </Button>
            </>
          ) : (
            <Button
              size="sm"
              variant="primary"
              loading={send.isPending}
              disabled={blocked}
              onClick={() => send.mutate()}
            >
              <Check /> Send for approval
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-4">
        <PlanSummary plan={preview.plan} destructive={preview.destructive} windowEnd={form.project?.window_end} />

        <section aria-labelledby="who-decides" className="space-y-1">
          <h3 id="who-decides" className="label-mono">
            Who decides
          </h3>
          <p className="flex flex-wrap items-center gap-x-1.5 text-sm text-fg">
            {secondPerson ? "A second person approves it: not you" : "One approver, who may be you"}
            <span className="text-xs text-fg-muted">
              {mayApprove ? "· approve it here, or send it to Approvals" : "· it waits in Approvals"}
            </span>
            <InfoTip label="About the approval policy">
              <p>
                {policy === "always"
                  ? "Every plan needs a second person: the one who asked cannot approve it."
                  : policy === "destructive"
                    ? "A plan that changes the target needs a second person; any other needs one approver, who may be the one who asked."
                    : "One approver per plan, who may be the person who asked."}
              </p>
              <p>Anyone who runs scans may approve. Nothing is sent before then.</p>
              {mayApprove && <p>The audit log records who asked and who approved, also when both are you.</p>}
              <p>The policy is set in Admin › Scan configuration{deciders(people.data)}.</p>
            </InfoTip>
          </p>
        </section>

        <section aria-labelledby="repeat" className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <h3 id="repeat" className="label-mono">
              Repeat
            </h3>
            {schedulesLocked ? (
              <EditionLock feature="scan.schedules" name="Schedules" plural />
            ) : (
              <>
                <Segmented<Repeat>
                  label="Repeat"
                  value={noRepeat ? "never" : repeat}
                  onChange={(r) => !noRepeat && setRepeat(r)}
                  options={[
                    { value: "never", label: "Not at all" },
                    { value: "daily", label: "Every day" },
                    { value: "weekly", label: "Every week" },
                  ]}
                />
                <InfoTip label="About Repeat">
                  Repeat makes a schedule instead of one plan: it is approved once, like a plan, in Approvals, then
                  runs unattended at its times until its definition changes. Each run still goes through the queue
                  and the gate.
                </InfoTip>
              </>
            )}
          </div>
          {noRepeat && !schedulesLocked && <p className="text-xs text-fg-subtle">{noRepeat}.</p>}
          {repeating && (
            <div className="space-y-2 rounded-[var(--radius-md)] border border-border p-3">
              <div className="flex flex-wrap items-end gap-3">
                <div className="w-28">
                  <Label htmlFor="repeat-time" className="mb-1.5 block">
                    At
                  </Label>
                  <Input
                    id="repeat-time"
                    value={time}
                    aria-invalid={!timeOk}
                    onChange={(e) => setTime(e.target.value)}
                    placeholder="02:00"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="w-52">
                  <Label htmlFor="repeat-zone" className="mb-1.5 block">
                    Time zone
                  </Label>
                  <TimeZoneSelect id="repeat-zone" value={zone} onChange={setZone} />
                </div>
                {repeat === "weekly" && (
                  <fieldset>
                    <legend className="mb-1.5 text-xs font-medium text-fg-muted">On</legend>
                    <div className="flex flex-wrap gap-2">
                      {WEEKDAYS.map((d, i) => (
                        <label key={d} className="flex items-center gap-1 text-xs text-fg">
                          <Checkbox
                            checked={weekdays.includes(i)}
                            onCheckedChange={(v) =>
                              setWeekdays((cur) => (v === true ? [...cur, i] : cur.filter((x) => x !== i)))
                            }
                            aria-label={d}
                          />
                          {d}
                        </label>
                      ))}
                    </div>
                  </fieldset>
                )}
              </div>
              <Field id="repeat-name" label="Name" hint="How the schedule is listed">
                <Input id="repeat-name" value={name} onChange={(e) => setName(e.target.value)} />
              </Field>
            </div>
          )}
        </section>

        {!repeating && (
          <Field id="approver-note" label="Note for the approver" hint="Optional">
            <textarea
              id="approver-note"
              rows={2}
              maxLength={2000}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              className={cn(inputClass, "h-auto py-2")}
            />
          </Field>
        )}

        <PlanNotesSection notes={preview.plan.notes ?? []} />
      </div>
      {confirming && (
        <ChangingPlanConfirm
          changes={changes}
          context={{
            target: targetTitle(target),
            project: form.project?.name,
            windowEnd: form.project?.window_end,
          }}
          pending={run.isPending}
          onCancel={() => setConfirming(false)}
          onRun={() => run.mutate()}
        />
      )}
    </DialogContent>
  );
}

/** ", by a Lead or Admin: Daniel Reyes (Lead)", where the team is known. */
function deciders(people: readonly Person[] | undefined): string {
  const who = whoCanAllow(people);
  return who === "a Lead or Admin" ? ", by an Admin" : `; ask ${who}`;
}
