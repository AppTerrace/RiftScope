import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, Check, Pencil, Play, Plus, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  EmptyState,
  ErrorState,
  Field,
  InfoTip,
  Input,
  Label,
  Panel,
  PanelHeader,
  Segmented,
  Switch,
  TableSkeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { isInFlight } from "@/features/scans/queue";
import {
  draftFrom,
  EMPTY_RECIPE,
  RANGE_RECIPE,
  recipeBody,
  recipeProblem,
  recipeSummary,
  type RecipeDraft,
} from "@/features/scans/recipe";
import { ScanRecipeFields } from "@/features/scans/ScanRecipeFields";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { ScanSchedule, ScanScheduleBody, ScheduleCadence } from "@/lib/types_scans";
import {
  approvalState,
  cadenceBody,
  cadenceFrom,
  cadenceProblem,
  EMPTY_CADENCE,
  lastResultText,
  nextRunText,
  WEEKDAYS,
  type CadenceDraft,
} from "./schedules";
import { TimeZoneSelect } from "./TimeZoneSelect";
import { WatchRow } from "./WatchRow";
import { EditionLock } from "@/features/licensing/EditionLock";

/** A target's recurring scans. A schedule runs only under a standing approval,
 *  never runs destructive checks, and each run goes through the queue and the
 *  gate like a scan planned by hand. `range`: the target is a network range,
 *  whose schedule asks for the profile, the ports and the rate only. */
export function SchedulesPanel({ targetId, range = false }: { targetId: string; range?: boolean }) {
  const { can, user } = useAuth();
  const canRun = can("scans:run");
  // Without the edition a schedule can still be paused or deleted, not started.
  const ent = useEntitlements();
  const licensed = ent.has("scan.schedules");
  const locked = !!ent.needs("scan.schedules");
  const qc = useQueryClient();
  const key = ["target", targetId, "schedules"];
  const query = useQuery({
    queryKey: key,
    queryFn: () => api.get<ScanSchedule[]>(`/targets/${targetId}/schedules`),
    // Follow a run a schedule started; otherwise look in now and then for the next firing.
    refetchInterval: (q) => ((q.state.data ?? []).some((s) => isInFlight(s.last_scan)) ? 2000 : 30000),
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: key });
    // Where the watch stands follows from the schedules it made.
    void qc.invalidateQueries({ queryKey: ["target", targetId, "watch"] });
    // A run that started shows up in the target's scans and on the dashboard.
    void qc.invalidateQueries({ queryKey: ["target", targetId, "scans"] });
    void qc.invalidateQueries({ queryKey: ["scans"] });
    void qc.invalidateQueries({ queryKey: ["audit", "target", targetId] });
  };
  const fail = (title: string) => (e: unknown) => {
    toast(title, { tone: "error", description: (e as ApiError).message });
    refresh(); // a refused run is recorded on the schedule
  };
  const act = useMutation({
    mutationFn: ({ s, verb }: { s: ScanSchedule; verb: "approve" | "enable" | "disable" | "run" }) =>
      api.post<ScanSchedule>(`/schedules/${s.id}/${verb}`),
    onSuccess: (_s, { verb }) => {
      refresh();
      toast(
        {
          approve: "Schedule approved — it runs at its next time",
          enable: "Schedule enabled",
          disable: "Schedule paused",
          run: "Run started — it goes through the queue",
        }[verb],
        { tone: "success" },
      );
    },
    onError: (e, { verb }) =>
      fail(
        { approve: "Couldn't approve", enable: "Couldn't enable", disable: "Couldn't pause", run: "The run was refused" }[
          verb
        ],
      )(e),
  });
  const remove = useMutation({
    mutationFn: (s: ScanSchedule) => api.del(`/schedules/${s.id}`),
    onSuccess: () => {
      refresh();
      toast("Schedule deleted");
    },
    onError: fail("Couldn't delete"),
  });
  const schedules = query.data ?? [];
  const busy = (s: ScanSchedule, verb: string) =>
    act.isPending && act.variables?.s.id === s.id && act.variables.verb === verb;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Recurring"
        title="Schedules"
        info="Run a non-destructive scan of this target on a timetable. A schedule needs a reviewer's standing approval before it runs."
        actions={
          canRun && !locked ? (
            <ScheduleDialog
              targetId={targetId}
              range={range}
              onSaved={refresh}
              trigger={
                <Button size="sm" disabled={!licensed}>
                  <Plus /> New schedule
                </Button>
              }
            />
          ) : undefined
        }
      />
      {/* Without the edition: one line in place of the form, and what becomes
          of the schedules already made. */}
      {locked && (
        <div className="space-y-1 border-b border-border px-3.5 py-2.5 last:border-b-0">
          <EditionLock feature="scan.schedules" name="Watch and scheduled scans" plural />
          {schedules.length > 0 && <p className="text-xs text-fg-muted">Schedules are kept; their runs are skipped.</p>}
        </div>
      )}
      <WatchRow targetId={targetId} licensed={licensed} onChanged={refresh} />
      {query.isPending ? (
        <TableSkeleton rows={2} cols={3} />
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : schedules.length === 0 ? (
        !locked && (
          <EmptyState
            icon={CalendarClock}
            title="No schedules"
            description="Run a non-destructive scan of this target on a timetable."
          />
        )
      ) : (
        <ul className="divide-y divide-border">
          {schedules.map((s) => {
            const approval = approvalState(s, user?.id);
            return (
              <li key={s.id} className="space-y-2 px-3.5 py-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-fg">{s.name}</span>
                      {s.watch && (
                        <Badge tone="outline" mono title="Made by Watch; switching Watch off deletes it">
                          watch
                        </Badge>
                      )}
                      {!s.enabled ? (
                        <Badge tone="outline" mono>
                          {s.last_result === "disabled" ? "disabled" : "paused"}
                        </Badge>
                      ) : approval.approved ? (
                        <Badge tone="accent">approved</Badge>
                      ) : (
                        <Badge tone="danger">awaiting approval</Badge>
                      )}
                    </div>
                    <div className="mt-0.5 font-mono text-xs text-fg-muted">
                      {s.cadence_label} · {recipeSummary(s, { profile: SCAN_PROFILE, intensity: SCAN_INTENSITY })}
                    </div>
                  </div>
                  {canRun && (
                    <div className="flex flex-wrap items-center justify-end gap-1.5">
                      {!approval.approved && (
                        <Button
                          size="sm"
                          variant="primary"
                          loading={busy(s, "approve")}
                          disabled={!approval.canApprove || !licensed}
                          title={approval.reason || "Record a standing approval for every run of this schedule"}
                          onClick={() => act.mutate({ s, verb: "approve" })}
                        >
                          <Check /> {approval.canApprove ? "Approve" : "Needs a second approver"}
                        </Button>
                      )}
                      {approval.approved && (
                        <Button
                          size="sm"
                          loading={busy(s, "run")}
                          disabled={isInFlight(s.last_scan) || !licensed}
                          title={
                            isInFlight(s.last_scan)
                              ? "The previous run of this schedule is still active"
                              : "Run once now, under the standing approval"
                          }
                          onClick={() => act.mutate({ s, verb: "run" })}
                        >
                          <Play /> Run now
                        </Button>
                      )}
                      <ScheduleDialog
                        targetId={targetId}
                        range={range}
                        schedule={s}
                        onSaved={refresh}
                        trigger={
                          <Button size="sm" aria-label={`Edit ${s.name}`} disabled={!licensed}>
                            <Pencil /> Edit
                          </Button>
                        }
                      />
                      {/* Pausing is always allowed; enabling starts runs again. */}
                      <Button
                        size="sm"
                        loading={busy(s, s.enabled ? "disable" : "enable")}
                        disabled={!s.enabled && !licensed}
                        onClick={() => act.mutate({ s, verb: s.enabled ? "disable" : "enable" })}
                      >
                        {s.enabled ? "Pause" : "Enable"}
                      </Button>
                      <DeleteSchedule schedule={s} onConfirm={() => remove.mutate(s)} />
                    </div>
                  )}
                </div>
                <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
                  <div>
                    <dt className="label-mono">Next run</dt>
                    <dd
                      className={cn("text-fg", (!s.enabled || !approval.approved) && "text-fg-muted")}
                      title={s.next_run_at && s.enabled ? absoluteTime(s.next_run_at) : undefined}
                    >
                      {nextRunText(s)}
                    </dd>
                  </div>
                  <div>
                    <dt className="label-mono">Last result</dt>
                    <dd
                      className={cn(
                        "[overflow-wrap:anywhere]",
                        s.last_result === "skipped" || s.last_result === "disabled" ? "text-danger" : "text-fg",
                      )}
                    >
                      {lastResultText(s)}
                    </dd>
                  </div>
                </dl>
                <p className="text-xs text-fg-subtle">
                  {approval.approved ? (
                    <>
                      {`Standing approval by ${s.approved_by_name ?? "a reviewer"}, ${absoluteTime(s.approved_at)}.`}{" "}
                      <InfoTip label="About standing approval">
                        Each run is approved under it; changing what or when it runs clears it.
                      </InfoTip>
                    </>
                  ) : (
                    approval.reason || s.approval_problem || "It will not run until a reviewer approves it."
                  )}
                </p>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}

function DeleteSchedule({ schedule, onConfirm }: { schedule: ScanSchedule; onConfirm: () => void }) {
  return (
    <Dialog>
      <DialogTrigger asChild>
        <Button size="sm" variant="ghost" aria-label={`Delete ${schedule.name}`}>
          <Trash2 />
        </Button>
      </DialogTrigger>
      <DialogContent
        title={`Delete “${schedule.name}”?`}
        description="The schedule stops running. Scans it already created, and their findings, are kept."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <DialogClose asChild>
              <Button size="sm" variant="danger" onClick={onConfirm}>
                Delete schedule
              </Button>
            </DialogClose>
          </>
        }
      />
    </Dialog>
  );
}

const CADENCES: { value: ScheduleCadence; label: string }[] = [
  { value: "interval", label: "Every N hours" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];

function ScheduleDialog({
  targetId,
  range,
  schedule,
  trigger,
  onSaved,
}: {
  targetId: string;
  range: boolean;
  schedule?: ScanSchedule;
  trigger: ReactNode;
  onSaved: () => void;
}) {
  const editing = schedule !== undefined;
  const blank = range ? RANGE_RECIPE : EMPTY_RECIPE;
  const [open, setOpen] = useState(false);
  const [name, setName] = useState(schedule?.name ?? "");
  const [recipe, setRecipe] = useState<RecipeDraft>(schedule ? draftFrom(schedule) : blank);
  const [when, setWhen] = useState<CadenceDraft>(schedule ? cadenceFrom(schedule) : EMPTY_CADENCE);
  const [enabled, setEnabled] = useState(schedule?.enabled ?? true);

  // Start from the schedule as it is now each time the dialog opens.
  function onOpenChange(next: boolean) {
    if (next) {
      setName(schedule?.name ?? "");
      setRecipe(schedule ? draftFrom(schedule) : blank);
      setWhen(schedule ? cadenceFrom(schedule) : EMPTY_CADENCE);
      setEnabled(schedule?.enabled ?? true);
    }
    setOpen(next);
  }

  const whenProblem = cadenceProblem(when);
  const problem = recipeProblem(recipe) || whenProblem;
  const save = useMutation({
    mutationFn: () => {
      const body: ScanScheduleBody = { name: name.trim(), enabled, ...recipeBody(recipe), ...cadenceBody(when) };
      return editing
        ? api.putJson<ScanSchedule>(`/schedules/${schedule.id}`, body)
        : api.post<ScanSchedule>(`/targets/${targetId}/schedules`, body);
    },
    onSuccess: (s) => {
      setOpen(false);
      onSaved();
      toast(editing ? "Schedule saved" : "Schedule created", {
        tone: "success",
        description: s.approved_by ? undefined : "It will not run until it is approved.",
      });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });
  const toggleDay = (d: number) =>
    setWhen((w) => ({ ...w, weekdays: w.weekdays.includes(d) ? w.weekdays.filter((x) => x !== d) : [...w.weekdays, d] }));

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent
        className="max-w-md"
        title={editing ? `Edit ${schedule.name}` : "New schedule"}
        description="A recurring, non-destructive scan of this target."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              loading={save.isPending}
              disabled={!name.trim() || !!problem}
              onClick={() => save.mutate()}
            >
              {editing ? "Save" : "Create schedule"}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field id="schedule-name" label="Name">
            <Input
              id="schedule-name"
              value={name}
              maxLength={120}
              onChange={(e) => setName(e.target.value)}
              placeholder="Weekly light"
            />
          </Field>

          <div>
            <Label className="mb-1.5 block">When</Label>
            <Segmented<ScheduleCadence>
              label="How often"
              value={when.cadence}
              onChange={(cadence) => setWhen((w) => ({ ...w, cadence }))}
              options={CADENCES}
            />
            <div className="mt-2.5 space-y-2.5">
              {when.cadence === "interval" ? (
                <Field
                  id="schedule-hours"
                  label="Hours between runs"
                  error={whenProblem || undefined}
                  hint="Counted from when the schedule is approved."
                >
                  <Input
                    id="schedule-hours"
                    type="number"
                    min={1}
                    max={1440}
                    step={1}
                    value={when.intervalHours}
                    aria-invalid={!!whenProblem}
                    onChange={(e) => setWhen((w) => ({ ...w, intervalHours: e.target.value }))}
                    className="w-28 font-mono text-xs"
                  />
                </Field>
              ) : (
                <>
                  <Field id="schedule-time" label="Time" error={whenProblem || undefined}>
                    <Input
                      id="schedule-time"
                      type="time"
                      value={when.time}
                      aria-invalid={!!whenProblem}
                      onChange={(e) => setWhen((w) => ({ ...w, time: e.target.value }))}
                      className="w-32 font-mono text-xs"
                    />
                  </Field>
                  <Field
                    id="schedule-zone"
                    label="Time zone"
                    tip="The time and the days are this zone's: 02:00 stays 02:00 there when its clocks change."
                  >
                    <TimeZoneSelect
                      id="schedule-zone"
                      value={when.zone}
                      onChange={(zone) => setWhen((w) => ({ ...w, zone }))}
                    />
                  </Field>
                </>
              )}
              {when.cadence === "weekly" && (
                <div role="group" aria-label="Days of the week" className="flex flex-wrap gap-x-3 gap-y-1">
                  {WEEKDAYS.map((day, i) => (
                    <label key={day} className="flex cursor-pointer items-center gap-1.5 text-xs text-fg">
                      <Checkbox
                        checked={when.weekdays.includes(i)}
                        onCheckedChange={() => toggleDay(i)}
                        aria-label={day}
                      />
                      {day}
                    </label>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Focus scans need a function selection made per scan, so they are not offered. */}
          <ScanRecipeFields
            idPrefix="schedule"
            value={recipe}
            onChange={setRecipe}
            profiles={["quick", "full"]}
            range={range}
          />

          <div className="flex items-center gap-2 text-sm text-fg">
            <Switch checked={enabled} onCheckedChange={setEnabled} aria-label="Enabled" />
            <span>Enabled</span>
          </div>

          <p className="border-t border-border pt-3 text-xs text-fg-muted">
            {editing && schedule.approved_by
              ? "Changing what or when it runs clears the standing approval: it must be approved again before the next run. Renaming or pausing does not."
              : "A schedule does not run until a reviewer records a standing approval on it."}{" "}
            <InfoTip label="About when runs are skipped">
              Runs are skipped while the kill switch is engaged, when the target does not pass the gate, or
              while the previous run is still active; the schedule disables itself when the project&apos;s
              window closes.
            </InfoTip>
          </p>
        </div>
      </DialogContent>
    </Dialog>
  );
}
