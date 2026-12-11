import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, FileText, Play, TriangleAlert } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  inputClass,
  Panel,
  PanelHeader,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { AddTargetsDialog } from "@/features/targets/AddTargetsDialog";
import { TargetStateChip } from "@/features/targets/TargetStateChip";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dayDate, dayTimeIn, displayAddress } from "@/lib/format";
import { targetPath } from "@/lib/nav";
import { toast } from "@/lib/toast";
import type { Project } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { activationTerms, EMPTY_ACTIVATION, hoursProblem, rateProblem, TECHNIQUES, type ActivationForm } from "./authorization";
import { HoursFields } from "./AuthorizationPanel";
import { invalidateProject, projectTargetsQuery } from "./queries";
import { activationBlocker, firstScanNeeds, inWords, roeMissingWords, roeParts, type NetworkGrant } from "./readiness";
import { RoeForm } from "./RoeForm";

/** A step's mark: done, or still to do. */
function StepMark({ done }: { done: boolean }) {
  return done ? (
    <span className="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-accent-weak text-accent-text">
      <CircleCheck className="size-3.5" aria-hidden />
    </span>
  ) : (
    <span className="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-[color-mix(in_srgb,var(--sev-medium)_14%,var(--surface))] text-[var(--sev-medium)]">
      <TriangleAlert className="size-3" aria-hidden />
    </span>
  );
}

/** What a draft needs to be activated, and only that: the signed Rules of
 *  Engagement, with the document, who signed it and the date in one form.
 *  Whoever cannot activate it reads where it stands. */
export function ToActivatePanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const canManage = can("projects:manage");
  const missing = roeParts(e);
  return (
    <Panel aria-label="To activate">
      <PanelHeader
        title="To activate"
        info="Activation needs only the signed Rules of Engagement: the document, who signed it and the date. Once the project is active, scans run inside its window, on verified targets."
        actions={
          missing.length > 0 ? (
            <Badge tone="outline">1 step left</Badge>
          ) : (
            <Badge tone="accent">
              <CircleCheck /> Ready to activate
            </Badge>
          )
        }
      />
      <div className="flex gap-3 px-3.5 py-3">
        <StepMark done={missing.length === 0} />
        <div className="min-w-0 flex-1 space-y-2.5">
          <div>
            <div className="text-sm font-medium text-fg">Rules of Engagement, signed</div>
            {missing.length > 0 && <div className="text-xs text-fg-muted">Missing: {roeMissingWords(e)}</div>}
          </div>
          {canManage ? (
            <RoeForm project={e} layout="row" />
          ) : (
            <div className="space-y-1 text-sm">
              {e.roe_document && (
                <a
                  href={`/api/documents/${e.roe_document.id}`}
                  className="flex min-w-0 items-center gap-1.5 text-fg underline-offset-2 hover:underline"
                >
                  <FileText className="size-3.5 shrink-0 text-fg-muted" />
                  <span className="truncate">{e.roe_document.filename}</span>
                </a>
              )}
              {e.roe_signed_by && (
                <p className="text-fg-muted">
                  Signed by <span className="text-fg">{e.roe_signed_by}</span>
                  {e.roe_signed_on && <> on {dayDate(e.roe_signed_on)}</>}
                </p>
              )}
              <p className="text-xs text-fg-subtle">A Lead or Admin records it and activates the project.</p>
            </div>
          )}
        </div>
      </div>
    </Panel>
  );
}

/** A target as a line of a list: its name, and its address beside it when it
 *  has a label; with `chip`, whether it can be scanned now. */
function TargetLine({ target: t, action, chip = false }: { target: TargetSummary; action?: ReactNode; chip?: boolean }) {
  const address = displayAddress(t.base_url);
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 py-1">
      <span className="min-w-0 text-sm">
        <Link to={targetPath(t.project_id, t.id)} className="text-fg hover:underline">
          {t.label || address}
        </Link>
        {t.label && <span className="ml-1.5 font-mono text-xs text-fg-subtle">{address}</span>}
      </span>
      <span className="flex shrink-0 items-center gap-2">
        {chip && <TargetStateChip target={t} />}
        {action}
      </span>
    </li>
  );
}

/** One thing the first scan needs: what, the targets concerned, and the action that settles it. */
function NeedRow({ title, action, children }: { title: string; action?: ReactNode; children?: ReactNode }) {
  return (
    <li className="flex gap-3 px-3.5 py-3">
      <StepMark done={false} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1.5">
          <span className="text-sm font-medium text-fg">{title}</span>
          {action}
        </div>
        {children}
      </div>
    </li>
  );
}

const SHOWN = 5;

/** What stands between the project and its first scan, as warnings rather
 *  than steps: activation does not wait for them. Shown until a scan has run. */
export function BeforeFirstScanPanel({
  project: e,
  targets,
  onRecord,
  onShowTargets,
}: {
  project: Project;
  targets: TargetSummary[];
  /** Open Settings to record that the RoE allows these. */
  onRecord: (grants: NetworkGrant[]) => void;
  onShowTargets: () => void;
}) {
  const { can } = useAuth();
  const needs = firstScanNeeds(e, targets);
  if (needs.count === 0) return null;
  const canVerify = can("targets:verify");
  const canRecord = can("projects:manage");
  const covering = [...new Set([...needs.ranges, ...needs.privateTargets])];
  const what = inWords(
    [needs.ranges.length > 0 && "port scans", needs.privateTargets.length > 0 && "private addresses"].filter(
      (x): x is string => !!x,
    ),
  );
  const subject =
    covering.length === 1
      ? covering[0]!.type === "network_range"
        ? "A network range needs"
        : "A target needs"
      : `${covering.length} targets need`;
  return (
    <Panel aria-label="Before the first scan">
      <PanelHeader
        title="Before the first scan"
        info="Not needed to activate the project. A scan needs each target's ownership verified, and the signed RoE to cover what a target asks for: a network range is scanned for its ports, and a private address must be allowed. The RoE, not a setting, is what allows them."
        actions={<Badge tone="outline">{needs.count} to do</Badge>}
      />
      <ul className="divide-y divide-border">
        {needs.noTargets && (
          <NeedRow
            title="No targets yet"
            action={can("targets:manage") ? <AddTargetsDialog project={e} /> : undefined}
          />
        )}
        {needs.unverified.length > 0 && (
          <NeedRow
            title={
              needs.unverified.length === 1
                ? "1 target needs verification"
                : `${needs.unverified.length} targets need verification`
            }
          >
            <ul className="mt-1">
              {needs.unverified.slice(0, SHOWN).map((t) => (
                <TargetLine
                  key={t.id}
                  target={t}
                  chip
                  action={
                    canVerify ? (
                      <Button asChild size="sm">
                        <Link to={`${targetPath(t.project_id, t.id)}?tab=settings`} aria-label={`Verify ${t.label || t.hostname}`}>
                          Verify
                        </Link>
                      </Button>
                    ) : undefined
                  }
                />
              ))}
            </ul>
            {needs.unverified.length > SHOWN && (
              <button
                type="button"
                onClick={onShowTargets}
                className="mt-1 text-xs text-fg underline underline-offset-2 hover:opacity-80"
              >
                And {needs.unverified.length - SHOWN} more
              </button>
            )}
          </NeedRow>
        )}
        {covering.length > 0 && (
          <NeedRow
            title={`${subject} the RoE to cover ${what}`}
            action={
              canRecord ? (
                <Button size="sm" onClick={() => onRecord(needs.grants)}>
                  Record in Settings…
                </Button>
              ) : (
                <span className="text-xs text-fg-subtle">A Lead or Admin records it</span>
              )
            }
          >
            <ul className="mt-1">
              {covering.slice(0, SHOWN).map((t) => (
                <TargetLine key={t.id} target={t} />
              ))}
            </ul>
          </NeedRow>
        )}
      </ul>
    </Panel>
  );
}

const areaClass = cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5");

/** A draft's Activate: named for what it waits for while it cannot be
 *  activated ("Activate · the RoE is missing"); once it can, it shows what
 *  is recorded as the project's authorization and asks first. */
export function ActivateButton({ project: e }: { project: Project }) {
  const [open, setOpen] = useState(false);
  const blocker = activationBlocker(e);
  if (blocker) {
    return (
      <Button variant="secondary" disabled>
        <Play /> Activate · {blocker}
      </Button>
    );
  }
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button variant="primary" onClick={() => setOpen(true)}>
        <Play /> Activate
      </Button>
      {/* Mounted while open: each opening starts from the project as it is. */}
      {open && <Activate project={e} onDone={() => setOpen(false)} />}
    </Dialog>
  );
}

function Activate({ project: e, onDone }: { project: Project; onDone: () => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState<ActivationForm>(EMPTY_ACTIVATION);
  const set = (patch: Partial<ActivationForm>) => setForm((f) => ({ ...f, ...patch }));
  const targets = useQuery(projectTargetsQuery(e.id));
  const count = (targets.data ?? []).filter((t) => t.status !== "retired").length;
  const on = TECHNIQUES.filter((t) => !!(e as unknown as Record<string, unknown>)[t.field]).map((t) => t.label);
  const hoursError = hoursProblem(form.hours);
  const rateError = rateProblem(form.rateCeiling);
  const terms = activationTerms(form);
  const activate = useMutation({
    mutationFn: () => api.post<Project>(`/projects/${e.id}/activate`, terms),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      onDone();
      toast("Project activated", { tone: "success", description: "Its authorization is on record as version 1." });
    },
    onError: (err) => toast("Can't activate", { tone: "error", description: (err as ApiError).message }),
  });
  return (
    <DialogContent
      className="max-w-[520px]"
      title="Activate project?"
      description={`Scans can then run on its verified targets, from ${dayTimeIn(e.window_start, e.timezone)} to ${dayTimeIn(e.window_end, e.timezone)}.`}
      dirty={Object.keys(terms).length > 0}
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button size="sm" variant="primary" disabled={!!hoursError || !!rateError} loading={activate.isPending} onClick={() => activate.mutate()}>
            Activate
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="space-y-1 text-sm text-fg-muted">
          <p>
            Signed by <span className="text-fg">{e.roe_signed_by}</span> on {dayDate(e.roe_signed_on)}.
          </p>
          <p>
            Recorded as version 1 of the project&apos;s authorization: the signed document, the window,{" "}
            {count === 1 ? "its 1 target" : `its ${count} targets`}, the hosts their logins sign in at, and what it
            permits (
            {on.length ? on.join(", ").toLowerCase() : "nothing beyond the ordinary checks"}). Going beyond that later
            needs an amendment with the signatory&apos;s written permission.
          </p>
        </div>
        <details className="rounded-[var(--radius-md)] border border-border px-3 py-2">
          <summary className="cursor-pointer text-sm text-fg">More of what the document says (optional)</summary>
          <div className="mt-3 space-y-3">
            <Field
              id="activate-out"
              label="Out of scope"
              hint="One host, address or network a line. *.example.com covers every name under it."
              tip="Hosts the document says must not be touched. Nothing is sent to them, whichever target a request started from."
            >
              <textarea
                id="activate-out"
                rows={3}
                className={cn(areaClass, "font-mono text-xs")}
                placeholder={"payments.example.com\n10.20.0.0/16"}
                value={form.outOfScope}
                onChange={(ev) => set({ outOfScope: ev.target.value })}
              />
            </Field>
            <HoursFields id="activate-hours" value={form.hours} onChange={(hours) => set({ hours })} />
            <div className="grid gap-3 sm:grid-cols-2">
              <Field id="activate-title" label="Signatory's title">
                <Input id="activate-title" maxLength={200} value={form.approverTitle} onChange={(ev) => set({ approverTitle: ev.target.value })} />
              </Field>
              <Field id="activate-org" label="Signatory's organization">
                <Input
                  id="activate-org"
                  maxLength={200}
                  value={form.approverOrganization}
                  onChange={(ev) => set({ approverOrganization: ev.target.value })}
                />
              </Field>
            </div>
            <Field id="activate-contact" label="How to reach the signatory">
              <Input id="activate-contact" maxLength={200} value={form.approverContact} onChange={(ev) => set({ approverContact: ev.target.value })} />
            </Field>
            <Field
              id="activate-rate"
              label="Most requests a second"
              hint="Empty: no ceiling in the document"
              tip="The most requests a second the document allows against a target. No plan, engine or retest of the project goes above it, and a target's own ceiling can only be lower. Empty: no ceiling beyond each target's own and the installation's."
              error={rateError}
            >
              <Input
                id="activate-rate"
                inputMode="numeric"
                autoComplete="off"
                maxLength={4}
                className="w-28 font-mono tabular-nums"
                value={form.rateCeiling}
                onChange={(ev) => set({ rateCeiling: ev.target.value })}
              />
            </Field>
            <Field id="activate-emergency" label="Emergency contact" tip="Who the testers call when something breaks, at any hour of the window.">
              <Input
                id="activate-emergency"
                maxLength={400}
                value={form.emergencyContact}
                onChange={(ev) => set({ emergencyContact: ev.target.value })}
              />
            </Field>
            <Field id="activate-data" label="Data handling" tip="What the document says about data met during the test: what may be kept, for how long, and how it is destroyed.">
              <textarea
                id="activate-data"
                rows={2}
                maxLength={5000}
                className={areaClass}
                value={form.dataHandling}
                onChange={(ev) => set({ dataHandling: ev.target.value })}
              />
            </Field>
          </div>
        </details>
      </div>
    </DialogContent>
  );
}
