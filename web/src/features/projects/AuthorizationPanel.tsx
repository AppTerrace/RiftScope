import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileText, FilePen, TriangleAlert, Upload } from "lucide-react";
import { useRef, useState, type FormEvent, type ReactNode } from "react";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  inputClass,
  Panel,
  PanelBody,
  PanelHeader,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dayDate, dayTime, dayTimeIn } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Authorization, Project } from "@/lib/types";
import {
  amendFormOf,
  amendTerms,
  hoursProblem,
  hoursText,
  outsideRecord,
  permitted,
  rateProblem,
  TECHNIQUES,
  WEEKDAYS,
  type AmendForm,
  type HoursForm,
  type Technique,
} from "./authorization";
import { invalidateProject, projectAuthorizationsQuery, projectTargetsQuery } from "./queries";
import { WindowEnd } from "./WindowFields";
import { instantToWall, wallToInstant, type Wall } from "./windowZone";

const ABOUT =
  "What the client's signatory permitted in writing: who signed, the window, the targets in scope, what may be done to them. The project's settings stay inside it. To go beyond it, record an amendment with the signatory's written permission. Every version is kept, also after the project is deleted.";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 py-2">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

const ORIGIN: Record<Authorization["origin"], string> = {
  activation: "Recorded at activation",
  amendment: "Amendment",
  migration: "Recorded from the project as it stood",
};

function DocumentLink({ record }: { record: Authorization }) {
  if (!record.document_id) return <span className="text-fg-muted">No document</span>;
  return (
    <a
      href={`/api/documents/${record.document_id}`}
      className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 hover:border-border-strong"
    >
      <FileText className="size-4 shrink-0 text-fg-muted" aria-hidden />
      <div className="min-w-0 flex-1">
        <div className="truncate text-sm text-fg">{record.document_filename}</div>
        <div className="font-mono text-2xs text-fg-subtle">sha256 {record.document_sha256.slice(0, 16)}…</div>
      </div>
    </a>
  );
}

/** The authorization in force on an active project: the record of what the
 *  signed Rules of Engagement permit, its versions, and (for whoever manages
 *  the project) the way to amend it. */
export function AuthorizationPanel({
  project: e,
  record,
  onAmend,
}: {
  project: Project;
  record: Authorization;
  /** Absent for whoever cannot amend it, and on a closed project. */
  onAmend?: () => void;
}) {
  const targets = useQuery(projectTargetsQuery(e.id));
  const versions = useQuery({ ...projectAuthorizationsQuery(e.id), enabled: record.version > 1 });
  const outside = outsideRecord(record, targets.data ?? []);
  const signer = [record.approver_name, record.approver_title, record.approver_organization].filter(Boolean).join(", ");
  const allowed = permitted(record);
  const earlier = (versions.data ?? []).filter((v) => v.id !== record.id);
  return (
    <Panel aria-label="Authorization">
      <PanelHeader
        eyebrow="Authorization"
        title="Rules of Engagement"
        info={ABOUT}
        actions={
          <Badge tone="accent" mono>
            version {record.version}
          </Badge>
        }
      />
      <PanelBody className="space-y-3">
        <DocumentLink record={record} />
        {outside.length > 0 && (
          <p role="note" className="flex items-start gap-2 border-l-2 border-[var(--sev-medium)] px-3 py-1.5 text-sm text-fg">
            <TriangleAlert className="mt-0.5 size-3.5 shrink-0 text-[var(--sev-medium)]" aria-hidden />
            <span>
              {outside.length === 1 ? "1 target is" : `${outside.length} targets are`} not in this version and cannot
              be tested: {outside.slice(0, 3).map((t) => t.label || t.hostname).join(", ")}
              {outside.length > 3 && ` and ${outside.length - 3} more`}.
            </span>
          </p>
        )}
        <dl className="divide-y divide-border text-sm">
          <Row label="Signed by">
            {signer || "—"}
            {record.signed_on && <span className="block text-xs text-fg-muted">on {dayDate(record.signed_on)}</span>}
          </Row>
          <Row label="Window">
            {dayTimeIn(record.window_start, record.timezone)}
            <span className="block">to {dayTimeIn(record.window_end, record.timezone)}</span>
          </Row>
          <Row label="Hours of the day">{hoursText(record.daily_hours)}</Row>
          <Row label="In scope">
            {record.scope.length === 1 ? "1 target" : `${record.scope.length} targets`}
          </Row>
          <Row label="Out of scope">
            {record.out_of_scope.length === 0 ? (
              "None named"
            ) : (
              <span className="font-mono text-xs break-all">{record.out_of_scope.join(", ")}</span>
            )}
          </Row>
          {record.sign_in_hosts.length > 0 && (
            <Row label="Sign-in hosts">
              <span className="font-mono text-xs break-all">{record.sign_in_hosts.join(", ")}</span>
            </Row>
          )}
          <Row label="Permitted">{allowed.length ? allowed.join(" · ") : "Nothing beyond the ordinary checks"}</Row>
          {record.rate_ceiling !== null && (
            <Row label="Rate ceiling">
              {record.rate_ceiling === 1 ? "1 request a second" : `${record.rate_ceiling} requests a second`}
            </Row>
          )}
          {record.emergency_contact && <Row label="Emergency contact">{record.emergency_contact}</Row>}
          {record.data_handling && (
            <Row label="Data handling">
              <span className="whitespace-pre-line">{record.data_handling}</span>
            </Row>
          )}
          <Row label={ORIGIN[record.origin]}>
            {dayTime(record.created_at)}
            {record.created_by_name && <span className="block text-xs text-fg-muted">by {record.created_by_name}</span>}
          </Row>
        </dl>
        {record.note && <p className="text-xs text-fg-muted">{record.note}</p>}
        {onAmend && (
          <Button variant="secondary" size="sm" className="w-full" onClick={onAmend}>
            <FilePen /> Amend…
          </Button>
        )}
        {earlier.length > 0 && (
          <details className="text-sm">
            <summary className="cursor-pointer text-xs text-fg-muted hover:text-fg">
              {earlier.length === 1 ? "1 earlier version" : `${earlier.length} earlier versions`}
            </summary>
            <ul className="mt-2 divide-y divide-border rounded-[var(--radius-md)] border border-border">
              {earlier.map((v) => (
                <li key={v.id} className="px-3 py-2">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                    <span className="text-fg">
                      Version {v.version} <span className="text-fg-muted">· {ORIGIN[v.origin].toLowerCase()}</span>
                    </span>
                    <span className="text-xs text-fg-muted">
                      {dayTime(v.created_at)}
                      {v.created_by_name && ` · ${v.created_by_name}`}
                    </span>
                  </div>
                  {v.note && <p className="mt-0.5 text-xs text-fg-muted">{v.note}</p>}
                  {v.document_id && (
                    <a
                      href={`/api/documents/${v.document_id}`}
                      className="mt-0.5 inline-flex max-w-full items-center gap-1.5 text-xs text-fg underline-offset-2 hover:underline"
                    >
                      <FileText className="size-3 shrink-0 text-fg-muted" aria-hidden />
                      <span className="truncate">{v.document_filename}</span>
                    </a>
                  )}
                </li>
              ))}
            </ul>
          </details>
        )}
      </PanelBody>
    </Panel>
  );
}

/* ── The hours of the day, in a form ─────────────────────────────────────── */

export function HoursFields({ id, value, onChange }: { id: string; value: HoursForm; onChange: (next: HoursForm) => void }) {
  const problem = hoursProblem(value);
  const some = !!(value.from.trim() || value.to.trim());
  return (
    <fieldset className="space-y-2">
      <legend className="sr-only">Hours of the day</legend>
      <div className="grid grid-cols-2 gap-3">
        <Field
          id={`${id}-from`}
          label="Testing from"
          hint="Empty: any hour"
          tip="The hours of the day the document allows testing in, on the clock of the project's time zone. Hours that run past midnight (22:00 to 05:00) belong to the day they start on. Outside them nothing is sent, and a scan that is running stops."
          error={problem}
        >
          <Input
            id={`${id}-from`}
            inputMode="numeric"
            autoComplete="off"
            placeholder="22:00"
            maxLength={5}
            className="font-mono tabular-nums"
            value={value.from}
            onChange={(ev) => onChange({ ...value, from: ev.target.value })}
          />
        </Field>
        <Field id={`${id}-to`} label="Until">
          <Input
            id={`${id}-to`}
            inputMode="numeric"
            autoComplete="off"
            placeholder="05:00"
            maxLength={5}
            className="font-mono tabular-nums"
            value={value.to}
            onChange={(ev) => onChange({ ...value, to: ev.target.value })}
          />
        </Field>
      </div>
      {some && (
        <div className="flex flex-wrap gap-x-3 gap-y-1.5" role="group" aria-label="Days">
          {WEEKDAYS.map((d) => {
            const on = value.days.length === 0 || value.days.includes(d.value);
            return (
              <label key={d.value} htmlFor={`${id}-day-${d.value}`} className="flex cursor-pointer items-center gap-1.5 text-sm text-fg">
                <Checkbox
                  id={`${id}-day-${d.value}`}
                  checked={on}
                  onCheckedChange={(next) => {
                    const all = value.days.length === 0 ? WEEKDAYS.map((w) => w.value) : value.days;
                    const days = next === true ? [...new Set([...all, d.value])] : all.filter((x) => x !== d.value);
                    // No day ticked would be no testing at all: that is said
                    // by closing the window, so the last day stays.
                    if (days.length > 0) onChange({ ...value, days: days.length === 7 ? [] : days });
                  }}
                />
                {d.label}
              </label>
            );
          })}
        </div>
      )}
    </fieldset>
  );
}

const areaClass = cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5");

/* ── Amending ────────────────────────────────────────────────────────────── */

/** The amendment of an active project's authorization: the next version,
 *  with the signatory's written permission as its document. `permit`:
 *  techniques to tick as permitted when it opens. */
export function AmendDialog({
  project,
  record,
  permit,
  open,
  onOpenChange,
}: {
  project: Project;
  record: Authorization;
  permit: Technique[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* Mounted while open, so each opening starts from the version in force. */}
      {open && <Amend project={project} record={record} permit={permit} onDone={() => onOpenChange(false)} />}
    </Dialog>
  );
}

function Amend({
  project: e,
  record,
  permit,
  onDone,
}: {
  project: Project;
  record: Authorization;
  permit: Technique[];
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const zone = e.timezone ?? record.timezone ?? "UTC";
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [form, setForm] = useState<AmendForm>(() => {
    const initial = amendFormOf(record);
    for (const name of permit) initial.techniques[name] = true;
    return initial;
  });
  const [start, setStart] = useState<Wall>(() => instantToWall(zone, record.window_start));
  const [end, setEnd] = useState<Wall>(() => instantToWall(zone, record.window_end));
  const set = (patch: Partial<AmendForm>) => setForm((f) => ({ ...f, ...patch }));
  const targets = useQuery(projectTargetsQuery(e.id));
  const fresh = outsideRecord(record, targets.data ?? []);
  const count = (targets.data ?? []).filter((t) => t.status !== "retired").length;

  const startAt = wallToInstant(zone, start);
  const endAt = wallToInstant(zone, end);
  const windowError =
    startAt === null || endAt === null
      ? "Give the window's dates and times"
      : endAt <= startAt
        ? "Must be after the window opens."
        : null;
  const hoursError = hoursProblem(form.hours);
  const rateError = rateProblem(form.rateCeiling);
  const terms = amendTerms(record, {
    ...form,
    windowStart: startAt === null ? null : new Date(startAt).toISOString(),
    windowEnd: endAt === null ? null : new Date(endAt).toISOString(),
  });
  const noteMissing = form.note.trim().length < 3;
  const ready = !!file && !noteMissing && !windowError && !hoursError && !rateError;
  const dirty = !!file || form.note.trim() !== "" || Object.keys(terms).length > 1;

  const save = useMutation({
    mutationFn: () => api.postFile<Authorization>(`/projects/${e.id}/authorization`, file!, { terms: JSON.stringify(terms) }),
    onSuccess: (made) => {
      invalidateProject(qc, e.id);
      // What a scan may do, and whether one still may run, follow the record.
      void qc.invalidateQueries({ queryKey: ["scans"] });
      onDone();
      toast(`Authorization amended: version ${made.version} is in force`, { tone: "success" });
    },
  });

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (ready) save.mutate();
  }

  const destructiveNew = !!form.techniques.destructive && !record.techniques.destructive;
  return (
    <DialogContent
      className="max-w-[560px]"
      title="Amend the authorization"
      description={`Version ${record.version + 1} replaces version ${record.version} from the moment it is recorded. Version ${record.version} is kept.`}
      dirty={dirty}
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button size="sm" variant="primary" type="submit" form="amend-form" disabled={!ready} loading={save.isPending}>
            Record version {record.version + 1}
          </Button>
        </>
      }
    >
      <form id="amend-form" onSubmit={onSubmit} className="space-y-4">
        <Field
          id="amend-note"
          label="What changes, and why"
          tip="A sentence for whoever reads the record later: what the signatory permitted, and what it replaces."
        >
          <textarea
            id="amend-note"
            rows={2}
            required
            maxLength={2000}
            className={areaClass}
            placeholder="Window extended by one week at the client's request"
            value={form.note}
            onChange={(ev) => set({ note: ev.target.value })}
          />
        </Field>

        <div className="space-y-1.5">
          <span className="text-sm font-medium text-fg">The written permission</span>
          <input
            ref={fileRef}
            type="file"
            accept=".pdf,.png,.jpg,.jpeg,.txt"
            className="hidden"
            aria-label="The signatory's written permission"
            onChange={(ev) => {
              const f = ev.target.files?.[0];
              if (f) setFile(f);
              ev.target.value = "";
            }}
          />
          {file ? (
            <div className="flex min-w-0 items-center gap-2 text-sm">
              <FileText className="size-3.5 shrink-0 text-fg-muted" aria-hidden />
              <span className="min-w-0 truncate text-fg" title={file.name}>
                {file.name}
              </span>
              <Button size="sm" variant="ghost" type="button" onClick={() => fileRef.current?.click()}>
                Change
              </Button>
            </div>
          ) : (
            <Button variant="secondary" size="sm" type="button" onClick={() => fileRef.current?.click()}>
              <Upload /> Upload the amended RoE or the signed letter
            </Button>
          )}
        </div>

        <fieldset className="space-y-3">
          <legend className="text-sm font-medium text-fg">Window</legend>
          <WindowEnd id="amend-start" label="Window opens" timeLabel="Opens at" wall={start} onChange={setStart} />
          <WindowEnd
            id="amend-end"
            label="Window closes"
            timeLabel="Closes at"
            wall={end}
            min={start.date}
            error={windowError}
            onChange={setEnd}
          />
        </fieldset>

        <fieldset className="space-y-1.5">
          <legend className="text-sm font-medium text-fg">The document permits</legend>
          <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
            {TECHNIQUES.map((t) => (
              <li key={t.name}>
                <label htmlFor={`amend-${t.name}`} className="flex cursor-pointer items-center gap-2.5 px-3 py-1.5 text-sm text-fg">
                  <Checkbox
                    id={`amend-${t.name}`}
                    checked={!!form.techniques[t.name]}
                    onCheckedChange={(on) => set({ techniques: { ...form.techniques, [t.name]: on === true } })}
                  />
                  {t.label}
                </label>
              </li>
            ))}
          </ul>
          {destructiveNew && (
            <p className="text-xs text-fg-muted">
              Destructive testing is not switched on by this: grant it under Destructive testing afterwards.
            </p>
          )}
        </fieldset>

        <p className="text-sm text-fg-muted">
          In scope: the project&apos;s {count === 1 ? "1 target" : `${count} targets`}
          {fresh.length > 0 && <span className="text-fg"> ({fresh.length} not in version {record.version})</span>}.
        </p>

        <Field
          id="amend-out"
          label="Out of scope"
          hint="One host, address or network a line. *.example.com covers every name under it."
          tip="Hosts the document says must not be touched. Nothing is sent to them, whichever target a request started from: a redirect or a link that leads there is not followed."
        >
          <textarea
            id="amend-out"
            rows={3}
            className={cn(areaClass, "font-mono text-xs")}
            placeholder={"payments.example.com\n10.20.0.0/16"}
            value={form.outOfScope}
            onChange={(ev) => set({ outOfScope: ev.target.value })}
          />
        </Field>

        <Field
          id="amend-sign-in"
          label="Sign-in hosts"
          hint="One host name a line, named exactly. Empty: logins sign in at their own target only."
          tip="Hosts beside the targets that a login may sign in at: a single sign-on service, or the address a token is renewed at. The scan's browser types a password there, so the document has to say so. A login that names a host not listed here cannot be saved, and a host taken out stops the targets whose logins still use it."
        >
          <textarea
            id="amend-sign-in"
            rows={2}
            className={cn(areaClass, "font-mono text-xs")}
            placeholder={"login.example.com"}
            value={form.signInHosts}
            onChange={(ev) => set({ signInHosts: ev.target.value })}
          />
        </Field>

        <HoursFields id="amend-hours" value={form.hours} onChange={(hours) => set({ hours })} />

        <details className="rounded-[var(--radius-md)] border border-border px-3 py-2">
          <summary className="cursor-pointer text-sm text-fg">Signatory and contacts</summary>
          <div className="mt-3 space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field id="amend-signer" label="Signed by">
                <Input id="amend-signer" maxLength={200} value={form.approverName} onChange={(ev) => set({ approverName: ev.target.value })} />
              </Field>
              <Field id="amend-signed-on" label="Signed on">
                <Input id="amend-signed-on" type="date" value={form.signedOn} onChange={(ev) => set({ signedOn: ev.target.value })} />
              </Field>
              <Field id="amend-title" label="Title">
                <Input id="amend-title" maxLength={200} value={form.approverTitle} onChange={(ev) => set({ approverTitle: ev.target.value })} />
              </Field>
              <Field id="amend-org" label="Organization">
                <Input
                  id="amend-org"
                  maxLength={200}
                  value={form.approverOrganization}
                  onChange={(ev) => set({ approverOrganization: ev.target.value })}
                />
              </Field>
            </div>
            <Field id="amend-contact" label="How to reach the signatory">
              <Input id="amend-contact" maxLength={200} value={form.approverContact} onChange={(ev) => set({ approverContact: ev.target.value })} />
            </Field>
            <Field
              id="amend-rate"
              label="Most requests a second"
              hint="Empty: no ceiling in the document"
              tip="The most requests a second the document allows against a target. No plan, engine or retest of the project goes above it, and a target's own ceiling can only be lower. Empty: no ceiling beyond each target's own and the installation's."
              error={rateError}
            >
              <Input
                id="amend-rate"
                inputMode="numeric"
                autoComplete="off"
                maxLength={4}
                className="w-28 font-mono tabular-nums"
                value={form.rateCeiling}
                onChange={(ev) => set({ rateCeiling: ev.target.value })}
              />
            </Field>
            <Field id="amend-emergency" label="Emergency contact" tip="Who the testers call when something breaks, at any hour of the window.">
              <Input
                id="amend-emergency"
                maxLength={400}
                value={form.emergencyContact}
                onChange={(ev) => set({ emergencyContact: ev.target.value })}
              />
            </Field>
            <Field id="amend-data" label="Data handling" tip="What the document says about data met during the test: what may be kept, for how long, and how it is destroyed.">
              <textarea
                id="amend-data"
                rows={2}
                maxLength={5000}
                className={areaClass}
                value={form.dataHandling}
                onChange={(ev) => set({ dataHandling: ev.target.value })}
              />
            </Field>
          </div>
        </details>

        {save.isError && (
          <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            {(save.error as ApiError).message}
          </p>
        )}
      </form>
    </DialogContent>
  );
}
