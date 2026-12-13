import * as SelectPrimitive from "@radix-ui/react-select";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  Field,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { displayAddress } from "@/lib/format";
import { SEVERITY_ORDER } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Confidence, Finding, Severity } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { TextArea } from "./fields";

const EMPTY = {
  target_id: "",
  title: "",
  description: "",
  severity: "medium" as Severity,
  confidence: "medium" as Confidence,
  cwe: "",
  cve: "",
  owasp_category: "",
  endpoint: "",
  param: "",
  evidence: "",
  cvss4_vector: "",
  // The testing-guide case it belongs to ("WSTG-INPV-05"): given by a page
  // that records a finding from a case; edited afterwards on the finding.
  test_case_id: "",
};

// Match ManualFindingIn. Native maxLength silently clips pasted notes and
// counts a non-BMP character twice. Keep the input intact until corrected.
const LIMITS = {
  title: 300,
  description: 5000,
  evidence: 5000,
  cwe: 32,
  cve: 200,
  endpoint: 2048,
  param: 200,
  cvss4_vector: 120,
};
const TEXT = Object.keys(LIMITS) as (keyof typeof LIMITS)[];

function validate(form: typeof EMPTY) {
  const errors: Partial<Record<keyof typeof LIMITS, string>> = {};
  for (const key of TEXT) {
    const length = [...form[key]].length;
    if (length > LIMITS[key]) errors[key] = `Shorten this to ${LIMITS[key]} characters. You entered ${length}.`;
  }
  if (form.title && !form.title.trim()) errors.title = "Enter a title with more than spaces.";
  // The API extracts valid identifiers and skips the rest. Catch partial
  // lists here so a mistyped entry cannot disappear on save.
  if (form.cve.trim() && !errors.cve) {
    const ids = form.cve.trim().toUpperCase().split(/[,\s]+/);
    if (ids.some((id) => !/^CVE-\d{4}-\d{4,}$/.test(id))) {
      errors.cve = "Use IDs like CVE-2024-1234, separated by commas or spaces.";
    } else if ([...new Set(ids)].join(", ").length > LIMITS.cve) {
      errors.cve = "The list exceeds 200 characters after formatting. Include fewer IDs.";
    }
  }
  return errors;
}

/** The targets a finding can be recorded on, by project: a closed project's
 *  are left out (its assessment is over), each target by its name. */
function targetGroups(targets: TargetRow[]): { project: string; targets: TargetRow[] }[] {
  const groups = new Map<string, TargetRow[]>();
  for (const t of targets) {
    if (t.project_status === "closed") continue;
    groups.set(t.project_name, [...(groups.get(t.project_name) ?? []), t]);
  }
  const name = (t: TargetRow) => (t.label || t.hostname).toLowerCase();
  return [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([project, list]) => ({ project, targets: [...list].sort((a, b) => name(a).localeCompare(name(b))) }));
}

const optional = <span className="text-xs text-fg-subtle">Optional</span>;

/** `preset` starts the form with some fields filled in (a target, the test
 *  case it came from); with a preset target the form does not ask for one.
 *  `trigger` stands in for the "New finding" button, and `onCreated` hears
 *  about the finding once it is stored. With `open` and `onOpenChange` the
 *  caller opens and closes it (a page that opens it from its address). */
export function ManualFindingDialog({
  preset,
  trigger,
  onCreated,
  open: openProp,
  onOpenChange,
}: {
  preset?: Partial<typeof EMPTY>;
  trigger?: ReactNode;
  onCreated?: (finding: Finding) => void;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
} = {}) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [ownOpen, setOwnOpen] = useState(false);
  const open = openProp ?? ownOpen;
  const blank = { ...EMPTY, ...preset };
  const [form, setForm] = useState(blank);
  const fixedTarget = !!preset?.target_id;
  const saveError = useRef<HTMLParagraphElement>(null);

  const targets = useQuery({
    queryKey: ["targets"],
    queryFn: () => api.get<TargetRow[]>("/targets"),
    enabled: open && !fixedTarget,
  });
  const groups = targetGroups(targets.data ?? []);

  const create = useMutation({
    mutationFn: () => {
      const { target_id, ...rest } = form;
      return api.post<Finding>(`/targets/${target_id}/findings`, {
        ...rest,
        title: rest.title.trim(),
        cvss4_vector: rest.cvss4_vector.trim(),
      });
    },
    onSuccess: (finding) => {
      void qc.invalidateQueries({ queryKey: ["findings"] });
      void qc.invalidateQueries({ queryKey: ["target-findings"] });
      void qc.invalidateQueries({ queryKey: ["target", form.target_id, "findings"] });
      close();
      onCreated?.(finding);
      toast("Finding recorded", { tone: "success", description: "Entered by hand: triage it like any other." });
    },
  });

  function close() {
    setOwnOpen(false);
    onOpenChange?.(false);
    setForm(blank);
    create.reset();
  }
  const set = (k: keyof typeof form, v: string) => {
    if (create.isError) create.reset();
    setForm((f) => ({ ...f, [k]: v }));
  };
  const errors = validate(form);
  const dirty = TEXT.some((k) => form[k] !== blank[k]);
  useEffect(() => {
    if (create.isError) saveError.current?.focus();
  }, [create.isError]);
  // Warn on reload or tab close. Keep the draft in memory only.
  useEffect(() => {
    if (!open || (!dirty && !create.isPending)) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [open, dirty, create.isPending]);
  const vector = form.cvss4_vector.trim();
  const missingTarget = !fixedTarget && !groups.some((g) => g.targets.some((t) => t.id === form.target_id));
  const unavailable = !fixedTarget && targets.isError;
  const targetError = unavailable
    ? "Couldn’t load targets. Your entries are still here."
    : missingTarget && form.target_id && groups.length
      ? "This target is no longer available. Choose another."
      : undefined;
  let blocker = "";
  if (unavailable) blocker = "Retry loading targets.";
  else if (missingTarget && targets.isPending) blocker = "Loading targets…";
  else if (missingTarget && !groups.length) blocker = "No target available.";
  else if (missingTarget) blocker = "Select a target.";
  else if (!form.title.trim()) blocker = "Enter a title.";
  else if (Object.keys(errors).length) blocker = "Correct the highlighted fields.";

  // Recording a finding is findings:write; readers and triagers would only get a 403.
  if (!can("findings:write")) return null;

  return (
    <Dialog open={open} onOpenChange={(next) => {
      if (create.isPending) return;
      if (!next) return close();
      setOwnOpen(true);
      onOpenChange?.(true);
    }}>
      <DialogTrigger asChild>
        {trigger ?? (
          <Button size="sm" variant="secondary">
            <Plus /> New finding
          </Button>
        )}
      </DialogTrigger>
      <DialogContent
        style={{ maxWidth: "36rem" }}
        title="New finding"
        description={fixedTarget ? "Enter a title to record your observation." : "Select a target and enter a title to record your observation."}
        dirty={dirty && !create.isPending}
        footer={
          <>
            <span id="mf-status" role="status" className="mr-auto min-w-0 text-xs text-fg-muted [overflow-wrap:anywhere]">
              {create.isPending ? "Saving…" : blocker}
            </span>
            <DialogClose asChild>
              <Button size="sm" disabled={create.isPending}>{dirty ? "Discard" : "Cancel"}</Button>
            </DialogClose>
            <Button size="sm" variant="primary" aria-describedby="mf-status" disabled={!!blocker} loading={create.isPending} onClick={() => create.mutate()}>
              Add finding
            </Button>
          </>
        }
      >
        <fieldset disabled={create.isPending} className="min-w-0 space-y-3">
          {!fixedTarget && (
            <Field
              id="mf-target"
              label="Target"
              hint={targets.isSuccess && groups.length === 0 ? "No open project has a target. Add one on its project first." : undefined}
              error={targetError}
              aside={unavailable && <Button size="sm" onClick={() => void targets.refetch()}>Retry loading targets</Button>}
            >
              <Select required disabled={!groups.length || unavailable} value={missingTarget ? "" : form.target_id} onValueChange={(v) => set("target_id", v)}>
                <SelectTrigger id="mf-target">
                  <SelectValue placeholder={targets.isPending ? "Loading targets…" : "Select a target"} />
                </SelectTrigger>
                <SelectContent>
                  {groups.map((g, i) => (
                    <SelectPrimitive.Group key={g.project}>
                      {i > 0 && <SelectSeparator />}
                      <SelectPrimitive.Label className="px-2 pt-1.5 pb-1 text-2xs font-medium tracking-wide text-fg-subtle uppercase">
                        {g.project}
                      </SelectPrimitive.Label>
                      {g.targets.map((t) => (
                        <SelectItem key={t.id} value={t.id} hint={t.label ? displayAddress(t.base_url) : undefined}>
                          {t.label || t.hostname}
                        </SelectItem>
                      ))}
                    </SelectPrimitive.Group>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          <Field id="mf-title" label="Title" error={errors.title}>
            <Input id="mf-title" required placeholder="Summarize what you observed" value={form.title} onChange={(e) => set("title", e.target.value)} />
          </Field>
          <Field id="mf-desc" label="Description" aside={optional} error={errors.description}>
            <TextArea
              id="mf-desc"
              placeholder="What's wrong and how you confirmed it"
              value={form.description}
              onChange={(e) => set("description", e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="mf-sev" label="Severity" hint={vector ? "Set by the CVSS vector" : undefined}>
              <Select value={form.severity} disabled={!!vector} onValueChange={(v) => set("severity", v)}>
                <SelectTrigger id="mf-sev"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {SEVERITY_ORDER.map((s) => (
                    <SelectItem key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field id="mf-conf" label="Confidence">
              <Select value={form.confidence} onValueChange={(v) => set("confidence", v)}>
                <SelectTrigger id="mf-conf"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {(["high", "medium", "low"] as Confidence[]).map((c) => (
                    <SelectItem key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          </div>
          <Field
            id="mf-vector"
            label="CVSS 4.0 vector"
            error={errors.cvss4_vector}
            aside={optional}
            tip="A vector you give is your rating: the finding's severity comes from its score. Without one, the severity you choose stands and a vector is proposed from it."
          >
            <Input
              id="mf-vector"
              className="font-mono"
              placeholder="CVSS:4.0/AV:…"
              value={form.cvss4_vector}
              onChange={(e) => set("cvss4_vector", e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="mf-cwe" label="CWE" aside={optional} error={errors.cwe}>
              <Input id="mf-cwe" className="font-mono" placeholder="CWE-639" value={form.cwe} onChange={(e) => set("cwe", e.target.value)} />
            </Field>
            <Field id="mf-cve" label="CVE" aside={optional} error={errors.cve}>
              <Input id="mf-cve" className="font-mono" placeholder="CVE-2021-41773" value={form.cve} onChange={(e) => set("cve", e.target.value)} />
            </Field>
          </div>
          <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,1fr)] gap-3">
            <Field id="mf-endpoint" label="Endpoint" aside={optional} error={errors.endpoint}>
              <Input id="mf-endpoint" className="font-mono" placeholder="/api/invoices/export" value={form.endpoint} onChange={(e) => set("endpoint", e.target.value)} />
            </Field>
            <Field id="mf-param" label="Parameter" aside={optional} error={errors.param}>
              <Input id="mf-param" className="font-mono" value={form.param} onChange={(e) => set("param", e.target.value)} />
            </Field>
          </div>
          <Field id="mf-evidence" label="Evidence" aside={optional} error={errors.evidence} hint="Remove credentials and personal data before saving.">
            <TextArea
              id="mf-evidence"
              rows={4}
              className="font-mono text-xs"
              placeholder="Relevant details from your observation"
              value={form.evidence}
              onChange={(e) => set("evidence", e.target.value)}
            />
          </Field>
          {create.isError && (
            <p ref={saveError} role="alert" tabIndex={-1} className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(create.error as ApiError).message} Your entries are still here.
            </p>
          )}
        </fieldset>
      </DialogContent>
    </Dialog>
  );
}
