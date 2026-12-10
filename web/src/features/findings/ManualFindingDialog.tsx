import * as SelectPrimitive from "@radix-ui/react-select";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState, type ReactNode } from "react";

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
  const setOpen = (o: boolean) => {
    setOwnOpen(o);
    onOpenChange?.(o);
    if (!o) setForm(blank);
  };

  const targets = useQuery({
    queryKey: ["targets"],
    queryFn: () => api.get<TargetRow[]>("/targets"),
    enabled: open && !fixedTarget,
  });
  const groups = targetGroups(targets.data ?? []);

  const create = useMutation({
    mutationFn: () => {
      const { target_id, ...rest } = form;
      return api.post<Finding>(`/targets/${target_id}/findings`, { ...rest, cvss4_vector: rest.cvss4_vector.trim() });
    },
    onSuccess: (finding) => {
      void qc.invalidateQueries({ queryKey: ["findings"] });
      void qc.invalidateQueries({ queryKey: ["target-findings"] });
      void qc.invalidateQueries({ queryKey: ["target", form.target_id, "findings"] });
      setOpen(false);
      onCreated?.(finding);
      toast("Finding recorded", { tone: "success", description: "Entered by hand: triage it like any other." });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });

  const set = (k: keyof typeof form, v: string) => setForm((f) => ({ ...f, [k]: v }));
  const valid = form.target_id && form.title.trim();
  // Text typed here that closing would throw away (a choice of target or
  // severity is not work to lose).
  const TEXT = ["title", "description", "evidence", "endpoint", "param", "cwe", "cve", "cvss4_vector"] as const;
  const dirty = TEXT.some((k) => form[k].trim() !== (blank[k] ?? "").trim());
  const vector = form.cvss4_vector.trim();

  // Recording a finding is findings:write; readers and triagers would only get a 403.
  if (!can("findings:write")) return null;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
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
        description="Record a finding from hands-on testing the scanner can't do."
        dirty={dirty && !create.isPending}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={!valid} loading={create.isPending} onClick={() => create.mutate()}>
              Add finding
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {!fixedTarget && (
            <Field id="mf-target" label="Target" hint={targets.isSuccess && groups.length === 0 ? "No open project has a target. Add one on its project first." : undefined}>
              <Select value={form.target_id} onValueChange={(v) => set("target_id", v)}>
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
          <Field id="mf-title" label="Title">
            <Input id="mf-title" placeholder="e.g. IDOR on invoice export" value={form.title} onChange={(e) => set("title", e.target.value)} />
          </Field>
          <Field id="mf-desc" label="Description">
            <TextArea
              id="mf-desc"
              maxLength={5000}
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
            aside={optional}
            tip="A vector you give is your rating: the finding's severity comes from its score. Without one, the severity you choose stands and a vector is proposed from it."
          >
            <Input
              id="mf-vector"
              className="font-mono"
              placeholder="CVSS:4.0/AV:…"
              maxLength={120}
              value={form.cvss4_vector}
              onChange={(e) => set("cvss4_vector", e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="mf-cwe" label="CWE" aside={optional}>
              <Input id="mf-cwe" className="font-mono" placeholder="CWE-639" value={form.cwe} onChange={(e) => set("cwe", e.target.value)} />
            </Field>
            <Field id="mf-cve" label="CVE" aside={optional}>
              <Input id="mf-cve" className="font-mono" placeholder="CVE-2021-41773" value={form.cve} onChange={(e) => set("cve", e.target.value)} />
            </Field>
          </div>
          <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,1fr)] gap-3">
            <Field id="mf-endpoint" label="Endpoint" aside={optional}>
              <Input id="mf-endpoint" className="font-mono" placeholder="/api/invoices/export" value={form.endpoint} onChange={(e) => set("endpoint", e.target.value)} />
            </Field>
            <Field id="mf-param" label="Parameter" aside={optional}>
              <Input id="mf-param" className="font-mono" maxLength={200} value={form.param} onChange={(e) => set("param", e.target.value)} />
            </Field>
          </div>
          <Field id="mf-evidence" label="Evidence" aside={optional}>
            <TextArea
              id="mf-evidence"
              rows={4}
              maxLength={5000}
              className="font-mono text-xs"
              placeholder="What was sent, and what came back"
              value={form.evidence}
              onChange={(e) => set("evidence", e.target.value)}
            />
          </Field>
          {create.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(create.error as ApiError).message}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
