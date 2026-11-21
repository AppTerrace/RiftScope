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
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { SEVERITY_ORDER } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Confidence, Finding, Severity } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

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
  evidence: "",
};

/** `preset` starts the form with some fields filled in (a target, the test
 *  case it came from); with a preset target the form does not ask for one.
 *  `trigger` stands in for the "New finding" button, and `onCreated` hears
 *  about the finding once it is stored. */
export function ManualFindingDialog({
  preset,
  trigger,
  onCreated,
}: {
  preset?: Partial<typeof EMPTY>;
  trigger?: ReactNode;
  onCreated?: (finding: Finding) => void;
} = {}) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const blank = { ...EMPTY, ...preset };
  const [form, setForm] = useState(blank);
  const fixedTarget = !!preset?.target_id;

  const targets = useQuery({
    queryKey: ["targets"],
    queryFn: () => api.get<TargetRow[]>("/targets"),
    enabled: open && !fixedTarget,
  });

  const create = useMutation({
    mutationFn: () => {
      const { target_id, ...rest } = form;
      return api.post<Finding>(`/targets/${target_id}/findings`, rest);
    },
    onSuccess: (finding) => {
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["target-findings"] });
      qc.invalidateQueries({ queryKey: ["target", form.target_id, "findings"] });
      setOpen(false);
      setForm(blank);
      onCreated?.(finding);
      toast("Finding recorded", { tone: "success", description: "Manually entered — triage it like any other." });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });

  const set = (k: keyof typeof form, v: string) => setForm((f) => ({ ...f, [k]: v }));
  const valid = form.target_id && form.title.trim();

  // Recording a finding is findings:write; readers and triagers would only get a 403.
  if (!can("findings:write")) return null;

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) setForm(blank); }}>
      <DialogTrigger asChild>
        {trigger ?? <Button size="sm" variant="secondary"><Plus /> New finding</Button>}
      </DialogTrigger>
      <DialogContent
        style={{ maxWidth: "34rem" }}
        title="New finding"
        description="Record a finding from hands-on testing the scanner can't do."
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            <Button size="sm" variant="primary" disabled={!valid} loading={create.isPending} onClick={() => create.mutate()}>
              Add finding
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {!fixedTarget && (
            <Field id="mf-target" label="Target">
              <Select value={form.target_id} onValueChange={(v) => set("target_id", v)}>
                <SelectTrigger id="mf-target"><SelectValue placeholder="Select a target" /></SelectTrigger>
                <SelectContent>
                  {(targets.data ?? []).map((t) => (
                    <SelectItem key={t.id} value={t.id}>{t.hostname} · {t.project_name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          <Field id="mf-title" label="Title">
            <Input id="mf-title" placeholder="e.g. IDOR on invoice export" value={form.title} onChange={(e) => set("title", e.target.value)} />
          </Field>
          <Field id="mf-desc" label="Description">
            <Input id="mf-desc" placeholder="What's wrong and how you confirmed it" value={form.description} onChange={(e) => set("description", e.target.value)} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="mf-sev" label="Severity">
              <Select value={form.severity} onValueChange={(v) => set("severity", v)}>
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
          <div className="grid grid-cols-2 gap-3">
            <Field id="mf-cwe" label="CWE" aside={<span className="text-xs text-fg-subtle">Optional</span>}>
              <Input id="mf-cwe" className="font-mono" placeholder="CWE-639" value={form.cwe} onChange={(e) => set("cwe", e.target.value)} />
            </Field>
            <Field id="mf-cve" label="CVE" aside={<span className="text-xs text-fg-subtle">Optional</span>}>
              <Input id="mf-cve" className="font-mono" placeholder="CVE-2021-41773" value={form.cve} onChange={(e) => set("cve", e.target.value)} />
            </Field>
          </div>
          <Field id="mf-endpoint" label="Endpoint" aside={<span className="text-xs text-fg-subtle">Optional</span>}>
            <Input id="mf-endpoint" className="font-mono" placeholder="/api/invoices/export" value={form.endpoint} onChange={(e) => set("endpoint", e.target.value)} />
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
