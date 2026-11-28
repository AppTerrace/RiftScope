/* Change a finding's text, and remove a finding a person wrote. */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { api, type ApiError } from "@/lib/api";
import { SEVERITY_ORDER } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Finding, Severity } from "@/lib/types";
import { TextArea } from "./fields";
import { invalidateFindings } from "./useFindingActions";
import { changedText, shownTitle, textOf, type FindingText } from "./work";

const optional = <span className="text-xs text-fg-subtle">Optional</span>;

/** Edit a finding's text (PATCH /findings/{id}/text). A finding a person
 *  entered shows everything they wrote; an engine's shows only what a person
 *  adds, and a title of their own. Only what changed is sent. */
export function EditFindingDialog({ finding: f, onClose }: { finding: Finding; onClose: () => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState<FindingText>(() => textOf(f));
  const can = (field: string) => (f.editable_fields ?? []).includes(field);
  const own = can("title");
  const set = (k: keyof FindingText, v: string) => setForm((s) => ({ ...s, [k]: v }));
  const body = changedText(f, form);
  const changed = Object.keys(body).length > 0;

  const save = useMutation({
    mutationFn: () => api.patch<Finding>(`/findings/${f.id}/text`, body),
    onSuccess: () => {
      invalidateFindings(qc, f.id);
      toast("Finding saved", { tone: "success" });
      onClose();
    },
  });

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        style={{ maxWidth: "40rem" }}
        title="Edit finding"
        description={own ? "Every change is kept in its history." : "What the engine observed stays as it is."}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={!changed || (own && !form.title.trim())}
              loading={save.isPending}
              onClick={() => save.mutate()}
            >
              Save
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {own ? (
            <Field id="ef-title" label="Title">
              <Input id="ef-title" maxLength={300} value={form.title} onChange={(e) => set("title", e.target.value)} />
            </Field>
          ) : (
            <Field
              id="ef-title-override"
              label="Your title"
              aside={optional}
              hint={`Engine's title: ${f.title}`}
              tip="Shown in place of the engine's title in lists and reports. The engine's own title stays on the finding and in the report beside it."
            >
              <Input
                id="ef-title-override"
                maxLength={300}
                value={form.title_override}
                onChange={(e) => set("title_override", e.target.value)}
              />
            </Field>
          )}
          {own && (
            <>
              <Field id="ef-desc" label="Description">
                <TextArea
                  id="ef-desc"
                  maxLength={5000}
                  value={form.description}
                  onChange={(e) => set("description", e.target.value)}
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field
                  id="ef-sev"
                  label="Severity"
                  hint={f.severity_confirmed ? "Set by the confirmed CVSS 4.0 rating" : undefined}
                >
                  <Select
                    value={form.severity}
                    disabled={f.severity_confirmed}
                    onValueChange={(v) => set("severity", v as Severity)}
                  >
                    <SelectTrigger id="ef-sev">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {SEVERITY_ORDER.map((s) => (
                        <SelectItem key={s} value={s}>
                          {s.charAt(0).toUpperCase() + s.slice(1)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                <Field id="ef-owasp" label="OWASP category" aside={optional}>
                  <Input
                    id="ef-owasp"
                    className="font-mono"
                    maxLength={32}
                    placeholder="A01"
                    value={form.owasp_category}
                    onChange={(e) => set("owasp_category", e.target.value)}
                  />
                </Field>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <Field id="ef-cwe" label="CWE" aside={optional}>
                  <Input
                    id="ef-cwe"
                    className="font-mono"
                    maxLength={32}
                    placeholder="CWE-639"
                    value={form.cwe}
                    onChange={(e) => set("cwe", e.target.value)}
                  />
                </Field>
                <Field id="ef-cve" label="CVE" aside={optional}>
                  <Input
                    id="ef-cve"
                    className="font-mono"
                    maxLength={200}
                    placeholder="CVE-2021-41773"
                    value={form.cve}
                    onChange={(e) => set("cve", e.target.value)}
                  />
                </Field>
              </div>
              <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,1fr)] gap-3">
                <Field id="ef-endpoint" label="Endpoint" aside={optional}>
                  <Input
                    id="ef-endpoint"
                    className="font-mono"
                    maxLength={2048}
                    value={form.endpoint}
                    onChange={(e) => set("endpoint", e.target.value)}
                  />
                </Field>
                <Field id="ef-param" label="Parameter" aside={optional}>
                  <Input
                    id="ef-param"
                    className="font-mono"
                    maxLength={200}
                    value={form.param}
                    onChange={(e) => set("param", e.target.value)}
                  />
                </Field>
              </div>
              <Field
                id="ef-evidence"
                label="Evidence"
                aside={optional}
                tip="Secrets are masked when it is saved: a session, a token, a password."
              >
                <TextArea
                  id="ef-evidence"
                  rows={4}
                  maxLength={5000}
                  className="font-mono text-xs"
                  value={form.evidence}
                  onChange={(e) => set("evidence", e.target.value)}
                />
              </Field>
            </>
          )}
          <Field
            id="ef-steps"
            label="Steps to reproduce"
            aside={optional}
            tip="Secrets are masked when it is saved: a session, a token, a password."
          >
            <TextArea
              id="ef-steps"
              rows={4}
              maxLength={10000}
              value={form.steps_to_reproduce}
              onChange={(e) => set("steps_to_reproduce", e.target.value)}
            />
          </Field>
          <Field id="ef-impact" label="Impact" aside={optional}>
            <TextArea id="ef-impact" maxLength={5000} value={form.impact} onChange={(e) => set("impact", e.target.value)} />
          </Field>
          <Field
            id="ef-fix"
            label="Remediation"
            aside={optional}
            tip="Where set, reports print it in place of the generated fix advice and say a tester wrote it."
          >
            <TextArea
              id="ef-fix"
              maxLength={5000}
              value={form.tester_remediation}
              onChange={(e) => set("tester_remediation", e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,1fr)] gap-3">
            <Field id="ef-refs" label="References" aside={optional} hint="One a line · Title | https://…">
              <TextArea
                id="ef-refs"
                rows={2}
                className="font-mono text-xs"
                value={form.references}
                onChange={(e) => set("references", e.target.value)}
              />
            </Field>
            <Field
              id="ef-case"
              label="Testing-guide case"
              aside={optional}
              tip="The case of the coverage matrix this finding belongs to: an id of the OWASP testing guide or the API Security Top 10. The matrix then counts the finding for that case."
            >
              <Input
                id="ef-case"
                className="font-mono"
                maxLength={32}
                placeholder="WSTG-INPV-05"
                value={form.test_case_id}
                onChange={(e) => set("test_case_id", e.target.value)}
              />
            </Field>
          </div>
          {save.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(save.error as ApiError).message}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Remove a finding a person wrote, with the reason on record
 *  (DELETE /findings/{id}). Then back to the list. */
export function RemoveFindingDialog({ finding: f, onClose }: { finding: Finding; onClose: () => void }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [reason, setReason] = useState("");
  const remove = useMutation({
    mutationFn: () => api.del<void>(`/findings/${f.id}`, { reason: reason.trim() }),
    onSuccess: () => {
      toast("Finding removed", { tone: "success", description: shownTitle(f) });
      onClose();
      navigate("/findings", { replace: true });
      // The finding itself is gone: only the lists and counts are read again.
      qc.removeQueries({ queryKey: ["finding", f.id] });
      void qc.invalidateQueries({ queryKey: ["findings"] });
      void qc.invalidateQueries({ queryKey: ["target"] });
      void qc.invalidateQueries({ queryKey: ["project-targets"] });
    },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title="Remove this finding?"
        description={shownTitle(f)}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="danger"
              disabled={!reason.trim()}
              loading={remove.isPending}
              onClick={() => remove.mutate()}
            >
              Remove finding
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-sm text-fg">
            It leaves the lists and the reports, with its attachments. This cannot be undone.
          </p>
          <Field id="remove-reason" label="Why is it removed?" hint="Required · kept in the audit log with your name">
            <TextArea
              id="remove-reason"
              maxLength={2000}
              placeholder="Entered twice…"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
          {remove.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(remove.error as ApiError).message}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
