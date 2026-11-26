import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  InfoTip,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { calendarDate } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import type { FalsePositiveRuleResult } from "@/lib/types_platform";
import { monthsAhead } from "./dates";
import { Choice, TextArea } from "./fields";
import { invalidateFindings } from "./useFindingActions";

/** How far marking a finding false positive reaches: this finding alone, or a
 *  rule for the same check on its target or across its project. */
export type Reach = "finding" | "target" | "project";

type Expiry = "never" | "3m" | "6m" | "1y" | "date";
const EXPIRY: { value: Expiry; label: string; months?: number }[] = [
  { value: "never", label: "Never" },
  { value: "3m", label: "In 3 months", months: 3 },
  { value: "6m", label: "In 6 months", months: 6 },
  { value: "1y", label: "In a year", months: 12 },
  { value: "date", label: "On a date…" },
];

/** The finding is not a real issue: say why (required), how far that
 *  reaches, and for a rule, until when. "Only this finding" marks it (PATCH,
 *  the reason its note); the others also make a false-positive rule that marks
 *  the matching findings, now and as scans find them. A rule across the
 *  project is a Lead's or an Admin's call. With `remember`, the finding is a
 *  false positive already and only the rule is made. */
export function FalsePositiveDialog({
  finding: f,
  reason: initialReason = "",
  remember = false,
  onClose,
  onDone,
}: {
  finding: Finding;
  /** What the person already wrote (the Triage area's note). */
  reason?: string;
  remember?: boolean;
  onClose: () => void;
  /** Hears once it is saved, after the dialog closed. */
  onDone?: () => void;
}) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const wide = can("projects:manage");
  const [reason, setReason] = useState(initialReason);
  const [reach, setReach] = useState<Reach>(remember ? "target" : "finding");
  const [expiry, setExpiry] = useState<Expiry>("never");
  const [date, setDate] = useState("");
  const target = f.target_label || f.target_hostname || "this target";
  const rule = reach !== "finding";
  const expiresOn = !rule || expiry === "never" ? null : expiry === "date" ? date || null : monthsAhead(EXPIRY.find((e) => e.value === expiry)!.months!);
  const ready = reason.trim().length >= 3 && (!rule || expiry !== "date" || !!date);

  const save = useMutation({
    mutationFn: async (): Promise<number | null> => {
      if (!rule) {
        await api.patch<Finding>(`/findings/${f.id}`, { status: "false_positive", triage_note: reason.trim() });
        return null;
      }
      const r = await api.post<FalsePositiveRuleResult>(`/findings/${f.id}/false-positive-rule`, {
        reason: reason.trim(),
        scope: reach,
        expires_on: expiresOn,
      });
      return r.also_marked;
    },
    onSuccess: (others) => {
      invalidateFindings(qc, f.id);
      void qc.invalidateQueries({ queryKey: ["suppression-rules"] });
      const where = reach === "project" ? "in this project" : `on ${target}`;
      toast(remember ? "Rule made" : "Marked false positive", {
        tone: "success",
        description:
          others === null
            ? undefined
            : `${others > 0 ? `${others.toLocaleString()} other open finding${others === 1 ? "" : "s"} ${where} marked too. ` : ""}New ones ${where} will be as scans find them.`,
      });
      onClose();
      onDone?.();
    },
    onError: (e) => toast("Not saved", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        style={{ maxWidth: "30rem" }}
        title={remember ? "Apply to matching findings" : "Mark false positive"}
        description={f.title}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={!ready} loading={save.isPending} onClick={() => save.mutate()}>
              {remember ? "Apply to matching findings" : "Mark false positive"}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field id="fp-reason" label="Why is it not a real issue?" hint="Required">
            <TextArea
              id="fp-reason"
              maxLength={2000}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
          <fieldset className="space-y-1">
            <legend className="mb-1 flex items-center gap-1 text-xs font-medium text-fg-muted">
              {remember ? "Matching findings" : "Also apply to matching findings"}
              <InfoTip label="About matching findings">
                <p>
                  A rule matches findings of the same check, CWE, parameter and title. It marks the open ones now and
                  new ones as scans find them, each with its own audit entry.
                </p>
                <p>High and Critical findings are never marked by a rule: they stay open, with a note.</p>
              </InfoTip>
            </legend>
            {!remember && (
              <Choice name="fp-reach" checked={reach === "finding"} onSelect={() => setReach("finding")}>
                Only this finding
              </Choice>
            )}
            <Choice name="fp-reach" checked={reach === "target"} onSelect={() => setReach("target")}>
              This check on {target}, and new ones as scans find them
            </Choice>
            <Choice
              name="fp-reach"
              checked={reach === "project"}
              disabled={!wide}
              onSelect={() => setReach("project")}
              aside="Lead or Admin"
            >
              This check across the project, and new ones as scans find them
            </Choice>
          </fieldset>
          {rule && (
            <div className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)] items-end gap-2">
              <Field id="fp-expires" label="Expires" tip="When the rule expires, the findings it marked are open again.">
                <Select value={expiry} onValueChange={(v) => setExpiry(v as Expiry)}>
                  <SelectTrigger id="fp-expires">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {EXPIRY.map((e) => (
                      <SelectItem key={e.value} value={e.value}>
                        {e.value === "never" || e.value === "date" || !e.months
                          ? e.label
                          : `${e.label} · ${calendarDate(monthsAhead(e.months))}`}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              {expiry === "date" && (
                <Input
                  type="date"
                  aria-label="Expiry date"
                  min={monthsAhead(0)}
                  value={date}
                  onChange={(e) => setDate(e.target.value)}
                />
              )}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
