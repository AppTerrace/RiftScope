import { useMutation, useQueryClient } from "@tanstack/react-query";
import { BrainCircuit } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, Checkbox, InfoTip, Input, Label, Segmented } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import type { FalsePositiveRuleResult, SuppressionScope } from "@/lib/types_platform";

/** How far a rule reaches, narrowest first: the narrowest is what is offered. */
const SCOPES: { value: SuppressionScope; label: string; where: string }[] = [
  { value: "target", label: "This target", where: "on this target" },
  { value: "project", label: "This project", where: "on any target of this project" },
  { value: "organization", label: "Whole organization", where: "on any of the organization's targets" },
];

/** False-positive memory, on a finding.
 *
 *  - A finding a rule marked says so, and links to the rules.
 *  - A triager rejecting a finding can tick "also apply to matching findings",
 *    say how far (this target unless they choose more) and give the reason;
 *    that creates the rule. */
export function FalsePositiveMemory({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [remember, setRemember] = useState(false);
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const [scope, setScope] = useState<SuppressionScope>("target");
  const where = SCOPES.find((s) => s.value === scope)?.where ?? "";

  const create = useMutation({
    mutationFn: () =>
      api.post<FalsePositiveRuleResult>(`/findings/${f.id}/false-positive-rule`, {
        reason: reason.trim(),
        expires_on: expires || null,
        scope,
      }),
    onSuccess: (r) => {
      for (const key of ["finding", "findings", "target", "project-targets", "suppression-rules"]) {
        void qc.invalidateQueries({ queryKey: [key] });
      }
      setRemember(false);
      toast("Marked false positive and remembered", {
        tone: "success",
        description:
          r.also_marked > 0
            ? `${r.also_marked} other open finding${r.also_marked === 1 ? "" : "s"} ${where} marked too. New ones will be as scans find them.`
            : `Matching findings ${where} will be marked as scans find them.`,
      });
    },
    onError: (e) => toast("Not saved", { tone: "error", description: (e as ApiError).message }),
  });

  const suppressed = f.status === "false_positive" && !!f.suppressed_by_rule_id;
  const canOffer =
    can("findings:triage") && (f.allowed_transitions.includes("false_positive") || (f.status === "false_positive" && !suppressed));
  if (!suppressed && !canOffer) return null;

  return (
    <div className="rounded-[var(--radius-md)] border border-border p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="label-mono flex items-center gap-1.5">
          <BrainCircuit className="size-3.5" aria-hidden />
          False-positive memory
        </div>
        {suppressed && (
          <Badge tone="outline" mono>
            suppressed by rule
          </Badge>
        )}
      </div>

      {suppressed ? (
        <p className="mt-2 text-xs text-fg-muted">
          A false-positive rule marked this finding — nobody triaged it by hand. {f.triage_note}{" "}
          {can("findings:triage") && (
            <Link to="/suppressions" className="text-fg underline underline-offset-2">
              View rules
            </Link>
          )}
        </p>
      ) : (
        <>
          <div className="mt-2 flex items-start gap-2.5">
            <Checkbox
              id="fp-remember"
              checked={remember}
              onCheckedChange={(v) => setRemember(v === true)}
              className="mt-0.5"
            />
            <div className="flex items-center gap-1.5">
              <Label htmlFor="fp-remember" className="text-sm text-fg">
                Also apply to matching findings
              </Label>
              <InfoTip label="About Also apply to matching findings">
                Same check, CWE, parameter and title, {where}: the open ones now, and new ones as scans find them.
                High and Critical findings are never marked by a rule; they stay open with a note.
              </InfoTip>
            </div>
          </div>
          {remember && (
            <div className="mt-2.5 space-y-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5">
              <Segmented<SuppressionScope>
                label="How far the rule reaches"
                value={scope}
                onChange={setScope}
                options={SCOPES.map(({ value, label }) => ({ value, label }))}
              />
              <div className="grid grid-cols-[minmax(0,1fr)_10rem] gap-2">
                <div>
                  <Label htmlFor="fp-reason" className="mb-1 block">
                    Reason (required)
                  </Label>
                  <Input
                    id="fp-reason"
                    placeholder="Why this is a false positive there"
                    maxLength={2000}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="fp-expires" className="mb-1 block">
                    Rule expires (optional)
                  </Label>
                  <Input id="fp-expires" type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
                </div>
              </div>
              <div className="flex items-center justify-between gap-2">
                <p className="text-2xs text-fg-subtle">Each finding the rule marks gets its own audit entry.</p>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={reason.trim().length < 3}
                  loading={create.isPending}
                  onClick={() => create.mutate()}
                >
                  {f.status === "false_positive" ? "Remember this" : "Reject and remember"}
                </Button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
