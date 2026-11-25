import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RotateCcw, SquarePen } from "lucide-react";
import { useState } from "react";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  ErrorState,
  Field,
  InfoTip,
  Input,
  Panel,
  PanelHeader,
  Switch,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { SourceBadge } from "@/features/system/SourceBadge";
import { api, ApiError } from "@/lib/api";
import { APK_CHECK, APK_CHECK_ORDER } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { ApkRule } from "@/lib/types_apk";

const CHECK_ORDER = APK_CHECK_ORDER;
const CWE_RE = /^CWE-\d{1,6}$/i;

/** The rules of the APK analysis, check by check: what each reports as, and
 *  whether it reports at all. An admin can change a rule's CWE or OWASP
 *  category or switch it off; the next APK analysed uses it. */
export function ApkRulesPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const [editing, setEditing] = useState<ApkRule | null>(null);
  const query = useQuery({
    queryKey: ["scan-apk-rules"],
    queryFn: () => api.get<ApkRule[]>("/system/apk-rules"),
  });
  const done = () => {
    qc.invalidateQueries({ queryKey: ["scan-apk-rules"] });
    qc.invalidateQueries({ queryKey: ["scan-config-history"] });
  };
  const toggle = useMutation({
    mutationFn: (rule: ApkRule) =>
      api.putJson<ApkRule>(`/system/apk-rules/${rule.id}`, {
        // Keep what was edited; only the switch moves.
        cwe: rule.cwe === rule.default_cwe ? null : rule.cwe,
        owasp: rule.owasp === rule.default_owasp ? null : rule.owasp,
        enabled: !rule.enabled,
      }),
    onSuccess: done,
    onError: (e) => toast("Couldn't change the rule", { tone: "error", description: (e as ApiError).message }),
  });
  const reset = useMutation({
    mutationFn: (rule: ApkRule) => api.del<ApkRule>(`/system/apk-rules/${rule.id}`),
    onSuccess: (r) => {
      done();
      toast("Rule reset", { tone: "success", description: `${r.title} is back to ${r.cwe} · ${r.owasp}.` });
    },
    onError: (e) => toast("Couldn't reset the rule", { tone: "error", description: (e as ApiError).message }),
  });

  if (query.isPending) return <TableSkeleton rows={6} cols={5} />;
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />;
  }
  const rules = query.data;
  const checks = [
    ...CHECK_ORDER.filter((c) => rules.some((r) => r.check === c)),
    ...[...new Set(rules.map((r) => r.check))].filter((c) => !CHECK_ORDER.includes(c)),
  ];

  return (
    <div className="space-y-3">
      <p className="flex items-center gap-1.5 text-xs text-fg-muted">
        How a mobile app's findings are classified.
        <InfoTip label="About APK rules">
          These rules decide how a mobile app's findings are classified. A change applies to the next APK
          analysed. A finding the rule already made keeps its history and takes the new CWE when its app is
          analysed again.
        </InfoTip>
      </p>
      {checks.map((check) => {
        const mine = rules.filter((r) => r.check === check);
        const changed = mine.filter((r) => r.origin !== "builtin").length;
        return (
          <Panel key={check} className="overflow-hidden">
            <PanelHeader
              eyebrow="APK rules"
              title={APK_CHECK[check]?.label ?? check}
              actions={
                <div className="flex items-center gap-2">
                  {/* The package classifies rules; one it does not name stays built in. */}
                  <SourceBadge source={mine.find((r) => r.source)?.source} />
                  <Badge tone="outline" mono>
                    {mine.length} {mine.length === 1 ? "rule" : "rules"}
                    {changed > 0 && ` · ${changed} changed`}
                  </Badge>
                </div>
              }
            />
            <Table className="@max-lg:[&_tr>*:nth-child(3)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <Th>Rule</Th>
                  <Th>CWE</Th>
                  <Th>OWASP</Th>
                  <Th className="text-right">{canManage ? "On" : "State"}</Th>
                  {canManage && <Th className="text-right">Action</Th>}
                </Tr>
              </Thead>
              <Tbody>
                {mine.map((r) => (
                  <Tr key={r.id} className={r.enabled ? undefined : "opacity-60"}>
                    <Td>
                      <div className="text-sm text-fg">{r.title}</div>
                      <div className="font-mono text-2xs text-fg-subtle">{r.id}</div>
                    </Td>
                    <Td>
                      <span className="font-mono text-xs text-fg">{r.cwe}</span>
                      {r.cwe !== r.default_cwe && (
                        <div className="font-mono text-2xs text-fg-subtle">was {r.default_cwe}</div>
                      )}
                    </Td>
                    <Td>
                      <span className="font-mono text-xs text-fg-muted">{r.owasp}</span>
                      {r.owasp !== r.default_owasp && (
                        <div className="font-mono text-2xs text-fg-subtle">was {r.default_owasp}</div>
                      )}
                    </Td>
                    <Td className="text-right">
                      {canManage ? (
                        <Switch
                          checked={r.enabled}
                          disabled={toggle.isPending}
                          onCheckedChange={() => toggle.mutate(r)}
                          aria-label={`${r.title}: report this rule`}
                        />
                      ) : (
                        <Badge tone="outline" mono>
                          {r.enabled ? "on" : "off"}
                        </Badge>
                      )}
                    </Td>
                    {canManage && (
                      <Td className="text-right">
                        <div className="flex justify-end gap-1">
                          {r.origin !== "builtin" && (
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={reset.isPending}
                              onClick={() => reset.mutate(r)}
                              aria-label={`Reset ${r.title} to its built-in values`}
                            >
                              <RotateCcw /> Reset
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setEditing(r)}
                            aria-label={`Edit ${r.title}`}
                          >
                            <SquarePen /> Edit
                          </Button>
                        </div>
                      </Td>
                    )}
                  </Tr>
                ))}
              </Tbody>
            </Table>
          </Panel>
        );
      })}
      {/* Keyed by rule, so the form starts from the rule that was opened. */}
      {editing && <ApkRuleDialog key={editing.id} rule={editing} onClose={() => setEditing(null)} onSaved={done} />}
    </div>
  );
}

function ApkRuleDialog({ rule, onClose, onSaved }: { rule: ApkRule; onClose: () => void; onSaved: () => void }) {
  const [cwe, setCwe] = useState(rule.cwe);
  const [owasp, setOwasp] = useState(rule.owasp);
  const cweValue = cwe.trim().toUpperCase();
  const owaspValue = owasp.trim();
  const cweError = cweValue && !CWE_RE.test(cweValue) ? "A CWE looks like CWE-489" : null;
  const unchanged = cweValue === rule.cwe && owaspValue === rule.owasp;

  const save = useMutation({
    mutationFn: () =>
      api.putJson<ApkRule>(`/system/apk-rules/${rule.id}`, {
        // Empty, or the built-in value, means "the built-in".
        cwe: !cweValue || cweValue === rule.default_cwe ? null : cweValue,
        owasp: !owaspValue || owaspValue === rule.default_owasp ? null : owaspValue,
        enabled: rule.enabled,
      }),
    onSuccess: (r) => {
      onSaved();
      toast("Rule saved", { tone: "success", description: `${r.title} now reports as ${r.cwe} · ${r.owasp}.` });
      onClose();
    },
  });

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        style={{ maxWidth: "30rem" }}
        title={rule.title}
        description={<span className="font-mono text-xs">{rule.id}</span>}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={unchanged || !!cweError}
              loading={save.isPending}
              onClick={() => save.mutate()}
            >
              Save
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="apk-rule-cwe" label="CWE" hint={`Built-in: ${rule.default_cwe}. Leave empty to return to it.`} error={cweError}>
            <Input
              id="apk-rule-cwe"
              className="font-mono"
              value={cwe}
              placeholder={rule.default_cwe}
              aria-invalid={!!cweError}
              onChange={(e) => setCwe(e.target.value)}
            />
          </Field>
          <Field
            id="apk-rule-owasp"
            label="OWASP category"
            hint={`Built-in: ${rule.default_owasp} (OWASP Mobile Top 10). Leave empty to return to it.`}
          >
            <Input
              id="apk-rule-owasp"
              className="font-mono"
              value={owasp}
              maxLength={32}
              placeholder={rule.default_owasp}
              onChange={(e) => setOwasp(e.target.value)}
            />
          </Field>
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
