import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BrainCircuit, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  Input,
  Panel,
  Switch,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, calendarDate, dateTime } from "@/lib/format";
import { APK_CHECK, TEST_CLASS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { SuppressionRule } from "@/lib/types_platform";
import { monthsAhead } from "./dates";
import { ruleFindingsPath } from "./queue";

/** Where a rule applies: its target, its project, or the whole organization. */
function reach(r: SuppressionRule): string {
  if (r.scope === "target") return `Target · ${r.target_label ?? "removed"}`;
  if (r.scope === "project") return `Project · ${r.project_name ?? "removed"}`;
  return "Whole organization";
}

/** A check as a tester names it ("Security headers"), not its internal name. */
function checkName(testClass: string): string {
  return (
    (TEST_CLASS as Record<string, { label: string } | undefined>)[testClass]?.label ??
    APK_CHECK[testClass]?.label ??
    testClass
  );
}

const findings = (n: number) => `${n.toLocaleString()} finding${n === 1 ? "" : "s"}`;

/** The organization's false-positive rules: what each matches, where, why, how
 *  many findings it holds, and the controls to switch it off, date it or
 *  delete it. A rule for a whole project or organization is a Lead's or an
 *  Admin's to change. */
export function SuppressionRulesPage() {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [deleting, setDeleting] = useState<SuppressionRule | null>(null);
  const [dating, setDating] = useState<SuppressionRule | null>(null);
  const query = useQuery({
    queryKey: ["suppression-rules"],
    queryFn: () => api.get<SuppressionRule[]>("/suppression-rules"),
  });
  const mayChange = (r: SuppressionRule) => r.scope === "target" || can("projects:manage");

  const patch = useMutation({
    mutationFn: (v: { rule: SuppressionRule; body: { enabled?: boolean; expires_on?: string | null } }) =>
      api.patch<SuppressionRule>(`/suppression-rules/${v.rule.id}`, v.body),
    onSuccess: (_, v) => {
      void qc.invalidateQueries({ queryKey: ["suppression-rules"] });
      if (v.body.enabled !== undefined) {
        toast(v.body.enabled ? "Rule enabled" : "Rule disabled", {
          tone: "success",
          description: v.body.enabled
            ? "New matching findings will be marked false positive."
            : "It no longer matches. Findings it already marked are unchanged.",
        });
      } else {
        toast(v.body.expires_on ? `Expires on ${calendarDate(v.body.expires_on)}` : "Expiry removed", {
          tone: "success",
        });
      }
    },
    onError: (e) => toast("Change not saved", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: (rule: SuppressionRule) => api.del(`/suppression-rules/${rule.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["suppression-rules"] });
      setDeleting(null);
      toast("Rule deleted", { tone: "success", description: "Findings it marked stay false positive." });
    },
    onError: (e) => toast("Not deleted", { tone: "error", description: (e as ApiError).message }),
  });

  const rows = query.data ?? [];
  const marked = rows.reduce((n, r) => n + r.suppressed_findings, 0);

  return (
    <div>
      <PageHeader
        title="False-positive rules"
        description={
          rows.length > 0 ? `${rows.length.toLocaleString()} rule${rows.length === 1 ? "" : "s"} · ${findings(marked)} marked` : undefined
        }
        info={
          <>
            <p>
              What the team has already judged to be a false alarm. A rule is made from a finding: Mark false
              positive… and choose how far it reaches.
            </p>
            <p>
              A rule matches findings by check, CWE, parameter and title within its scope — one target, one project
              or the whole organization; new matches are created as false positive, each with its own audit entry
              (High and Critical ones stay open, with a note).
            </p>
            <p>When a rule expires, the findings it marked are open again. A rule for a whole project or organization is a Lead&apos;s or an Admin&apos;s to change.</p>
          </>
        }
      />
      <PageBody>
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={3} cols={5} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length === 0 ? (
            <EmptyState
              icon={BrainCircuit}
              title="No false-positive rules"
              description="On a finding, Mark false positive… and choose a check on its target or project."
            />
          ) : (
            <Table framed={false}>
              <Thead>
                <Tr>
                  <Th>Matches</Th>
                  <Th>Applies to</Th>
                  <Th>Reason</Th>
                  <Th className="w-20 text-right">Marked</Th>
                  <Th className="w-44">Expires</Th>
                  <Th className="w-20">Enabled</Th>
                  <Th className="w-10">
                    <span className="sr-only">Actions</span>
                  </Th>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((r) => {
                  const own = mayChange(r);
                  return (
                    <Tr key={r.id} className={r.active ? "align-top" : "align-top [&>td]:text-fg-subtle"}>
                      <Td>
                        <div className="font-medium text-fg">{r.title}</div>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {r.test_class && <Badge tone="outline">{checkName(r.test_class)}</Badge>}
                          {r.cwe && (
                            <Badge tone="outline" mono>
                              {r.cwe}
                            </Badge>
                          )}
                          {r.param && (
                            <Badge tone="outline" mono>
                              {r.param}
                            </Badge>
                          )}
                          {!r.active && r.enabled && <Badge tone="danger">Expired</Badge>}
                        </div>
                      </Td>
                      <Td className="text-sm">
                        <div>{reach(r)}</div>
                        <div className="text-2xs text-fg-subtle">
                          {r.organization_name}
                          {r.endpoint_prefix ? ` · under ${r.endpoint_prefix}` : ""}
                          {!own && " · Lead or Admin"}
                        </div>
                      </Td>
                      <Td>
                        <p className="text-sm break-words">{r.reason}</p>
                        <p className="mt-0.5 font-mono text-2xs text-fg-subtle" title={absoluteTime(r.created_at)}>
                          {r.created_by_name} · {dateTime(r.created_at)}
                        </p>
                      </Td>
                      <Td className="text-right font-mono text-xs tabular-nums">
                        {r.suppressed_findings > 0 ? (
                          <Link
                            to={ruleFindingsPath(r.id)}
                            aria-label={`${findings(r.suppressed_findings)} marked by the rule for ${r.title}`}
                            className="text-fg underline-offset-2 hover:underline"
                          >
                            {r.suppressed_findings.toLocaleString()}
                          </Link>
                        ) : (
                          "0"
                        )}
                      </Td>
                      <Td className="text-sm">
                        {r.expires_on ? calendarDate(r.expires_on) : "Never"}
                        {own && (
                          <>
                            {" · "}
                            <button
                              type="button"
                              onClick={() => setDating(r)}
                              aria-label={`${r.expires_on ? "Change the expiry" : "Set an expiry"} of the rule for ${r.title}`}
                              className="text-accent-text underline-offset-2 hover:underline"
                            >
                              {r.expires_on ? "Change…" : "Set expiry…"}
                            </button>
                            {r.expires_on && (
                              <>
                                {" · "}
                                <button
                                  type="button"
                                  disabled={patch.isPending}
                                  onClick={() => patch.mutate({ rule: r, body: { expires_on: null } })}
                                  aria-label={`Remove the expiry of the rule for ${r.title}`}
                                  className="text-fg-muted underline-offset-2 hover:underline"
                                >
                                  Remove
                                </button>
                              </>
                            )}
                          </>
                        )}
                      </Td>
                      <Td>
                        <Switch
                          checked={r.enabled}
                          disabled={!own || (patch.isPending && patch.variables?.rule.id === r.id)}
                          onCheckedChange={(enabled) => patch.mutate({ rule: r, body: { enabled } })}
                          aria-label={`Rule for ${r.title} enabled`}
                        />
                      </Td>
                      <Td className="pr-2">
                        {own && (
                          <Button
                            size="icon-sm"
                            variant="danger"
                            onClick={() => setDeleting(r)}
                            aria-label={`Delete the rule for ${r.title}`}
                          >
                            <Trash2 />
                          </Button>
                        )}
                      </Td>
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
          )}
        </Panel>
      </PageBody>

      {dating && (
        <ExpiryDialog
          rule={dating}
          saving={patch.isPending}
          onClose={() => setDating(null)}
          onSave={(date) => patch.mutate({ rule: dating, body: { expires_on: date } }, { onSuccess: () => setDating(null) })}
        />
      )}

      <Dialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)}>
        {deleting && (
          <DialogContent
            title="Delete this false-positive rule?"
            description={`New findings like “${deleting.title}” (${reach(deleting)}, ${deleting.organization_name}) will be open again. The ${findings(deleting.suppressed_findings)} it already marked stay false positive — reopen those yourself if the rule was wrong.`}
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button size="sm" variant="danger" loading={remove.isPending} onClick={() => remove.mutate(deleting)}>
                  Delete rule
                </Button>
              </>
            }
          >
            <p className="text-sm text-fg-muted">{deleting.reason}</p>
          </DialogContent>
        )}
      </Dialog>
    </div>
  );
}

/** When a rule stops: asked first, since the findings it marked are open
 *  again once it has. */
function ExpiryDialog({
  rule: r,
  saving,
  onClose,
  onSave,
}: {
  rule: SuppressionRule;
  saving: boolean;
  onClose: () => void;
  onSave: (date: string) => void;
}) {
  const [date, setDate] = useState(r.expires_on ?? "");
  const today = monthsAhead(0);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title={r.expires_on ? "Change when the rule expires" : "Set when the rule expires"}
        description={r.title}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={!date || date < today} loading={saving} onClick={() => onSave(date)}>
              Set expiry
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="rule-expires" label="Last day the rule applies">
            <Input id="rule-expires" type="date" min={today} value={date} onChange={(e) => setDate(e.target.value)} />
          </Field>
          {r.suppressed_findings > 0 && date && (
            <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              After {calendarDate(date)} the {findings(r.suppressed_findings)} it marked {r.suppressed_findings === 1 ? "is" : "are"} open again.
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
