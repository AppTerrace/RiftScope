import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BrainCircuit, Trash2 } from "lucide-react";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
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
import { api, ApiError } from "@/lib/api";
import { absoluteTime, dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { SuppressionRule } from "@/lib/types_platform";

/** Where a rule applies: its target, its project, or the whole organization. */
function reach(r: SuppressionRule): string {
  if (r.scope === "target") return `Target · ${r.target_label ?? "removed"}`;
  if (r.scope === "project") return `Project · ${r.project_name ?? "removed"}`;
  return "Whole organization";
}

/** The organization's false-positive rules: what each matches, where, why, how
 *  many findings it holds, and the controls to switch it off, date it or delete it. */
export function SuppressionRulesPage() {
  const qc = useQueryClient();
  const [deleting, setDeleting] = useState<SuppressionRule | null>(null);
  const query = useQuery({
    queryKey: ["suppression-rules"],
    queryFn: () => api.get<SuppressionRule[]>("/suppression-rules"),
  });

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
        toast(v.body.expires_on ? "Expiry saved" : "Expiry removed", { tone: "success" });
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

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="False-positive rules"
        description="What the team has already judged to be a false alarm. Create one from a finding's detail."
        info={
          <>
            <p>
              A rule matches findings by check, CWE, parameter and title within its scope — one target, one
              project or the whole organization; new matches are created as false positive, each with its own
              audit entry (High and Critical ones stay open, with a note).
            </p>
            <p>When a rule expires, the findings it marked are open again.</p>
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
              description="Open a finding, tick “Also apply to matching findings” and give the reason."
            />
          ) : (
            <Table framed={false}>
              <Thead>
                <Tr>
                  <Th>Matches</Th>
                  <Th>Applies to</Th>
                  <Th>Reason</Th>
                  <Th className="w-20 text-right">Holding</Th>
                  <Th className="w-40">Expires</Th>
                  <Th className="w-20">Enabled</Th>
                  <Th className="w-10">
                    <span className="sr-only">Actions</span>
                  </Th>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((r) => (
                  <Tr key={r.id} className={r.active ? "align-top" : "align-top [&>td]:text-fg-subtle"}>
                    <Td>
                      <div className="font-medium text-fg">{r.title}</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {r.test_class && (
                          <Badge tone="outline" mono>
                            {r.test_class}
                          </Badge>
                        )}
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
                        {!r.active && r.enabled && (
                          <Badge tone="danger" mono>
                            expired
                          </Badge>
                        )}
                      </div>
                    </Td>
                    <Td className="text-sm">
                      <div>{reach(r)}</div>
                      <div className="text-2xs text-fg-subtle">
                        {r.organization_name}
                        {r.endpoint_prefix ? ` · under ${r.endpoint_prefix}` : ""}
                      </div>
                    </Td>
                    <Td>
                      <p className="text-sm break-words">{r.reason}</p>
                      <p className="mt-0.5 font-mono text-2xs text-fg-subtle" title={absoluteTime(r.created_at)}>
                        {r.created_by_name} · {dateTime(r.created_at)}
                      </p>
                    </Td>
                    <Td className="text-right font-mono text-xs tabular-nums">{r.suppressed_findings}</Td>
                    <Td>
                      <Input
                        type="date"
                        aria-label={`Expiry of the rule for ${r.title}`}
                        className="h-[26px] text-xs"
                        value={r.expires_on ?? ""}
                        onChange={(e) => patch.mutate({ rule: r, body: { expires_on: e.target.value || null } })}
                      />
                    </Td>
                    <Td>
                      <Switch
                        checked={r.enabled}
                        disabled={patch.isPending && patch.variables?.rule.id === r.id}
                        onCheckedChange={(enabled) => patch.mutate({ rule: r, body: { enabled } })}
                        aria-label={`Rule for ${r.title} enabled`}
                      />
                    </Td>
                    <Td className="pr-2">
                      <Button
                        size="icon-sm"
                        variant="danger"
                        onClick={() => setDeleting(r)}
                        aria-label={`Delete the rule for ${r.title}`}
                      >
                        <Trash2 />
                      </Button>
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </Panel>
      </PageBody>

      <Dialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)}>
        {deleting && (
          <DialogContent
            title="Delete this false-positive rule?"
            description={`New findings like “${deleting.title}” (${reach(deleting)}, ${deleting.organization_name}) will be open again. The ${deleting.suppressed_findings} finding${deleting.suppressed_findings === 1 ? "" : "s"} it already marked stay false positive — reopen those yourself if the rule was wrong.`}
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
