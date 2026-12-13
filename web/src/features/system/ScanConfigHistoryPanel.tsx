import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { History, Undo2 } from "lucide-react";
import { useEffect, useState } from "react";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  LoadingState,
  Panel,
  PanelHeader,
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
import type { ScanConfigRevertPreview, ScanConfigVersion } from "@/lib/types_platform";

const HISTORY_KEY = ["scan-config-history"];
const PAGE = 50;

/** Who changed the scan configuration, when and what — with a way back.
 *  Every change on this page leaves a version; reverting to one is itself a
 *  new version, so nothing is ever lost. */
export function ScanConfigHistoryPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState<ScanConfigVersion | null>(null);
  const history = useQuery({
    queryKey: HISTORY_KEY,
    queryFn: () => api.get<ScanConfigVersion[]>(`/system/scan-config/history?limit=${PAGE}`),
  });

  // Any successful change made elsewhere on the page adds a version, so the
  // list follows the page's mutations rather than each panel having to know.
  useEffect(
    () =>
      qc.getMutationCache().subscribe((event) => {
        if (event.type === "updated" && event.action.type === "success") {
          void qc.invalidateQueries({ queryKey: HISTORY_KEY });
        }
      }),
    [qc],
  );

  const revert = useMutation({
    mutationFn: (v: ScanConfigVersion) => api.post<ScanConfigVersion>(`/system/scan-config/history/${v.id}/revert`),
    onSuccess: (_, v) => {
      // The whole configuration may have changed: refresh every panel.
      void qc.invalidateQueries({
        predicate: (q) => typeof q.queryKey[0] === "string" && q.queryKey[0].startsWith("scan-"),
      });
      setConfirm(null);
      toast("Configuration reverted", {
        tone: "success",
        description: `Back to the version from ${absoluteTime(v.created_at)}. The next planned scan uses it.`,
      });
    },
    onError: (e) => toast("Not reverted", { tone: "error", description: (e as ApiError).message }),
  });

  const rows = history.data ?? [];

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="History"
        title="Configuration history"
        info="Every change to the engine settings, probe lists and header rules is kept here, with who made it and a way to go back."
        actions={
          rows.length > 0 ? (
            <span className="font-mono text-2xs text-fg-subtle uppercase tabular-nums">
              {rows.length === PAGE ? `latest ${PAGE}` : `${rows.length} version${rows.length === 1 ? "" : "s"}`}
            </span>
          ) : undefined
        }
      />
      {history.isPending ? (
        <TableSkeleton rows={3} cols={4} />
      ) : history.isError ? (
        <ErrorState message={(history.error as Error).message} onRetry={() => void history.refetch()} />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={History}
          title="No changes recorded yet"
          className="py-10"
        />
      ) : (
        <Table framed={false}>
          <Thead>
            <Tr>
              <Th className="w-36">When</Th>
              <Th className="w-48">Who</Th>
              <Th>What changed</Th>
              {canManage && (
                <Th className="w-24">
                  <span className="sr-only">Actions</span>
                </Th>
              )}
            </Tr>
          </Thead>
          <Tbody>
            {rows.map((v) => (
              <Tr key={v.id} className="align-top">
                <Td>
                  <time dateTime={v.created_at} title={absoluteTime(v.created_at)} className="font-mono text-xs tabular-nums">
                    {dateTime(v.created_at)}
                  </time>
                </Td>
                <Td>
                  {v.actor_email || v.actor_name ? (
                    <>
                      <div className="text-sm text-fg">{v.actor_name || v.actor_email.split("@")[0]}</div>
                      {/* An erased account has a name to show and no address. */}
                      {v.actor_email && (
                        <div className="truncate font-mono text-xs text-fg-subtle">{v.actor_email}</div>
                      )}
                    </>
                  ) : (
                    <span className="text-sm text-fg-subtle">System</span>
                  )}
                </Td>
                <Td>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-sm font-medium text-fg">{v.action_label}</span>
                    {v.current && (
                      <Badge tone="accent" mono>
                        in force
                      </Badge>
                    )}
                  </div>
                  {v.summary.length > 0 && (
                    <ul className="mt-1 space-y-0.5">
                      {v.summary.map((line, i) => (
                        <li key={i} className="font-mono text-xs break-words text-fg-muted">
                          {line}
                        </li>
                      ))}
                    </ul>
                  )}
                </Td>
                {canManage && (
                  <Td className="text-right">
                    {!v.current && (
                      <Button size="sm" onClick={() => setConfirm(v)} aria-label={`Revert to the version from ${absoluteTime(v.created_at)}`}>
                        <Undo2 />
                        Revert
                      </Button>
                    )}
                  </Td>
                )}
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}

      <Dialog open={!!confirm} onOpenChange={(o) => !o && setConfirm(null)}>
        {confirm && (
          <DialogContent
            title="Revert the scan configuration?"
            description={`The engine settings, probe lists and header rules go back to how they were on ${absoluteTime(confirm.created_at)}. The revert is recorded as a new version, so it can be undone.`}
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button size="sm" variant="danger" loading={revert.isPending} onClick={() => revert.mutate(confirm)}>
                  Revert configuration
                </Button>
              </>
            }
          >
            <RevertPreview versionId={confirm.id} />
          </DialogContent>
        )}
      </Dialog>
    </Panel>
  );
}

/** What the revert would change in today's configuration, before confirming. */
function RevertPreview({ versionId }: { versionId: number }) {
  const preview = useQuery({
    queryKey: [...HISTORY_KEY, "preview", versionId],
    queryFn: () => api.get<ScanConfigRevertPreview>(`/system/scan-config/history/${versionId}/preview`),
    staleTime: 0,
  });
  if (preview.isPending) return <LoadingState label="Working out what would change" className="py-6" />;
  if (preview.isError) return <p className="text-sm text-fg-muted">Could not preview the change: {(preview.error as Error).message}</p>;
  if (preview.data.identical) {
    return <p className="text-sm text-fg-muted">This version is identical to the configuration in force; there is nothing to revert.</p>;
  }
  return (
    <div>
      <div className="label-mono mb-1.5">This will change</div>
      <ul className="space-y-1 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5">
        {preview.data.changes.map((line, i) => (
          <li key={i} className="font-mono text-xs break-words text-fg">
            {line}
          </li>
        ))}
      </ul>
    </div>
  );
}
