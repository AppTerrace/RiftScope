import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Smartphone, TriangleAlert, Upload } from "lucide-react";
import { useRef, useState } from "react";

import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelHeader,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
  UploadStatus,
  Spinner,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Target } from "@/lib/types";
import type { ApkAnalysis, ApkAnalysisDetail } from "@/lib/types_apk";
import { uploadInPieces, type UploadProgress } from "@/lib/upload";
import { usePagination } from "@/lib/usePagination";
import { apkAnalysed } from "./analysed";
import { ApkAnalysisDialog } from "./ApkAnalysisDialog";
import { deepAnalysisActive, versionLabel } from "./version";

const PAGE_SIZE = 5;

/** A mobile app target's builds — where another target has its scans. Upload
 *  the next build to see what it fixed and what it brought back. */
export function ApkBuildsPanel({ target }: { target: Target }) {
  const { can } = useAuth();
  const canRun = can("scans:run");
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);

  const query = useQuery({
    queryKey: ["target", target.id, "apk"],
    queryFn: () => api.get<ApkAnalysis[]>(`/targets/${target.id}/apk`),
  });
  const all = query.data ?? [];
  const paging = usePagination(all, PAGE_SIZE);

  const analyse = useMutation({
    mutationFn: (file: File) => uploadInPieces<ApkAnalysisDetail>("apk", `/targets/${target.id}/apk`, file, setProgress),
    onSettled: () => setProgress(null),
    onSuccess: (a) => {
      apkAnalysed(qc, a);
      setOpenId(a.id);
    },
    onError: (e) => toast("Couldn't analyse this file", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Static analysis"
        title="Builds"
        actions={
          <>
            {all.length > 0 && (
              <Badge tone="outline" mono>
                {all.length} {all.length === 1 ? "build" : "builds"}
              </Badge>
            )}
            {canRun && (
              <>
                <input
                  ref={fileRef}
                  type="file"
                  accept=".apk,application/vnd.android.package-archive"
                  className="hidden"
                  aria-label="APK file"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) analyse.mutate(f);
                    e.target.value = ""; // the same file can be picked again
                  }}
                />
                <Button size="sm" variant="primary" disabled={analyse.isPending} onClick={() => fileRef.current?.click()}>
                  <Upload /> Analyse a build
                </Button>
              </>
            )}
          </>
        }
      />
      {analyse.isPending && (
        <UploadStatus
          progress={progress}
          name={analyse.variables?.name}
          after="Analysing — a large app can take a minute."
          className="border-b border-border px-3.5 py-2.5"
        />
      )}
      {query.isPending ? (
        <TableSkeleton rows={2} cols={4} />
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : all.length === 0 ? (
        <EmptyState
          icon={Smartphone}
          title="No build analysed yet"
          description={`Upload an APK of ${target.hostname}. It is analysed here — never installed or run.`}
        />
      ) : (
        <>
          <Table className="@max-xl:[&_tr>*:nth-child(3)]:hidden" framed={false}>
            <Thead>
              <Tr>
                <Th>Build</Th>
                <Th>Findings</Th>
                <Th>SDK</Th>
                <Th className="text-right">Analysed</Th>
              </Tr>
            </Thead>
            <Tbody>
              {paging.pageItems.map((a) => (
                <Tr key={a.id} className="cursor-pointer" onClick={() => setOpenId(a.id)}>
                  <Td>
                    {/* A real button, so the analysis opens from the keyboard too. */}
                    <button
                      type="button"
                      className="block text-left font-mono text-xs text-fg hover:underline"
                      aria-label={`Open the analysis of build ${versionLabel(a)}, ${relativeTime(a.created_at)}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setOpenId(a.id);
                      }}
                    >
                      {versionLabel(a)}
                    </button>
                    <div className="font-mono text-2xs [overflow-wrap:anywhere] text-fg-subtle">{a.filename}</div>
                  </Td>
                  <Td>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs tabular-nums text-fg">{a.findings_total}</span>
                      {a.findings_new > 0 && (
                        <Badge tone="outline" mono>
                          {a.findings_new} new
                        </Badge>
                      )}
                      {a.findings_reopened > 0 && <Badge tone="danger">{a.findings_reopened} reopened</Badge>}
                      {deepAnalysisActive(a) && (
                        <Badge tone="accent" title="MobSF, decompiling and the AI review are still running">
                          <Spinner /> analysing
                        </Badge>
                      )}
                      {a.partial_reason && (
                        <Badge tone="outline" title={a.partial_reason}>
                          <TriangleAlert /> partial
                        </Badge>
                      )}
                    </div>
                  </Td>
                  <Td className="font-mono text-xs tabular-nums text-fg-muted">
                    {a.min_sdk ?? "—"} → {a.target_sdk ?? "—"}
                  </Td>
                  <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
                    {relativeTime(a.created_at)}
                  </Td>
                </Tr>
              ))}
            </Tbody>
          </Table>
          <Pagination {...paging} />
        </>
      )}
      <ApkAnalysisDialog analysisId={openId} open={!!openId} onOpenChange={(o) => !o && setOpenId(null)} />
    </Panel>
  );
}
