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
  Spinner,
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
import { relativeTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { ApkAnalysis, ApkAnalysisDetail } from "@/lib/types_apk";
import { usePagination } from "@/lib/usePagination";
import { ApkAnalysisDialog } from "./ApkAnalysisDialog";
import { versionLabel } from "./version";

const PAGE_SIZE = 5;

/** The target's Android app: upload a build (APK) to have it analysed, and the
 *  builds analysed so far. What an analysis finds lands in the target's
 *  findings; this panel is the record of each build. */
export function ApkPanel({ targetId }: { targetId: string }) {
  const { can } = useAuth();
  const canRun = can("scans:run");
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [openId, setOpenId] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ["target", targetId, "apk"],
    queryFn: () => api.get<ApkAnalysis[]>(`/targets/${targetId}/apk`),
  });
  const all = query.data ?? [];
  const paging = usePagination(all, PAGE_SIZE);

  const analyse = useMutation({
    mutationFn: (file: File) => api.postFile<ApkAnalysisDetail>(`/targets/${targetId}/apk`, file),
    onSuccess: (a) => {
      qc.invalidateQueries({ queryKey: ["target", targetId, "apk"] });
      // What it found belongs on this page straight away.
      qc.invalidateQueries({ queryKey: ["target", targetId, "findings"] });
      qc.invalidateQueries({ queryKey: ["audit", "target", targetId] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.setQueryData(["apk", a.id], a);
      setOpenId(a.id);
      const n = a.findings_total;
      toast(`Analysed ${a.app_label || a.package}`, {
        tone: a.partial_reason ? "default" : "success",
        description:
          `${n} finding${n === 1 ? "" : "s"}, ${a.findings_new} new` +
          (a.findings_reopened ? `, ${a.findings_reopened} reopened` : "") +
          (a.partial_reason ? " — some checks could not look at everything" : ""),
      });
    },
    onError: (e) => toast("Couldn't analyse this file", { tone: "error", description: (e as ApiError).message }),
  });

  const pick = (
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
      <Button size="sm" variant="secondary" disabled={analyse.isPending} onClick={() => fileRef.current?.click()}>
        <Upload /> Analyse APK
      </Button>
    </>
  );

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Mobile app"
        title="APK analysis"
        actions={
          <>
            {all.length > 0 && (
              <Badge tone="outline" mono>
                {all.length} {all.length === 1 ? "build" : "builds"}
              </Badge>
            )}
            {canRun && pick}
          </>
        }
      />
      {analyse.isPending && (
        <div role="status" className="flex items-center gap-2 border-b border-border bg-bg-subtle px-3.5 py-2.5 text-xs text-fg-muted">
          <Spinner />
          <span>
            Uploading and analysing <span className="font-mono text-fg">{analyse.variables?.name}</span> — a
            large app can take a minute.
          </span>
        </div>
      )}
      {query.isPending ? (
        <TableSkeleton rows={2} cols={5} />
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : all.length === 0 ? (
        <EmptyState
          icon={Smartphone}
          title="No app analysed yet"
          description={
            canRun
              ? "Upload the Android app (APK) that talks to this target. It is read here — never installed, run or sent anywhere — and what it finds joins this target's findings."
              : "When someone uploads this target's Android app (APK), its analysis appears here."
          }
        />
      ) : (
        <>
          <Table className="@max-2xl:[&_tr>*:nth-child(4)]:hidden @max-md:[&_tr>*:nth-child(2)]:hidden" framed={false}>
            <Thead>
              <Tr>
                <Th>App</Th>
                <Th>Version</Th>
                <Th>Findings</Th>
                <Th>SDK</Th>
                <Th className="text-right">When</Th>
              </Tr>
            </Thead>
            <Tbody>
              {paging.pageItems.map((a) => (
                <Tr key={a.id} className="cursor-pointer" onClick={() => setOpenId(a.id)}>
                  <Td>
                    {/* A real button, so the analysis opens from the keyboard too. */}
                    <button
                      type="button"
                      className="block text-left text-sm text-fg hover:underline"
                      aria-label={`Open the analysis of ${a.app_label || a.package} ${versionLabel(a)}, ${relativeTime(a.created_at)}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setOpenId(a.id);
                      }}
                    >
                      {a.app_label || a.package}
                    </button>
                    <div className="font-mono text-xs [overflow-wrap:anywhere] text-fg-subtle">{a.package}</div>
                  </Td>
                  <Td className="font-mono text-xs text-fg-muted">{versionLabel(a)}</Td>
                  <Td>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs tabular-nums text-fg">{a.findings_total}</span>
                      {a.findings_new > 0 && (
                        <Badge tone="outline" mono>
                          {a.findings_new} new
                        </Badge>
                      )}
                      {a.findings_reopened > 0 && <Badge tone="danger">{a.findings_reopened} reopened</Badge>}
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
