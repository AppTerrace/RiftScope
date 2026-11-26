import { useMutation, useQuery, useQueryClient, type UseMutationResult } from "@tanstack/react-query";
import { Smartphone, TriangleAlert, Upload } from "lucide-react";
import { createContext, use, useEffect, useRef, useState, type ReactNode } from "react";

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
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Target } from "@/lib/types";
import type { ApkAnalysis, ApkAnalysisDetail } from "@/lib/types_apk";
import { uploadInPieces, type UploadProgress } from "@/lib/upload";
import { usePagination } from "@/lib/usePagination";
import { apkAnalysed } from "./analysed";
import { ApkAnalysisDialog } from "./ApkAnalysisDialog";
import { deepAnalysisActive, FOLLOW_MS, versionLabel } from "./version";

const PAGE_SIZE = 5;

/** Uploading the next build of a mobile app, and the analysis it opens. */
interface BuildUpload {
  analyse: UseMutationResult<ApkAnalysisDetail, unknown, File>;
  progress: UploadProgress | null;
  openId: string | null;
  setOpenId: (id: string | null) => void;
}

function useBuildUpload(target: Target): BuildUpload {
  const qc = useQueryClient();
  const [openId, setOpenId] = useState<string | null>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const analyse = useMutation({
    mutationFn: (file: File) => uploadInPieces<ApkAnalysisDetail>("apk", `/targets/${target.id}/apk`, file, setProgress),
    onSettled: () => setProgress(null),
    onSuccess: (a) => {
      apkAnalysed(qc, a);
      setOpenId(a.id);
    },
    onError: (e) => toast("Couldn't analyse this file", { tone: "error", description: (e as ApiError).message }),
  });
  return { analyse, progress, openId, setOpenId };
}

const BuildUploadContext = createContext<BuildUpload | null>(null);

/** A mobile app's page, with one upload of its next build shared by the
 *  page's header (AnalyseBuildButton) and its Builds panel: the header asks
 *  for the file from any tab, the panel shows how the upload goes, and what
 *  was found opens wherever the reader is. */
export function BuildUploadProvider({ target, children }: { target: Target; children: ReactNode }) {
  const upload = useBuildUpload(target);
  return (
    <BuildUploadContext value={upload}>
      {children}
      <ApkAnalysisDialog
        analysisId={upload.openId}
        open={!!upload.openId}
        onOpenChange={(o) => !o && upload.setOpenId(null)}
      />
    </BuildUploadContext>
  );
}

/** "Analyse a build": the file picker for the next build, for whoever may
 *  analyse one. Inside a BuildUploadProvider. */
export function AnalyseBuildButton({ target, size }: { target: Target; size?: "sm" }) {
  const { can } = useAuth();
  const upload = use(BuildUploadContext);
  const canRun = can("scans:run");
  // A new build is analysed only with Enterprise or the Mobile add-on; the
  // builds already analysed stay readable.
  const licensed = useEntitlements({ enabled: canRun }).has("mobile");
  const fileRef = useRef<HTMLInputElement>(null);
  if (!canRun || !upload) return null;
  const ios = target.base_url.startsWith("ios://");
  return (
    <>
      <input
        ref={fileRef}
        type="file"
        accept={ios ? ".ipa,application/octet-stream" : ".apk,application/vnd.android.package-archive"}
        className="hidden"
        aria-label={ios ? "IPA file" : "APK file"}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) upload.analyse.mutate(f);
          e.target.value = ""; // the same file can be picked again
        }}
      />
      <EditionBadge feature="mobile" />
      <Button
        size={size}
        variant="primary"
        disabled={upload.analyse.isPending || !licensed}
        loading={upload.analyse.isPending}
        onClick={() => fileRef.current?.click()}
      >
        <Upload /> Analyse a build
      </Button>
    </>
  );
}

/** A mobile app target's builds — where another target has its scans. Upload
 *  the next build to see what it fixed and what it brought back. Inside a
 *  BuildUploadProvider the upload is the page's (its header has the button);
 *  without one the panel has its own, unless it is `readOnly`. */
export function ApkBuildsPanel({ target, readOnly = false }: { target: Target; readOnly?: boolean }) {
  const qc = useQueryClient();
  const shared = use(BuildUploadContext);
  const own = useBuildUpload(target);
  const { analyse, progress, openId, setOpenId } = shared ?? own;

  const query = useQuery({
    queryKey: ["target", target.id, "apk"],
    queryFn: () => api.get<ApkAnalysis[]>(`/targets/${target.id}/apk`),
    // The deep analysis of a build runs on after the upload was answered:
    // follow it, so a build does not go on saying "analysing" once it is done.
    refetchInterval: (q) => (q.state.data?.some(deepAnalysisActive) ? FOLLOW_MS : false),
  });
  const all = query.data ?? [];
  const paging = usePagination(all, PAGE_SIZE);
  const ios = target.base_url.startsWith("ios://");

  // What a stage finds is filed with the target while the job runs. When a
  // build's job moves on, or its count changes, the lists that show the
  // target's findings and activity are asked again.
  const jobs = query.data
    ? `${target.id} ` + query.data.map((a) => `${a.id}:${a.job_status ?? ""}:${a.findings_total}`).join(" ")
    : null;
  const jobsSeen = useRef<string | null>(null);
  useEffect(() => {
    if (jobs === null) return;
    const before = jobsSeen.current;
    jobsSeen.current = jobs;
    // Not on the first load, and not for another target's builds.
    if (before === null || before === jobs || !before.startsWith(`${target.id} `)) return;
    qc.invalidateQueries({ queryKey: ["target", target.id, "findings"] });
    qc.invalidateQueries({ queryKey: ["audit", "target", target.id] });
    qc.invalidateQueries({ queryKey: ["findings"] });
    qc.invalidateQueries({ queryKey: ["project-targets", target.project_id] });
    qc.invalidateQueries({ queryKey: ["targets"] });
  }, [qc, jobs, target.id, target.project_id]);

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Static analysis"
        title={readOnly ? "App builds analysed here" : "Builds"}
        actions={
          <>
            {all.length > 0 && (
              <Badge tone="outline" mono>
                {all.length} {all.length === 1 ? "build" : "builds"}
              </Badge>
            )}
            {!shared && !readOnly && (
              <BuildUploadContext value={own}>
                <AnalyseBuildButton target={target} size="sm" />
              </BuildUploadContext>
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
          description={`Upload an ${ios ? "IPA" : "APK"} of ${target.hostname}. It is analysed here — never installed or run.`}
        />
      ) : (
        <>
          <Table className="@max-xl:[&_tr>*:nth-child(3)]:hidden" framed={false}>
            <Thead>
              <Tr>
                <Th>Build</Th>
                <Th>Findings</Th>
                <Th>{ios ? "Platform" : "SDK"}</Th>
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
                      aria-label={`Open the analysis of build ${versionLabel(a)}, ${dateTime(a.created_at)}`}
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
                    {a.platform === "ios" ? "iOS" : `${a.min_sdk ?? "—"} → ${a.target_sdk ?? "—"}`}
                  </Td>
                  <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
                    {dateTime(a.created_at)}
                  </Td>
                </Tr>
              ))}
            </Tbody>
          </Table>
          <Pagination {...paging} />
        </>
      )}
      {/* With a provider, the page's own dialog opens what was found. */}
      {!shared && (
        <ApkAnalysisDialog analysisId={openId} open={!!openId} onOpenChange={(o) => !o && setOpenId(null)} />
      )}
    </Panel>
  );
}

/** Builds analysed before a mobile app was a target of its own were filed with
 *  the web or API target they were uploaded to, and are still there. They are
 *  shown on that target, to be read: the next build goes to the app's own
 *  target. Nothing is shown for a target that has none. */
export function EarlierApkBuilds({ target }: { target: Target }) {
  const { can } = useAuth();
  const query = useQuery({
    queryKey: ["target", target.id, "apk"],
    queryFn: () => api.get<ApkAnalysis[]>(`/targets/${target.id}/apk`),
    enabled: can("targets:read"),
  });
  if (!query.data?.length) return null;
  return <ApkBuildsPanel target={target} readOnly />;
}
