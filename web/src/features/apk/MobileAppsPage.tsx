import { useQuery } from "@tanstack/react-query";
import { Smartphone, TriangleAlert, Upload } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  SearchInput,
  SortTh,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
  Spinner,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { targetPath } from "@/lib/nav";
import type { ApkAnalysis } from "@/lib/types_apk";
import { usePagination } from "@/lib/usePagination";
import { useQueryState, useUrlText } from "@/lib/useQueryState";
import { useSort } from "@/lib/useSort";
import { AnalyseApkDialog } from "./AnalyseApkDialog";
import { ApkAnalysisDialog } from "./ApkAnalysisDialog";
import { deepAnalysisActive, versionLabel } from "./version";

const PAGE_SIZE = 15;

type SortKey = "app" | "version" | "project" | "findings" | "when";

const SORT: Record<SortKey, (a: ApkAnalysis) => string | number | null> = {
  app: (a) => (a.app_label || a.package).toLowerCase(),
  version: (a) => versionLabel(a),
  project: (a) => `${a.project_name} ${a.package}`.toLowerCase(),
  findings: (a) => a.findings_total,
  when: (a) => Date.parse(a.created_at),
};

/** Mobile apps: every Android build analysed, across projects. An app is a
 *  target of type "mobile_app" in its project; this page is the view across
 *  all of them, as Scans is for scans. */
export function MobileAppsPage() {
  const { can } = useAuth();
  const canRun = can("scans:run");
  // The search and the open analysis live in the URL, so both can be linked to.
  const [params, setParams] = useQueryState({ q: "", analysis: "" });
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const [uploading, setUploading] = useState(false);

  const query = useQuery({ queryKey: ["apk"], queryFn: () => api.get<ApkAnalysis[]>("/apk") });
  const all = useMemo(() => query.data ?? [], [query.data]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return all;
    return all.filter((a) =>
      [a.app_label, a.package, a.version_name, a.filename, a.target_hostname, a.target_label, a.project_name].some(
        (v) => v.toLowerCase().includes(q),
      ),
    );
  }, [all, search]);
  const { sort, toggle, sorted } = useSort(filtered, SORT, { key: "when", dir: "desc" });
  const paging = usePagination(sorted, PAGE_SIZE);

  const analyse = canRun && (
    <Button variant="primary" onClick={() => setUploading(true)}>
      <Upload /> Analyse APK
    </Button>
  );

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Mobile apps"
        description="Every Android app in your projects, build by build. An app is a target of its project: add one here or under a project's Add targets. An APK is read and decompiled — never installed or run."
        actions={analyse}
      />
      <PageBody className="space-y-3">
        <div className="w-full sm:w-72">
          <SearchInput
            label="Search analysed apps"
            placeholder="Search app, package or project"
            value={search}
            onChange={(q) => {
              setSearch(q);
              paging.setPage(1);
            }}
          />
        </div>
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={4} cols={6} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : paging.pageItems.length > 0 ? (
            <>
              <Table className="@max-3xl:[&_tr>*:nth-child(5)]:hidden @max-xl:[&_tr>*:nth-child(2)]:hidden @max-md:[&_tr>*:nth-child(3)]:hidden" framed={false}>
                <Thead>
                  <Tr>
                    <SortTh sortKey="app" sort={sort} onSort={toggle}>App</SortTh>
                    <SortTh sortKey="version" sort={sort} onSort={toggle}>Version</SortTh>
                    <SortTh sortKey="project" sort={sort} onSort={toggle}>Project</SortTh>
                    <SortTh sortKey="findings" sort={sort} onSort={toggle}>Findings</SortTh>
                    <Th>SDK</Th>
                    <SortTh sortKey="when" sort={sort} onSort={toggle} className="text-right">Analysed</SortTh>
                  </Tr>
                </Thead>
                <Tbody>
                  {paging.pageItems.map((a) => (
                    <Tr key={a.id} className="cursor-pointer" onClick={() => setParams({ analysis: a.id })}>
                      <Td>
                        {/* A real button, so the analysis opens from the keyboard too. */}
                        <button
                          type="button"
                          className="block text-left text-sm text-fg hover:underline"
                          aria-label={`Open the analysis of ${a.app_label || a.package} ${versionLabel(a)}, ${relativeTime(a.created_at)}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            setParams({ analysis: a.id });
                          }}
                        >
                          {a.app_label || a.package}
                        </button>
                        {/* The app is a target: its package leads to its page. */}
                        <Link
                          to={targetPath(a.project_id, a.target_id)}
                          className="font-mono text-xs [overflow-wrap:anywhere] text-fg-subtle hover:text-fg hover:underline"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {a.package}
                        </Link>
                      </Td>
                      <Td className="font-mono text-xs text-fg-muted">{versionLabel(a)}</Td>
                      <Td>
                        <Link
                          to={`/projects/${a.project_id}`}
                          className="text-sm text-fg-muted hover:text-fg hover:underline"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {a.project_name}
                        </Link>
                        {/* An analysis from before apps were targets hangs off a web or API target. */}
                        {a.target_hostname !== a.package && (
                          <div className="font-mono text-xs text-fg-subtle">{a.target_hostname}</div>
                        )}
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
          ) : all.length > 0 ? (
            <EmptyState title="No analysed apps match" description="Try a different search." />
          ) : (
            <EmptyState
              icon={Smartphone}
              title="No app analysed yet"
              description={
                canRun
                  ? "Upload an Android app (APK) to a project. It becomes a mobile app target there, with its own findings."
                  : "When someone adds an Android app (APK) to a project, its builds appear here."
              }
              action={analyse || undefined}
            />
          )}
        </Panel>
      </PageBody>

      <AnalyseApkDialog
        open={uploading}
        onOpenChange={setUploading}
        onAnalysed={(a) => {
          setUploading(false);
          setParams({ analysis: a.id });
        }}
      />
      <ApkAnalysisDialog
        analysisId={params.analysis || null}
        open={!!params.analysis}
        onOpenChange={(o) => !o && setParams({ analysis: "" })}
      />
    </div>
  );
}
