import { useQuery } from "@tanstack/react-query";

import { Badge, ErrorState, Panel, PanelBody, PanelHeader, TableSkeleton } from "@/components/ui";
import { api } from "@/lib/api";
import { APK_STAGE } from "@/lib/labels";
import type { ApkEngines } from "@/lib/types_apk";

/** Which stages of the APK deep analysis can run on this installation, and
 *  what is missing for the ones that cannot. They are set up by whoever runs
 *  the installation (environment variables, the API image), not here. */
export function ApkEnginesPanel() {
  const query = useQuery({
    queryKey: ["apk-engines"],
    queryFn: () => api.get<ApkEngines>("/system/apk-engines"),
  });
  const e = query.data;
  return (
    <Panel className="overflow-hidden">
      <PanelHeader eyebrow="Mobile apps" title="Deep analysis" />
      {query.isPending ? (
        <PanelBody>
          <TableSkeleton rows={3} cols={2} />
        </PanelBody>
      ) : query.isError || !e ? (
        <ErrorState message={(query.error as Error | null)?.message} onRetry={() => void query.refetch()} />
      ) : (
        <>
          <p className="border-b border-border px-3.5 py-2.5 text-xs text-fg-muted">
            After the built-in checks, an uploaded APK goes through these stages in the background, on
            the scan executor. Each is optional; one that is not set up is skipped and says so on the
            analysis.
          </p>
          <ul className="divide-y divide-border text-xs">
            {APK_STAGE.map(({ id, label, hint }) => {
              const stage = e.stages[id];
              const ready = stage?.status === "queued";
              const unreachable = id === "mobsf" && e.mobsf.configured && e.mobsf.reachable === false;
              return (
                <li key={id} className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                  <div className="min-w-0">
                    <div className="text-sm text-fg">{label}</div>
                    <div className="text-fg-subtle">{hint}</div>
                    {!ready && stage?.detail && <div className="mt-1 text-fg-muted">{stage.detail}</div>}
                    {unreachable && <div className="mt-1 text-fg-muted">{e.mobsf.detail}</div>}
                    {id === "decompile" && ready && !e.apktool && (
                      <div className="mt-1 text-fg-muted">
                        apktool is not installed: the decoded manifest and XML resources are not read.
                      </div>
                    )}
                  </div>
                  {unreachable ? (
                    <Badge tone="danger">not reachable</Badge>
                  ) : ready ? (
                    <Badge tone="accent">ready</Badge>
                  ) : stage?.status === "skipped" ? (
                    <Badge tone="outline">on request</Badge>
                  ) : (
                    <Badge tone="outline">not set up</Badge>
                  )}
                </li>
              );
            })}
          </ul>
        </>
      )}
    </Panel>
  );
}
