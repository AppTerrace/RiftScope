import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, TriangleAlert } from "lucide-react";
import { useEffect, type ReactNode } from "react";

import { Badge, Dialog, DialogContent, ErrorState, LoadingState } from "@/components/ui";
import { FindingsTable } from "@/features/findings/FindingsTable";
import { ScanChangeSummary } from "@/features/scans/ScanChangeSummary";
import { api } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import { APK_CHECK, APK_CHECK_ORDER } from "@/lib/labels";
import type { FindingRow } from "@/lib/types";
import type { ApkAnalysisDetail, ApkComponent, IosReport } from "@/lib/types_apk";
import { ApkEndpoints, ApkStages } from "./ApkDeepAnalysis";
import { deepAnalysisActive, FOLLOW_MS, versionLabel } from "./version";

const CHECK_ORDER = APK_CHECK_ORDER;

function fileSize(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

/** One analysed build: what the app is, what each check covered, what changed
 *  since the previous build, and the findings this build was seen with. */
export function ApkAnalysisDialog({
  analysisId,
  open,
  onOpenChange,
}: {
  analysisId: string | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const detail = useQuery({
    queryKey: ["apk", analysisId],
    queryFn: () => api.get<ApkAnalysisDetail>(`/apk/${analysisId}`),
    enabled: open && !!analysisId,
    // MobSF and the decompilers take minutes: follow the job until it ends.
    refetchInterval: (q) => (deepAnalysisActive(q.state.data) ? FOLLOW_MS : false),
  });
  const findings = useQuery({
    queryKey: ["apk", analysisId, "findings"],
    queryFn: () => api.get<FindingRow[]>(`/apk/${analysisId}/findings`),
    enabled: open && !!analysisId,
  });
  const a = detail.data;
  const qc = useQueryClient();
  // A stage that ends adds findings: show them, here and in the lists.
  const progress = a ? JSON.stringify(Object.values(a.stages ?? {}).map((s) => s.status)) : "";
  const total = a?.findings_total;
  useEffect(() => {
    if (!analysisId || !progress) return;
    qc.invalidateQueries({ queryKey: ["apk", analysisId, "findings"] });
    qc.invalidateQueries({ queryKey: ["findings"] });
  }, [qc, analysisId, progress, total]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        style={{ maxWidth: "60rem" }}
        title={a ? a.app_label || a.package : "App analysis"}
        description={
          a ? (
            <span className="font-mono text-xs">
              {a.package} · {versionLabel(a)}
              {/* An analysis from before apps were targets hangs off a web or API target. */}
              {a.target_hostname && a.target_hostname !== a.package && ` · ${a.target_hostname}`}
            </span>
          ) : undefined
        }
      >
        {detail.isPending ? (
          <LoadingState label="Loading analysis" />
        ) : !a ? (
          <ErrorState message={(detail.error as Error | null)?.message} onRetry={() => void detail.refetch()} />
        ) : (
          <div className="space-y-4">
            {a.partial_reason && (
              <div role="status" className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3 text-xs">
                <TriangleAlert className="mt-0.5 size-3.5 shrink-0 text-fg-muted" aria-hidden />
                <p className="text-fg-muted">
                  <span className="font-medium text-fg">Some checks could not look at everything.</span> A check
                  marked incomplete below may have missed findings, and what it did not report is not
                  counted as fixed.
                </p>
              </div>
            )}

            {a.summary && (
              <ScanChangeSummary
                summary={a.summary}
                previous="build"
                since={`Since the previous build analysed, ${
                  a.summary.previous_version_name || a.summary.previous_version_code || "an earlier upload"
                }${a.summary.previous_created_at ? ` (${absoluteTime(a.summary.previous_created_at)})` : ""}`}
                notCheckedWhy="in a check that could not look at everything this time"
              />
            )}

            {a.platform === "ios" ? <IosFacts analysis={a} /> : <Facts analysis={a} />}
            <ApkStages analysis={a} />
            <Checks analysis={a} />

            <section aria-label="Findings of this build" className="overflow-hidden rounded-[var(--radius-md)] border border-border">
              <header className="flex items-baseline justify-between gap-2 border-b border-border px-3 py-2">
                <span className="label-mono">Findings of this build</span>
                <span className="text-xs text-fg-muted">
                  {a.findings_total} · {a.findings_new} new
                  {a.findings_reopened > 0 && ` · ${a.findings_reopened} reopened`}
                </span>
              </header>
              <FindingsTable
                rows={findings.data}
                isPending={findings.isPending}
                isError={findings.isError}
                error={findings.error}
                onRetry={() => void findings.refetch()}
                showHost={false}
                emptyTitle="Nothing found"
                emptyDescription="The checks that ran reported nothing for this build."
              />
            </section>

            <ApkEndpoints analysis={a} />
            {a.platform === "ios" ? <IosSurface analysis={a} /> : <Surface analysis={a} />}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 px-3 py-2">
      <dt className="shrink-0 text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

function Facts({ analysis: a }: { analysis: ApkAnalysisDetail }) {
  const { signing, flags } = a.report;
  const cert = signing.certificates[0];
  const marks = [
    flags.debuggable && "debuggable",
    flags.test_only && "testOnly",
    flags.allow_backup !== false && "backup allowed",
    flags.uses_cleartext_traffic === true && "cleartext allowed",
  ].filter((m): m is string => !!m);
  return (
    <dl className="grid divide-y divide-border rounded-[var(--radius-md)] border border-border text-xs sm:grid-cols-2 sm:divide-x sm:[&>div:nth-child(-n+2)]:border-t-0 sm:[&>div:nth-child(odd)]:border-l-0">
      <Fact label="File">
        <span className="font-mono">{a.filename}</span> · {fileSize(a.size)}
      </Fact>
      <Fact label="SHA-256">
        <span className="font-mono" title={a.sha256}>
          {a.sha256.slice(0, 16)}…
        </span>
      </Fact>
      <Fact label="Android versions">
        <span className="font-mono tabular-nums">
          min API {a.min_sdk ?? "—"} · target API {a.target_sdk ?? "—"}
        </span>
      </Fact>
      <Fact label="Manifest flags">
        {marks.length > 0 ? (
          <span className="flex flex-wrap justify-end gap-1">
            {marks.map((m) => (
              <Badge key={m} tone={m === "debuggable" || m === "testOnly" ? "danger" : "outline"} mono>
                {m}
              </Badge>
            ))}
          </span>
        ) : (
          "None of note"
        )}
      </Fact>
      <Fact label="Signature">
        {signing.schemes.length > 0 ? (
          <span className="font-mono">{signing.schemes.join(" + ")}</span>
        ) : (
          <Badge tone="danger">not signed</Badge>
        )}
      </Fact>
      <Fact label="Signed by">
        {cert ? (
          <span title={`SHA-256 ${cert.sha256}`}>
            <span className="font-mono">{cert.subject}</span>
            <span className="block text-fg-subtle">
              {cert.key_type} {cert.key_bits || ""} · {cert.signature_hash || "unknown hash"} · until {cert.not_after}
            </span>
          </span>
        ) : (
          "—"
        )}
      </Fact>
      <Fact label="Analysed">
        {absoluteTime(a.created_at)}
        {a.uploaded_by_name && <span className="text-fg-subtle"> · {a.uploaded_by_name}</span>}
      </Fact>
      <Fact label="Read">
        <span className="tabular-nums">
          {a.report.files_scanned} of {a.report.files} files · {a.report.dex_files} DEX
          {a.report.native_abis.length > 0 && ` · native: ${a.report.native_abis.join(", ")}`}
        </span>
      </Fact>
    </dl>
  );
}

const PROFILE: Record<string, string> = {
  none: "No profile (an App Store build)",
  app_store: "App Store",
  ad_hoc: "Ad hoc",
  enterprise: "Enterprise",
  development: "Development",
};

/** The same facts for an iOS app, whose report has another shape. */
function IosFacts({ analysis: a }: { analysis: ApkAnalysisDetail }) {
  const r = a.report as unknown as IosReport;
  const signing = r.signing ?? { profile: "none", profile_name: "", team: "", expires: "", devices: 0, signed: false };
  const binary = r.binary ?? { architectures: [], position_independent: false, encrypted: false, libraries: [] };
  return (
    <dl className="grid divide-y divide-border rounded-[var(--radius-md)] border border-border text-xs sm:grid-cols-2 sm:divide-x sm:[&>div:nth-child(-n+2)]:border-t-0 sm:[&>div:nth-child(odd)]:border-l-0">
      <Fact label="File">
        <span className="font-mono">{a.filename}</span> · {fileSize(a.size)}
      </Fact>
      <Fact label="SHA-256">
        <span className="font-mono" title={a.sha256}>
          {a.sha256.slice(0, 16)}…
        </span>
      </Fact>
      <Fact label="iOS versions">
        <span className="font-mono tabular-nums">
          min iOS {r.minimum_os || "—"}
          {r.built_with_sdk && ` · built with ${r.built_with_sdk}`}
        </span>
      </Fact>
      <Fact label="Executable">
        <span className="flex flex-wrap justify-end gap-1">
          {(binary.architectures ?? []).map((arch) => (
            <Badge key={arch} tone="outline" mono>
              {arch}
            </Badge>
          ))}
          {binary.encrypted && (
            <Badge tone="danger" title="An App Store download: its code could not be read. Upload the build your team made.">
              encrypted — not read
            </Badge>
          )}
        </span>
      </Fact>
      <Fact label="Signature">
        {signing.signed ? PROFILE[signing.profile] ?? signing.profile : <Badge tone="danger">not signed</Badge>}
        {signing.profile === "development" && (
          <Badge tone="danger" className="ml-1.5">
            debuggable
          </Badge>
        )}
      </Fact>
      <Fact label="Signed for">
        {signing.team || signing.profile_name ? (
          <span>
            {signing.team || "—"}
            <span className="block text-fg-subtle">
              {signing.profile_name}
              {signing.devices > 0 && ` · ${signing.devices} device${signing.devices === 1 ? "" : "s"}`}
              {signing.expires && ` · until ${signing.expires.slice(0, 10)}`}
            </span>
          </span>
        ) : (
          "—"
        )}
      </Fact>
      <Fact label="Analysed">
        {absoluteTime(a.created_at)}
        {a.uploaded_by_name && <span className="text-fg-subtle"> · {a.uploaded_by_name}</span>}
      </Fact>
      <Fact label="Read">
        <span className="tabular-nums">
          {r.files_scanned ?? 0} files
          {r.review && ` · ${r.review.strings} strings of the executable kept for review`}
        </span>
      </Fact>
    </dl>
  );
}

/** What an iOS app is made of and exposes — for the tester, not findings. */
function IosSurface({ analysis: a }: { analysis: ApkAnalysisDetail }) {
  const r = a.report as unknown as IosReport;
  const frameworks = r.frameworks ?? [];
  const hosts = r.hosts ?? [];
  const cleartext = r.cleartext_hosts ?? [];
  return (
    <div className="space-y-2">
      <Fold title="URL schemes the app answers" count={(r.url_schemes ?? []).length}>
        <MonoList items={(r.url_schemes ?? []).map((s) => `${s}://`)} empty="The app declares no URL scheme of its own." />
      </Fold>
      <Fold title="Entitlements" count={(r.entitlements ?? []).length}>
        <MonoList items={r.entitlements ?? []} empty="No entitlements were read from the signature." />
      </Fold>
      <Fold title="Frameworks bundled" count={frameworks.length}>
        {frameworks.length === 0 ? (
          <p className="px-3 py-2 text-xs text-fg-muted">The app bundles no framework of its own.</p>
        ) : (
          <ul className="divide-y divide-border">
            {frameworks.map((f) => (
              <li key={f.name} className="flex items-start justify-between gap-3 px-3 py-1.5 font-mono text-xs" title={f.id}>
                <span className="[overflow-wrap:anywhere] text-fg-muted">{f.name}</span>
                <span className="shrink-0 tabular-nums text-fg">{f.version || "—"}</span>
              </li>
            ))}
          </ul>
        )}
      </Fold>
      <Fold title="Asks the user's permission for" count={(r.asks_permission_for ?? []).length}>
        <MonoList items={r.asks_permission_for ?? []} empty="The app asks for no permission." />
      </Fold>
      <Fold title="Hosts named in the app" count={hosts.length}>
        <MonoList
          items={hosts}
          empty="No host names were found in the app's files."
          mark={(h) => (cleartext.includes(h) ? "http://" : null)}
        />
      </Fold>
    </div>
  );
}

function Checks({ analysis: a }: { analysis: ApkAnalysisDetail }) {
  const names = [...CHECK_ORDER.filter((n) => n in a.checks), ...Object.keys(a.checks).filter((n) => !CHECK_ORDER.includes(n))];
  return (
    <section aria-label="Checks" className="rounded-[var(--radius-md)] border border-border">
      <header className="border-b border-border px-3 py-2">
        <span className="label-mono">Checks</span>
      </header>
      <ul className="divide-y divide-border text-xs">
        {names.map((name) => {
          const c = a.checks[name]!;
          const meta = APK_CHECK[name];
          return (
            <li key={name} className="flex items-start justify-between gap-3 px-3 py-2">
              <div className="min-w-0">
                <div className="text-sm text-fg">{meta?.label ?? name}</div>
                <div className="text-fg-subtle">{meta?.hint}</div>
                {!c.complete && c.detail && <div className="mt-1 text-fg-muted">Incomplete: {c.detail}</div>}
                {c.notes.map((n) => (
                  <div key={n} className="mt-1 text-fg-muted">
                    {n}
                  </div>
                ))}
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <span className="font-mono tabular-nums text-fg-muted">
                  {c.findings} finding{c.findings === 1 ? "" : "s"}
                </span>
                {c.skipped ? (
                  // Nothing to check against: neither clean nor failed.
                  <Badge tone="outline">not checked</Badge>
                ) : c.sampled ? (
                  // A review of chosen code: what it found, not everything there is.
                  <Badge tone="outline">chosen code</Badge>
                ) : c.complete ? (
                  <Badge tone="outline">
                    <Check /> complete
                  </Badge>
                ) : (
                  <Badge tone="danger">
                    <TriangleAlert /> incomplete
                  </Badge>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** What the app is made of and exposes — for the tester, not findings:
 *  exported components, the libraries it bundles (what the CVE check matched),
 *  permissions, and the hosts its files name. */
function Surface({ analysis: a }: { analysis: ApkAnalysisDetail }) {
  const r = a.report;
  const exported = r.components.filter((c) => c.exported && c.enabled);
  return (
    <div className="space-y-2">
      <Fold title="Exported components" count={exported.length} of={r.component_count}>
        {exported.length === 0 ? (
          <p className="px-3 py-2 text-xs text-fg-muted">No component is exported to other apps.</p>
        ) : (
          <ul className="divide-y divide-border">
            {exported.map((c) => (
              <ComponentRow key={`${c.kind}:${c.name}`} component={c} />
            ))}
          </ul>
        )}
      </Fold>
      <Fold title="Libraries identified" count={r.library_count ?? 0}>
        {(r.libraries ?? []).length === 0 ? (
          <p className="px-3 py-2 text-xs text-fg-muted">
            No library with a version marker was identified in this APK.
          </p>
        ) : (
          <ul className="divide-y divide-border">
            {(r.libraries ?? []).map((lib) => (
              <li
                key={`${lib.name}@${lib.version}`}
                className="flex items-start justify-between gap-3 px-3 py-1.5 font-mono text-xs"
                title={`Identified from ${lib.source}`}
              >
                <span className="[overflow-wrap:anywhere] text-fg-muted">{lib.name}</span>
                <span className="shrink-0 tabular-nums text-fg">{lib.version}</span>
              </li>
            ))}
          </ul>
        )}
      </Fold>
      <Fold title="Permissions requested" count={r.permissions.length}>
        <MonoList items={r.permissions} empty="The app requests no permissions." />
      </Fold>
      <Fold title="Hosts named in the app" count={r.host_count}>
        <MonoList
          items={r.hosts}
          empty="No host names were found in the app's files."
          mark={(h) => (r.cleartext_hosts.includes(h) ? "http://" : null)}
        />
      </Fold>
    </div>
  );
}

function Fold({ title, count, of, children }: { title: string; count: number; of?: number; children: ReactNode }) {
  return (
    <details className="group rounded-[var(--radius-md)] border border-border">
      <summary className="flex cursor-pointer items-baseline justify-between gap-2 px-3 py-2 marker:text-fg-subtle">
        <span className="label-mono">{title}</span>
        <span className="font-mono text-xs tabular-nums text-fg-muted">
          {count}
          {of !== undefined && of !== count && ` of ${of}`}
        </span>
      </summary>
      <div className="max-h-64 overflow-auto border-t border-border">{children}</div>
    </details>
  );
}

function ComponentRow({ component: c }: { component: ApkComponent }) {
  return (
    <li className="flex items-start justify-between gap-3 px-3 py-1.5 text-xs">
      <div className="min-w-0">
        <span className="font-mono [overflow-wrap:anywhere] text-fg">{c.name}</span>
        {c.schemes.length > 0 && <span className="ml-1.5 font-mono text-fg-subtle">{c.schemes.map((s) => `${s}://`).join(" ")}</span>}
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        {c.launcher && (
          <Badge tone="outline" mono>
            launcher
          </Badge>
        )}
        <Badge tone="outline" mono>
          {c.kind}
        </Badge>
        <span className="font-mono text-fg-subtle" title={c.permission ? "Callers must hold this permission" : undefined}>
          {c.permission ? c.permission.split(".").pop() : "no permission"}
        </span>
      </div>
    </li>
  );
}

function MonoList({ items, empty, mark }: { items: string[]; empty: string; mark?: (item: string) => string | null }) {
  if (items.length === 0) return <p className="px-3 py-2 text-xs text-fg-muted">{empty}</p>;
  return (
    <ul className="divide-y divide-border">
      {items.map((item) => {
        const m = mark?.(item);
        return (
          <li key={item} className="flex items-center justify-between gap-3 px-3 py-1.5 font-mono text-xs text-fg-muted">
            <span className="[overflow-wrap:anywhere]">{item}</span>
            {m && (
              <Badge tone="danger" mono>
                {m}
              </Badge>
            )}
          </li>
        );
      })}
    </ul>
  );
}
