import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  BadgeCheck,
  CircleCheck,
  Database,
  FileKey2,
  KeyRound,
  Package,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useRef, useState, type ReactNode } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Panel,
  PanelBody,
  PanelHeader,
  StatusDot,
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
import type { LicenseState, LicenseStatus, OfflineBundle, OfflineStatus } from "@/lib/types_ext";
import { uploadInPieces, uploadProgressLabel, type UploadProgress } from "@/lib/upload";

/* Entitlement state, expressed by shape and text — never hue alone. Error
   states borrow the base danger color; grace stays chromatically calm (the
   design system reserves semantic hues for finding severity). */
const STATE: Record<
  LicenseState,
  { label: string; dot: "accent" | "neutral" | "danger" | "pending"; badge: "accent" | "outline" | "danger" }
> = {
  valid: { label: "Licensed", dot: "accent", badge: "accent" },
  grace: { label: "Grace period", dot: "pending", badge: "outline" },
  expired: { label: "Expired", dot: "danger", badge: "danger" },
  invalid: { label: "Invalid", dot: "danger", badge: "danger" },
  unlicensed: { label: "Unlicensed", dot: "neutral", badge: "outline" },
};

const MODULES: { key: string; label: string; hint: string }[] = [
  { key: "scanning", label: "Scanning", hint: "Plan and run approved scans" },
  { key: "focus", label: "Focus", hint: "Spec-driven function catalog" },
  { key: "reporting", label: "Reporting", hint: "Generate reports and exports" },
];

const KIND_LABEL: Record<string, string> = {
  nvd_cve: "NVD CVE feed",
  nuclei_templates: "Nuclei templates",
  cwe_owasp: "CWE / OWASP mappings",
};

function fmtDate(iso: string | null): string {
  if (!iso) return "—";
  // Noon avoids a DST/UTC off-by-one when formatting a bare calendar date.
  return new Date(`${iso}T12:00:00`).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function OfflinePage() {
  const { can } = useAuth();
  const canManage = can("system:manage");

  const status = useQuery({
    queryKey: ["offline"],
    queryFn: () => api.get<OfflineStatus>("/system/offline"),
  });
  const bundles = useQuery({
    queryKey: ["offline-bundles"],
    queryFn: () => api.get<OfflineBundle[]>("/system/bundles"),
  });

  const data = status.data;

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Licensing & Offline"
        description="Entitlement and vulnerability content, verified offline against the vendor's signature. RiftScope never phones home: updates arrive as signed bundles, and the license is a signed file."
        actions={
          data?.air_gapped ? (
            <Badge tone="outline" mono>
              <ShieldCheck /> air-gapped
            </Badge>
          ) : undefined
        }
      />
      <PageBody className="space-y-4">
        {status.isError ? (
          <Panel>
            <ErrorState message={(status.error as Error).message} onRetry={() => void status.refetch()} />
          </Panel>
        ) : (
          <>
            {/* Status strip */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <StatTile
                label="License"
                loading={status.isPending}
                value={
                  data && (
                    <span className="flex items-center gap-2">
                      <StatusDot tone={STATE[data.license.state].dot} label={STATE[data.license.state].label} />
                    </span>
                  )
                }
                sub={data?.license.org ?? "Running open — no license installed"}
              />
              <StatTile
                label="Targets in use"
                loading={status.isPending}
                value={
                  data && (
                    <span className="font-mono tabular-nums">
                      {data.license.targets_used}
                      <span className="text-fg-subtle">
                        {" / "}
                        {!data.license.target_cap ? "∞" : data.license.target_cap}
                      </span>
                    </span>
                  )
                }
                sub={
                  data?.license.target_cap ? (
                    <CapacityBar used={data.license.targets_used} cap={data.license.target_cap} />
                  ) : (
                    "No cap enforced"
                  )
                }
              />
              <StatTile
                label="Content bundle"
                loading={status.isPending}
                value={
                  data && (
                    <span className="font-mono tabular-nums">{data.active_bundle?.bundle_version ?? "None"}</span>
                  )
                }
                sub={
                  data?.active_bundle
                    ? `Dated ${fmtDate(data.active_bundle.bundle_date)}`
                    : "Import a signed bundle to load content"
                }
              />
            </div>

            {/* License */}
            <Panel>
              <PanelHeader
                eyebrow="Entitlement"
                title="License"
                actions={
                  canManage && (
                    <UploadButton
                      label="Install license"
                      accept=".riftlicense,application/json,.json"
                      path="/system/license"
                      queryKeys={[["offline"]]}
                      successTone="license"
                    />
                  )
                }
              />
              {status.isPending ? (
                <PanelBody>
                  <TableSkeleton rows={2} cols={2} />
                </PanelBody>
              ) : data && data.license.installed ? (
                <LicenseDetails license={data.license} />
              ) : (
                <PanelBody>
                  <EmptyState
                    icon={FileKey2}
                    title="No license installed"
                    description="RiftScope runs open without a license (development / trial). Install a signed license to enforce the target cap, module entitlements and expiry."
                  />
                </PanelBody>
              )}
            </Panel>

            {/* Content bundles */}
            <Panel>
              <PanelHeader
                eyebrow="Offline content"
                title="Content bundles"
                actions={
                  canManage && (
                    <UploadButton
                      label="Import bundle"
                      accept=".riftbundle,.gz,application/gzip"
                      path="/system/bundles"
                      queryKeys={[["offline"], ["offline-bundles"]]}
                      successTone="bundle"
                    />
                  )
                }
              />
              {data?.active_bundle && <ActiveBundle bundle={data.active_bundle} />}
              {bundles.isPending ? (
                <PanelBody>
                  <TableSkeleton rows={2} cols={4} />
                </PanelBody>
              ) : bundles.isError ? (
                <ErrorState message={(bundles.error as Error).message} onRetry={() => void bundles.refetch()} />
              ) : (bundles.data?.length ?? 0) === 0 ? (
                <PanelBody>
                  <EmptyState
                    icon={Package}
                    title="No bundles imported"
                    description="A bundle packs NVD CVE feeds, Nuclei templates and CWE/OWASP mappings into a dated, Ed25519-signed archive. Import verifies the signature, rejects downgrades and re-hashes every file."
                  />
                </PanelBody>
              ) : (
                <Table className="@max-2xl:[&_tr>*:nth-child(3)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(2)]:hidden" framed={false}>
                  <Thead>
                    <Tr>
                      <Th>Version</Th>
                      <Th>Content</Th>
                      <Th className="w-40">Signing key</Th>
                      <Th>Imported</Th>
                      <Th className="w-20 text-right">State</Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {bundles.data!.map((b) => (
                      <Tr key={b.id}>
                        <Td>
                          <div className="font-mono text-sm tabular-nums text-fg">{b.bundle_version}</div>
                          <div className="font-mono text-2xs text-fg-subtle">{fmtDate(b.bundle_date)}</div>
                        </Td>
                        <Td>
                          <div className="flex flex-wrap gap-1">
                            {b.kinds.map((k) => (
                              <Badge key={k} tone="outline">
                                {KIND_LABEL[k] ?? k}
                                <span className="ml-1 font-mono tabular-nums text-fg-subtle">{b.counts[k] ?? 0}</span>
                              </Badge>
                            ))}
                          </div>
                        </Td>
                        <Td>
                          <span className="font-mono text-2xs text-fg-subtle" title={`sha256 ${b.sha256}`}>
                            {b.key_id}
                          </span>
                        </Td>
                        <Td>
                          <span className="text-xs text-fg-muted">{relativeTime(b.created_at)}</span>
                        </Td>
                        <Td className="text-right">
                          {b.active ? (
                            <Badge tone="accent" mono>
                              <CircleCheck /> active
                            </Badge>
                          ) : (
                            <Badge tone="outline" mono>
                              superseded
                            </Badge>
                          )}
                        </Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
              )}
            </Panel>

            {/* Trust root */}
            {data && <TrustRoot status={data} />}
          </>
        )}
      </PageBody>
    </div>
  );
}

/* ── pieces ──────────────────────────────────────────────────────────────── */

function StatTile({
  label,
  value,
  sub,
  loading,
}: {
  label: string;
  value: ReactNode;
  sub: ReactNode;
  loading?: boolean;
}) {
  return (
    <Panel className="px-3.5 py-3">
      <div className="label-mono mb-2">{label}</div>
      <div className="text-lg font-semibold text-fg">{loading ? <span className="text-fg-subtle">—</span> : value}</div>
      <div className="mt-1 truncate text-xs text-fg-muted">{loading ? "" : sub}</div>
    </Panel>
  );
}

function CapacityBar({ used, cap }: { used: number; cap: number }) {
  const pct = cap > 0 ? Math.min(100, Math.round((used / cap) * 100)) : 0;
  const full = used >= cap;
  return (
    <span className="flex items-center gap-2">
      <span className="h-1 flex-1 overflow-hidden rounded-full bg-surface-active" aria-hidden>
        <span
          className="block h-full rounded-full"
          style={{ width: `${pct}%`, background: full ? "var(--danger)" : "var(--accent)" }}
        />
      </span>
      <span className="font-mono text-2xs tabular-nums text-fg-subtle">{pct}%</span>
    </span>
  );
}

function LicenseDetails({ license }: { license: LicenseStatus }) {
  const s = STATE[license.state];
  const licensedModules = license.modules.length === 0 ? MODULES.map((m) => m.key) : license.modules;
  const warn = license.state === "grace" || license.state === "expired";
  return (
    <PanelBody className="space-y-3.5">
      {/* Expiry / grace callout */}
      <div
        className={
          warn
            ? "flex items-start gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3"
            : "flex items-start gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3"
        }
      >
        {warn ? (
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-fg-muted" />
        ) : (
          <BadgeCheck className="mt-0.5 size-4 shrink-0 text-accent-text" />
        )}
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Badge tone={s.badge} mono>
              {s.label}
            </Badge>
            {license.state === "grace" && license.grace_days_left != null && (
              <span className="text-xs text-fg-muted">
                {license.grace_days_left} day{license.grace_days_left === 1 ? "" : "s"} of offline grace left
              </span>
            )}
            {license.state === "valid" && license.days_to_expiry != null && (
              <span className="text-xs text-fg-muted">expires in {license.days_to_expiry} days</span>
            )}
          </div>
          <p className="mt-1 text-sm text-fg-muted">{license.message}</p>
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
        <Detail label="Organization" value={license.org ?? "—"} />
        <Detail label="License ID" value={<span className="font-mono text-xs">{license.license_id ?? "—"}</span>} />
        <Detail label="Issued" value={fmtDate(license.issued_at)} />
        <Detail label="Expires" value={fmtDate(license.expires_at)} />
      </dl>

      <div>
        <div className="label-mono mb-1.5">Modules</div>
        <div className="flex flex-wrap gap-1.5">
          {MODULES.map((m) => {
            const on = licensedModules.includes(m.key);
            return (
              <Badge key={m.key} tone={on ? "accent" : "outline"} title={m.hint}>
                {on && <CircleCheck />}
                {m.label}
              </Badge>
            );
          })}
          {license.modules.length === 0 && <span className="self-center text-xs text-fg-subtle">(all modules)</span>}
        </div>
      </div>
    </PanelBody>
  );
}

function ActiveBundle({ bundle }: { bundle: OfflineBundle }) {
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-border bg-bg-subtle px-3.5 py-2.5">
      <div className="flex items-center gap-2">
        <Database className="size-4 text-fg-muted" />
        <span className="label-mono">Active</span>
        <span className="font-mono text-sm tabular-nums text-fg">{bundle.bundle_version}</span>
      </div>
      {bundle.kinds.map((k) => (
        <span key={k} className="text-xs text-fg-muted">
          {KIND_LABEL[k] ?? k}
          <span className="ml-1 font-mono tabular-nums text-fg">{bundle.counts[k] ?? 0}</span>
        </span>
      ))}
      <span className="ml-auto font-mono text-2xs text-fg-subtle" title={`sha256 ${bundle.sha256}`}>
        sha256 {bundle.sha256.slice(0, 16)}…
      </span>
    </div>
  );
}

function TrustRoot({ status }: { status: OfflineStatus }) {
  return (
    <Panel>
      <PanelHeader eyebrow="Trust root" title="Vendor signing key" />
      <PanelBody className="space-y-3">
        <div className="flex items-center gap-2.5">
          <KeyRound className="size-4 shrink-0 text-fg-muted" />
          <div>
            <div className="font-mono text-sm text-fg">{status.vendor_key_id}</div>
            <div className="text-xs text-fg-subtle">
              Ed25519 public key fingerprint — every bundle and license must verify against it.
            </div>
          </div>
        </div>
        {status.dev_vendor_key && (
          <p className="flex items-start gap-2 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-danger" />
            <span>
              This is the bundled <strong>development</strong> key. Production refuses to start on it — set
              <code className="mx-1 rounded bg-surface-active px-1 font-mono text-xs">RS_VENDOR_PUBLIC_KEY</code>
              to your real vendor key, whose private half lives in a KMS/HSM.
            </span>
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

function Detail({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div>
      <dt className="label-mono mb-1">{label}</dt>
      <dd className="text-sm text-fg">{value}</dd>
    </div>
  );
}

function UploadButton({
  label,
  accept,
  path,
  queryKeys,
  successTone,
}: {
  label: string;
  accept: string;
  path: string;
  queryKeys: string[][];
  successTone: "license" | "bundle";
}) {
  const qc = useQueryClient();
  const ref = useRef<HTMLInputElement>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);

  const upload = useMutation({
    // A license is a few kilobytes. A bundle can be gigabytes, so it goes in
    // pieces: no single request is big or slow enough for a proxy to end it.
    mutationFn: (file: File): Promise<LicenseStatus | OfflineBundle> =>
      successTone === "bundle"
        ? uploadInPieces<OfflineBundle>("bundle", path, file, setProgress)
        : api.postFile<LicenseStatus>(path, file),
    onSettled: () => setProgress(null),
    onSuccess: (res) => {
      for (const key of queryKeys) qc.invalidateQueries({ queryKey: key });
      if (successTone === "license") {
        const l = res as LicenseStatus;
        toast(`License installed for ${l.org ?? "organization"}`, {
          tone: l.state === "expired" ? "error" : "success",
          description: l.message,
        });
      } else {
        const b = res as OfflineBundle;
        toast(`Bundle ${b.bundle_version} imported`, {
          tone: "success",
          description: "Signature verified; content installed and marked active.",
        });
      }
    },
    onError: (e) =>
      toast("Rejected", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <>
      <input
        ref={ref}
        type="file"
        accept={accept}
        className="hidden"
        onChange={(ev) => {
          const f = ev.target.files?.[0];
          if (f) upload.mutate(f);
          ev.target.value = "";
        }}
      />
      <Button variant="secondary" size="sm" loading={upload.isPending} onClick={() => ref.current?.click()}>
        <Upload />{" "}
        {progress === null
          ? label
          : progress.phase === "uploading"
            ? `Uploading ${uploadProgressLabel(progress)}`
            : "Verifying and importing…"}
      </Button>
    </>
  );
}
