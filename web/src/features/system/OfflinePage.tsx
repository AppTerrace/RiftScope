import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  BadgeCheck,
  CircleCheck,
  CircleDashed,
  Database,
  InfinityIcon,
  KeyRound,
  Package,
  RefreshCw,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  CopyField,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  InfoTip,
  Panel,
  PanelBody,
  PanelHeader,
  Segmented,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
  UsageBar,
  UsageMeter,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { ActivationPanel } from "@/features/licensing/ActivationPanel";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { addOnLabel, days, EDITION_RANK, FEATURES, LIMITS, neededLabel, TERM_LABEL } from "@/features/licensing/editions";
import { InstallLicense } from "@/features/licensing/InstallLicense";
import { awaitsActivation, useActivation } from "@/features/licensing/license";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { calendarDate, dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type {
  DefinitionPackage,
  DefinitionsCheck,
  DefinitionsImport,
  EntitlementState,
  Entitlements,
  LicenseStatus,
  OfflineBundle,
  OfflineStatus,
  UpdateMode,
  UpdateStatus,
} from "@/lib/types_ext";
import { uploadInPieces, uploadProgressLabel, type UploadProgress } from "@/lib/upload";

/* Entitlement state, expressed by shape and text — never hue alone. Error
   states borrow the base danger color; grace stays chromatically calm (the
   design system reserves semantic hues for finding severity). */
const STATE: Record<
  EntitlementState,
  { label: string; dot: "accent" | "neutral" | "danger" | "pending"; badge: "accent" | "outline" | "danger" }
> = {
  valid: { label: "Licensed", dot: "accent", badge: "accent" },
  grace: { label: "Grace period", dot: "pending", badge: "outline" },
  expired: { label: "Expired", dot: "danger", badge: "danger" },
  invalid: { label: "Invalid", dot: "danger", badge: "danger" },
  unactivated: { label: "Not activated", dot: "danger", badge: "danger" },
  unlicensed: { label: "Unlicensed", dot: "neutral", badge: "outline" },
};

/** The license's state as the page shows it: once its activation is overdue
 *  it is not in force, whatever its own dates say. */
function shownState(l: LicenseStatus): EntitlementState {
  return l.activation === "overdue" ? "unactivated" : l.state;
}

const KIND_LABEL: Record<string, string> = {
  nvd_cve: "NVD CVE feed",
  nuclei_templates: "Nuclei templates",
  cwe_owasp: "CWE / OWASP mappings",
};

/** What RiftScope tells the vendor's Update Server, in every mode that asks it
 *  anything (docs/licensing.md §10). */
const SENT =
  "the license and the installation ID, the RiftScope version, the installed definition versions, the codes of any refusals and whether the check was scheduled; never targets, scans or findings";

/** The page's opening statement: when the vendor is contacted and what is
 *  sent, true for the mode in force. */
function vendorContact(online: boolean, mode: UpdateMode, hours: number): string {
  if (!online) {
    return "The edition this install runs and the vulnerability content it uses, both verified offline against the vendor's signature. RiftScope never phones home: definitions arrive as signed bundles, and the license is a signed file or key.";
  }
  const verified =
    "The edition this install runs and the vulnerability content it uses, both verified here against the vendor's signature.";
  if (mode === "automatic") {
    return `${verified} An administrator switched on automatic updates: RiftScope asks the vendor's Update Server for new definitions about every ${hoursLabel(hours)} with nobody asking, and whenever an administrator checks for updates or activates the license. It sends ${SENT}. Bundles and license files work without it.`;
  }
  if (mode === "off") {
    return `${verified} Checking the vendor's Update Server for definitions is switched off: they arrive as signed bundles. RiftScope contacts that server only when an administrator asks to activate the license online, and then sends the license, the installation ID and the RiftScope version; never targets, scans or findings.`;
  }
  return `${verified} RiftScope contacts the vendor's Update Server only when an administrator asks, to activate the license or check for definitions; it sends ${SENT}. Bundles and license files work without it.`;
}

/** The same, in a line: when the vendor is contacted. vendorContact() is
 *  behind the ⓘ beside the title. */
function vendorSummary(online: boolean, mode: UpdateMode, hours: number): string {
  if (!online) return "Verified offline against the vendor's signature — RiftScope never phones home.";
  if (mode === "automatic") {
    return `Automatic updates: RiftScope asks the vendor's Update Server for definitions about every ${hoursLabel(hours)}.`;
  }
  if (mode === "off") return "Update checks are off: definitions arrive as signed bundles.";
  return "RiftScope contacts the vendor's Update Server only when an administrator asks.";
}

function hoursLabel(hours: number): string {
  return hours === 1 ? "hour" : `${hours} hours`;
}

/** The edition tile's second line: how long the license runs. */
function termLine(l: LicenseStatus): string {
  if (!l.installed) return "No license installed";
  const state = shownState(l);
  if (state === "unactivated") return "Running as Community until activated";
  if (state === "expired" || state === "invalid") return "Running as Community";
  if (state === "grace") return `Expired · ${days(l.grace_days_left ?? 0)} of grace left`;
  if (l.activation === "pending" && l.activation_days_left != null) {
    return `Activate within ${days(l.activation_days_left)}`;
  }
  if (l.term === "perpetual") return "Perpetual · never expires";
  const term = l.term ? TERM_LABEL[l.term] : "License";
  return l.expires_at ? `${term} · until ${calendarDate(l.expires_at)}` : term;
}

export function OfflinePage() {
  const { can } = useAuth();
  const canManage = can("system:manage");
  const ent = useEntitlements();

  const status = useQuery({
    queryKey: ["offline"],
    queryFn: () => api.get<OfflineStatus>("/system/offline"),
  });
  const bundles = useQuery({
    queryKey: ["offline-bundles"],
    queryFn: () => api.get<OfflineBundle[]>("/system/bundles"),
  });
  const definitions = useQuery({
    queryKey: ["definitions"],
    queryFn: () => api.get<DefinitionPackage[]>("/system/definitions"),
  });
  const inUse = (definitions.data ?? []).filter((r) => r.active);
  // What the last package bundle imported here, or the last check of the
  // Update Server, did, package by package.
  const [imported, setImported] = useState<DefinitionsImport | DefinitionsCheck | null>(null);
  const activation = useActivation({ enabled: canManage });
  const updates = useQuery({
    queryKey: ["definition-updates"],
    queryFn: () => api.get<UpdateStatus>("/system/definitions/updates"),
    enabled: canManage,
    // An automatic check happens with nobody on the page: look again each minute.
    refetchInterval: (q) => (q.state.data?.mode === "automatic" ? 60_000 : false),
  });

  const data = status.data;
  const online = data?.online_updates ?? false;
  // A server from before the update settings checks only when asked.
  const mode: UpdateMode = !online ? "off" : (updates.data?.mode ?? data?.update_mode ?? "manual");
  const intervalHours = updates.data?.interval_hours ?? data?.update_interval_hours ?? 6;

  // A check that ran while the page was open (an automatic one, or another
  // administrator's) may have installed something: read the packages again.
  const qc = useQueryClient();
  const lastCheck = updates.data?.last_check_at;
  const seenCheck = useRef<string | null | undefined>(undefined);
  useEffect(() => {
    if (lastCheck === undefined) return;
    if (seenCheck.current !== undefined && seenCheck.current !== lastCheck) {
      for (const key of DEFINITION_QUERIES) qc.invalidateQueries({ queryKey: key });
    }
    seenCheck.current = lastCheck;
  }, [lastCheck, qc]);

  const license = data?.license;
  const activationState = activation.data?.status ?? license?.activation;
  const shown = license ? STATE[shownState(license)] : null;
  const targets = ent.data?.limits.active_targets ?? {
    used: license?.targets_used ?? 0,
    max: license?.target_cap ?? 0,
  };

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Licensing & Offline"
        description={vendorSummary(online, mode, intervalHours)}
        info={vendorContact(online, mode, intervalHours)}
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
                label="Edition"
                loading={status.isPending}
                value={
                  license &&
                  shown && (
                    <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      {license.edition_label}
                      <StatusDot tone={shown.dot} label={shown.label} />
                    </span>
                  )
                }
                sub={license ? termLine(license) : ""}
              />
              <StatTile
                label="Active targets"
                loading={status.isPending}
                value={
                  <span className="font-mono tabular-nums">
                    {targets.used}
                    <span className="text-fg-subtle">
                      {" / "}
                      {targets.max > 0 ? targets.max : "∞"}
                    </span>
                  </span>
                }
                sub={targets.max > 0 ? <UsageBar used={targets.used} max={targets.max} /> : "No limit"}
              />
              {inUse.length > 0 ? (
                // Definition packages are what this install runs on; a v1
                // bundle, if there is one, is listed with the bundles below.
                <StatTile
                  label="Definitions"
                  loading={status.isPending}
                  value={<span className="font-mono tabular-nums">{plural(inUse.length, "package")}</span>}
                  sub={`Newest released ${calendarDate(inUse.map((r) => r.released_at).sort().at(-1)!)}`}
                />
              ) : (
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
                      ? `Dated ${calendarDate(data.active_bundle.bundle_date)}`
                      : "Import a signed bundle to load content"
                  }
                />
              )}
            </div>

            {/* License */}
            <Panel>
              <PanelHeader eyebrow="Entitlement" title="License" actions={canManage && <InstallLicense />} />
              {status.isPending || !license ? (
                <PanelBody>
                  <TableSkeleton rows={2} cols={2} />
                </PanelBody>
              ) : (
                <LicenseDetails license={license} />
              )}
            </Panel>

            {/* Binding the license to this installation, while that is still to do */}
            {license && canManage && awaitsActivation(activationState) && <ActivationPanel license={license} />}

            {/* What the edition in force includes */}
            {license && <EditionPanel license={license} ent={ent.data} />}

            {/* This installation, for binding an offline license */}
            {data && (
              <Panel>
                <PanelHeader eyebrow="Installation" title="This installation" />
                <PanelBody className="space-y-2">
                  <CopyField label="Installation ID" value={data.installation_id} />
                  {activationState === "activated" ? (
                    <p className="flex items-center gap-1.5 text-xs text-fg-muted">
                      <BadgeCheck className="size-3.5 shrink-0 text-accent-text" aria-hidden />
                      Activated for this installation
                    </p>
                  ) : (
                    <p className="text-xs text-fg-subtle">
                      Send this to your vendor to bind an offline license.
                      {license?.instance &&
                        (license.instance === data.installation_id
                          ? " The installed license is bound to it."
                          : ` The installed license is bound to ${license.instance}.`)}
                    </p>
                  )}
                </PanelBody>
              </Panel>
            )}

            {/* Definition packages: what a package bundle (v2) or the Update Server installed */}
            {((definitions.data?.length ?? 0) > 0 || imported || (canManage && online)) && (
              <DefinitionPackages
                rows={definitions.data ?? []}
                imported={imported}
                canCheck={canManage && mode !== "off"}
                settings={canManage && online && updates.data && <UpdateSettings status={updates.data} />}
                actions={
                  canManage &&
                  mode !== "off" && (
                    <>
                      <EditionBadge feature="content.updates" />
                      <CheckForUpdatesButton disabled={!ent.has("content.updates")} onChecked={setImported} />
                    </>
                  )
                }
              />
            )}

            {/* Content bundles */}
            <Panel>
              <PanelHeader
                eyebrow="Offline content"
                title="Bundles"
                info="A bundle is a dated, Ed25519-signed archive from the vendor. A package bundle carries definition packages (the CVE database, Nuclei templates, header rules, probe lists and APK rules), each installed on its own. A v1 bundle carries the CVE feed and Nuclei templates under one version. Import verifies the signature, rejects downgrades and re-hashes every file."
                actions={
                  canManage && (
                    <>
                      <EditionBadge feature="content.updates" />
                      <ImportBundleButton disabled={!ent.has("content.updates")} onPackages={setImported} />
                    </>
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
                    description={
                      (definitions.data?.length ?? 0) > 0
                        ? "Definition packages, above, came from a package bundle or from the vendor's Update Server."
                        : "Import a signed bundle to load content."
                    }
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
                          <div className="font-mono text-2xs text-fg-subtle">{calendarDate(b.bundle_date)}</div>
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
                          <span className="text-xs text-fg-muted">{dateTime(b.created_at)}</span>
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

/** The state of the license, then what it says about itself. */
function LicenseDetails({ license }: { license: LicenseStatus }) {
  const state = shownState(license);
  const s = STATE[state];
  const fallenBack = state === "expired" || state === "invalid" || state === "unactivated";
  const warn = state === "grace" || fallenBack;
  const perpetual = license.term === "perpetual";
  return (
    <PanelBody className="space-y-3.5">
      {/* State callout */}
      <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
        {warn ? (
          <AlertTriangle className={fallenBack ? "mt-0.5 size-4 shrink-0 text-danger" : "mt-0.5 size-4 shrink-0 text-fg-muted"} />
        ) : license.installed ? (
          <BadgeCheck className="mt-0.5 size-4 shrink-0 text-accent-text" />
        ) : (
          <KeyRound className="mt-0.5 size-4 shrink-0 text-fg-muted" />
        )}
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            {license.installed ? (
              <Badge tone={s.badge} mono>
                {s.label}
              </Badge>
            ) : (
              <Badge tone="outline" mono>
                Community
              </Badge>
            )}
            {license.installed && !fallenBack && license.term === "perpetual" && (
              <Badge tone="accent" mono>
                <InfinityIcon /> Perpetual
              </Badge>
            )}
            {license.installed && !fallenBack && license.term === "trial" && (
              <Badge tone="outline" mono>
                Trial
              </Badge>
            )}
            {fallenBack && <span className="text-xs text-fg-muted">running as Community</span>}
            {state === "grace" && license.grace_days_left != null && (
              <span className="text-xs text-fg-muted">{days(license.grace_days_left)} of grace left</span>
            )}
            {state === "valid" && !perpetual && license.days_to_expiry != null && (
              <span className="text-xs text-fg-muted">
                {license.term === "trial" ? "ends" : "expires"} in {license.days_to_expiry} day
                {license.days_to_expiry === 1 ? "" : "s"}
              </span>
            )}
          </div>
          <p className="mt-1 text-sm text-fg-muted">{license.message}</p>
          {!license.installed && (
            <p className="mt-1 text-sm text-fg-muted">
              Community is free, for evaluation and a single tester. Install a signed license to run
              Standard, Professional or Enterprise.
            </p>
          )}
          {state === "valid" && license.term === "trial" && (
            <p className="mt-1 text-xs text-fg-subtle">A trial marks every PDF and Word report.</p>
          )}
        </div>
      </div>

      {license.installed && (
        <>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
            <Detail label="Edition" value={license.edition_label} />
            <Detail label="Term" value={license.term ? TERM_LABEL[license.term] ?? license.term : "—"} />
            <Detail label="Organization" value={license.org ?? "—"} />
            <Detail label="License ID" value={<span className="font-mono text-xs">{license.license_id ?? "—"}</span>} />
            <Detail label="Issued" value={calendarDate(license.issued_at)} />
            <Detail label="Expires" value={perpetual ? "Never" : calendarDate(license.expires_at)} />
            <Detail label="Updates until" value={calendarDate(license.updates_until)} />
            <Detail
              label="Bound to"
              value={
                license.instance ? (
                  <span className="font-mono text-xs break-all">{license.instance}</span>
                ) : awaitsActivation(license.activation) ? (
                  "Not activated"
                ) : (
                  "Any installation"
                )
              }
            />
          </dl>
          <div>
            <div className="label-mono mb-1.5">Add-ons</div>
            {license.add_ons?.length ? (
              <div className="flex flex-wrap gap-1.5">
                {license.add_ons.map((a) => (
                  <Badge key={a} tone="accent">
                    <CircleCheck /> {addOnLabel(a)}
                  </Badge>
                ))}
              </div>
            ) : (
              <p className="text-sm text-fg-subtle">None</p>
            )}
          </div>
        </>
      )}
    </PanelBody>
  );
}

/** What the edition in force includes: its limits and how much of each is in
 *  use, and every feature, with the edition that adds the ones it lacks. */
function EditionPanel({ license, ent }: { license: LicenseStatus; ent: Entitlements | null }) {
  const limits = LIMITS.map((l) => {
    const u = ent?.limits[l.key];
    return {
      ...l,
      max: u?.max ?? license.limits?.[l.key] ?? 0,
      used: u?.used ?? (l.key === "active_targets" ? license.targets_used : null),
    };
  });
  const rank = ent ? (EDITION_RANK[ent.edition] ?? 0) : 0;
  return (
    <Panel>
      <PanelHeader eyebrow="Edition" title={`What ${license.edition_label} includes`} />
      <PanelBody className="space-y-4">
        <div className="grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
          {limits.map((l) =>
            l.used === null ? (
              <div key={l.key} className="space-y-1.5">
                <span className="label-mono">{l.label}</span>
                <div className="font-mono text-xs text-fg tabular-nums">{l.max > 0 ? `up to ${l.max}` : "No limit"}</div>
              </div>
            ) : (
              <UsageMeter key={l.key} label={l.label} used={l.used} max={l.max} />
            ),
          )}
        </div>

        {ent && (
          <div>
            <div className="label-mono mb-1.5">Features</div>
            <ul className="grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">
              {FEATURES.map((f) => {
                const on = ent.features.includes(f.key);
                const needs = ent.needs[f.key];
                return (
                  <li key={f.key} className="flex min-h-6 items-center gap-2 text-sm">
                    {on ? (
                      <CircleCheck className="size-3.5 shrink-0 text-accent-text" aria-hidden />
                    ) : (
                      <CircleDashed className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
                    )}
                    <span className={on ? "text-fg" : "text-fg-muted"}>
                      <span className="sr-only">{on ? "Included: " : "Not included: "}</span>
                      {f.label}
                    </span>
                    {!on && needs && (
                      <Badge tone="outline" mono className="ml-auto">
                        {/* Lacking a lower edition's feature: a trial, or a license from before editions. */}
                        {(EDITION_RANK[needs] ?? 0) <= rank
                          ? ent.term === "trial"
                            ? "not in a trial"
                            : "not included"
                          : neededLabel(f.key, needs)}
                      </Badge>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {license.installed && license.modules.length > 0 && (
          <p className="font-mono text-2xs text-fg-subtle">
            Modules for older builds: {license.modules.join(" · ")}
          </p>
        )}
      </PanelBody>
    </Panel>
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

const KEY_SOURCE: Record<string, string> = {
  built_in: "Built into this build. Configuration cannot replace it.",
  configured: "From RS_VENDOR_PUBLIC_KEY.",
  development: "The development key. Its private half is public.",
};

function TrustRoot({ status }: { status: OfflineStatus }) {
  // Older servers send only the first key's id.
  const keys =
    status.vendor_keys ?? (status.vendor_key_id ? [{ key_id: status.vendor_key_id, source: "configured" as const }] : []);
  return (
    <Panel>
      <PanelHeader
        eyebrow="Trust root"
        title="Vendor signing key"
        info="Ed25519 public key fingerprints. Every bundle and license must verify against one of them."
      />
      <PanelBody className="space-y-3">
        {keys.length === 0 ? (
          <div className="flex items-start gap-2.5">
            <KeyRound className="mt-0.5 size-4 shrink-0 text-fg-muted" />
            <div>
              <div className="text-sm text-fg">No vendor key is trusted</div>
              <div className="text-xs text-fg-subtle">
                Nothing can be verified, so no license installs and no bundle imports: RiftScope runs as Community. A
                release build has the vendor&rsquo;s key built in; a build from source takes it from
                <code className="mx-1 rounded bg-surface-active px-1 font-mono text-xs">RS_VENDOR_PUBLIC_KEY</code>.
              </div>
            </div>
          </div>
        ) : (
          keys.map((k) => (
            <div key={k.key_id} className="flex items-center gap-2.5">
              <KeyRound className="size-4 shrink-0 text-fg-muted" />
              <div>
                <div className="font-mono text-sm text-fg">{k.key_id}</div>
                <div className="text-xs text-fg-subtle">{KEY_SOURCE[k.source] ?? k.source}</div>
              </div>
            </div>
          ))
        )}
        {status.dev_vendor_key && (
          <p className="flex items-start gap-2 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-danger" />
            <span>
              The <strong>development</strong> key is trusted here, and anyone can sign a license with it. It is
              for development only: outside it, RiftScope refuses to start with
              <code className="mx-1 rounded bg-surface-active px-1 font-mono text-xs">RS_TRUST_DEV_VENDOR_KEY</code>
              set.
            </span>
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

function Detail({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="label-mono mb-1">{label}</dt>
      <dd className="text-sm text-fg">{value}</dd>
    </div>
  );
}

const OUTCOME: Record<string, { label: string; tone: "accent" | "outline" | "danger" }> = {
  installed: { label: "installed", tone: "accent" },
  unchanged: { label: "already installed", tone: "outline" },
  refused: { label: "refused", tone: "danger" },
};

const NOT_READ = { label: "not read yet", tone: "outline" } as const;

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** The definition packages this install has taken from the vendor, release by
 *  release, and what the last package bundle imported here, or the last check
 *  of the Update Server, did. Scan configuration shows which rules come from
 *  which release. */
function DefinitionPackages({
  rows,
  imported,
  canCheck,
  settings,
  actions,
}: {
  rows: DefinitionPackage[];
  imported: DefinitionsImport | DefinitionsCheck | null;
  /** Check for updates is offered: the empty panel may point at it. */
  canCheck?: boolean;
  /** How definitions are checked for, and what the last check did. */
  settings?: ReactNode;
  actions?: ReactNode;
}) {
  const check = imported && "source" in imported ? imported : null;
  return (
    <Panel>
      <PanelHeader
        eyebrow="Vendor content"
        title="Definition packages"
        actions={
          <>
            <Badge tone="outline" mono>
              {rows.filter((r) => r.active).length} in use
            </Badge>
            {actions}
          </>
        }
      />
      {settings}
      {!imported && rows.length === 0 && (
        <PanelBody>
          <p className="text-xs text-fg-muted">
            No definition package is installed: scans use what is built in.{" "}
            {canCheck
              ? "Check for updates to fetch what the vendor has released for this license, or import a bundle below."
              : "Import a bundle below to install what the vendor has released for this license."}
          </p>
        </PanelBody>
      )}
      {imported && (
        <PanelBody className="space-y-2 border-b border-border">
          <div className="text-xs font-medium text-fg-muted">
            {check ? (
              <>
                Last check · <span className="font-mono">{check.channel || "stable"}</span> channel of{" "}
                <span className="font-mono">{check.license_id}</span>
              </>
            ) : (
              <>
                Last import · built for <span className="font-mono">{imported.license_id}</span>
              </>
            )}
          </div>
          {check?.license_refreshed && (
            <p className="text-xs text-fg">The vendor's current license for this installation arrived with the check and was installed.</p>
          )}
          {check?.license_note && (
            <p className="text-xs text-fg-muted">The license the vendor's server sent was not installed: {check.license_note}</p>
          )}
          {check?.updates_state === "ended" && (
            <p className="text-xs text-fg-muted">
              The update subscription ended{check.updates_until ? ` on ${calendarDate(check.updates_until)}` : ""}:
              only releases from before then are offered. Renew it to receive newer definitions.
            </p>
          )}
          {check && check.packages.length === 0 && check.withdrawn.length === 0 && (
            <p className="text-xs text-fg-muted">The vendor has released nothing to this license on that channel yet.</p>
          )}
          <ul className="space-y-1.5">
            {imported.withdrawn.map((w) => (
              <li key={`w-${w.package}-${w.version}`} className="flex flex-wrap items-baseline gap-x-2 text-xs text-fg">
                <AlertTriangle className="size-3.5 shrink-0 self-center text-fg-muted" aria-hidden />
                <span className="font-mono">{w.package} {w.version}</span>
                <span>
                  withdrawn by the vendor{w.reason ? ` (${w.reason})` : ""}; now using{" "}
                  {w.now ? <span className="font-mono">{w.now}</span> : "what is built in"}
                </span>
              </li>
            ))}
            {imported.packages.map((p) => {
              // A package this RiftScope does not read yet is not a failure:
              // what it covers is built in.
              const o = p.code === "unsupported" ? NOT_READ : (OUTCOME[p.outcome] ?? OUTCOME.refused!);
              return (
                <li key={p.package} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs">
                  <Badge tone={o.tone} mono>{o.label}</Badge>
                  <span className="font-mono text-fg">{p.package} {p.version}</span>
                  {p.outcome === "refused" && <span className="text-fg-muted">{p.message}</span>}
                  {p.unused.length > 0 && (
                    <span className="text-fg-subtle">
                      Carries {p.unused.join(", ")}, which this RiftScope does not read yet.
                    </span>
                  )}
                </li>
              );
            })}
          </ul>
        </PanelBody>
      )}
      {rows.length > 0 && (
        <Table className="@max-xl:[&_tr>*:nth-child(3)]:hidden @max-lg:[&_tr>*:nth-child(4)]:hidden" framed={false}>
          <Thead>
            <Tr>
              <Th>Package</Th>
              <Th>Release</Th>
              <Th className="w-40">Signing key</Th>
              <Th>Imported</Th>
              <Th className="w-24 text-right">State</Th>
            </Tr>
          </Thead>
          <Tbody>
            {rows.map((r) => (
              <Tr key={r.id}>
                <Td>
                  <div className="text-sm text-fg">{r.title}</div>
                  <div className="font-mono text-2xs text-fg-subtle">{r.package}</div>
                </Td>
                <Td>
                  <div className="font-mono text-sm tabular-nums text-fg">{r.version}</div>
                  <div className="font-mono text-2xs text-fg-subtle">{calendarDate(r.released_at)}</div>
                </Td>
                <Td>
                  <span className="font-mono text-2xs text-fg-subtle" title={`sha256 ${r.sha256}`}>
                    {r.key_id}
                  </span>
                </Td>
                <Td>
                  <span className="text-xs text-fg-muted">{dateTime(r.created_at)}</span>
                </Td>
                <Td className="text-right">
                  {r.active ? (
                    <Badge tone="accent" mono>
                      <CircleCheck /> in use
                    </Badge>
                  ) : r.revoked ? (
                    <Badge tone="danger" mono title={r.revoked_reason || undefined}>
                      withdrawn
                    </Badge>
                  ) : (
                    <Badge tone="outline" mono title={r.on_disk ? "Kept to fall back to" : "Its files are no longer kept"}>
                      {r.on_disk ? "kept" : "superseded"}
                    </Badge>
                  )}
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}
    </Panel>
  );
}

const MODES: { value: UpdateMode; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "manual", label: "Manual" },
  { value: "automatic", label: "Automatic" },
];

const INTERVALS = [1, 3, 6, 12, 24];

function modeHelp(mode: UpdateMode, hours: number): string {
  if (mode === "off") {
    return "Nothing is asked of the vendor's server for definitions. They arrive as signed bundles, imported below.";
  }
  if (mode === "manual") {
    return "RiftScope asks the vendor's server for definitions only when an administrator presses Check for updates.";
  }
  return `RiftScope asks the vendor's server for definitions about every ${hoursLabel(hours)} with nobody asking, and installs what verifies against the vendor's key. Check for updates still checks at once.`;
}

/** How definitions are checked for (off, manual or automatic), chosen by an
 *  administrator, and what the last check did: one nobody watched still says
 *  when it ran and why it failed. Switching automatic on is asked twice,
 *  because from then on RiftScope contacts the vendor by itself. */
function UpdateSettings({ status }: { status: UpdateStatus }) {
  const qc = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const save = useMutation({
    mutationFn: (body: { mode: UpdateMode; interval_hours: number }) =>
      api.putJson<UpdateStatus>("/system/definitions/updates", body),
    onSuccess: (out, asked) => {
      qc.setQueryData(["definition-updates"], out);
      qc.invalidateQueries({ queryKey: ["offline"] });
      setConfirming(false);
      toast(
        out.mode !== status.mode
          ? out.mode === "automatic"
            ? "Automatic updates are on"
            : out.mode === "manual"
              ? "Updates are checked for when you ask"
              : "Checking for updates is off"
          : `Checking every ${hoursLabel(asked.interval_hours)}`,
        {
          tone: "success",
          description: out.mode === "automatic" && out.mode !== status.mode ? "The first check starts within a minute." : undefined,
        },
      );
    },
    onError: (e) => toast("Not changed", { tone: "error", description: (e as ApiError).message }),
  });
  const hours = status.interval_hours;
  const intervals = [...new Set([...INTERVALS, hours])].sort((a, b) => a - b);

  return (
    <PanelBody className="space-y-2.5 border-b border-border">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span className="inline-flex items-center gap-1.5">
          <span className="label-mono">Updates</span>
          <InfoTip label="About updates">{modeHelp(status.mode, hours)}</InfoTip>
        </span>
        <Segmented
          label="How definitions are checked for"
          value={status.mode}
          options={MODES}
          onChange={(v) => {
            if (v === status.mode || save.isPending) return;
            if (v === "automatic") setConfirming(true);
            else save.mutate({ mode: v, interval_hours: hours });
          }}
        />
        {status.mode === "automatic" && (
          <>
            <span className="text-xs text-fg-muted">every</span>
            <Segmented
              label="Hours between automatic checks"
              value={String(hours)}
              options={intervals.map((h) => ({ value: String(h), label: `${h} h` }))}
              onChange={(v) => {
                if (Number(v) !== hours && !save.isPending) save.mutate({ mode: "automatic", interval_hours: Number(v) });
              }}
            />
          </>
        )}
      </div>
      <LastCheck status={status} />

      <Dialog open={confirming} onOpenChange={(o) => !save.isPending && setConfirming(o)}>
        <DialogContent
          title="Switch on automatic updates?"
          description={`RiftScope will ask the vendor's Update Server for new definitions about every ${hoursLabel(hours)} without anyone pressing a button, starting within a minute.`}
          footer={
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button
                size="sm"
                variant="primary"
                loading={save.isPending}
                onClick={() => save.mutate({ mode: "automatic", interval_hours: hours })}
              >
                Switch on
              </Button>
            </>
          }
        >
          <ul className="list-disc space-y-1.5 pl-4 text-sm text-fg-muted">
            <li>Each check sends {SENT}.</li>
            <li>What arrives is verified against the vendor&rsquo;s key here before it is installed, as a bundle is.</li>
            <li>The change is recorded in the audit log under your name. You can switch it back at any time.</li>
          </ul>
        </DialogContent>
      </Dialog>
    </PanelBody>
  );
}

/** When definitions were last checked for, by whom or what, and how it ended;
 *  when the next automatic check is due; and the same per package. */
function LastCheck({ status }: { status: UpdateStatus }) {
  const s = status.last_summary;
  const failed = status.last_outcome === "failed";
  return (
    <div className="space-y-1.5 text-xs">
      {status.last_check_at ? (
        <p className={failed ? "flex items-start gap-1.5 text-fg" : "text-fg-muted"}>
          {failed && <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-danger" aria-hidden />}
          <span>
            Last checked {dateTime(status.last_check_at)}{" "}
            {status.last_trigger === "automatic" ? "automatically" : "by an administrator"}
            {" · "}
            {failed ? (
              <>
                <strong className="font-medium">Update failed:</strong> {status.last_error}
              </>
            ) : status.last_outcome === "partial" ? (
              <>
                {(s.installed ?? 0) > 0 && `${plural(s.installed ?? 0, "package")} installed, `}
                {plural(s.refused ?? 0, "package")} refused
              </>
            ) : (s.installed ?? 0) > 0 ? (
              `${plural(s.installed ?? 0, "package")} installed`
            ) : (
              "definitions are up to date"
            )}
          </span>
        </p>
      ) : (
        <p className="text-fg-muted">No check has been made yet.</p>
      )}
      {failed && (
        <p className="text-fg-muted">
          Last successful check: {dateTime(status.last_success_at, "never")}. What is installed stays in use.
        </p>
      )}
      {status.mode === "automatic" && status.next_check_at && (
        <p className="text-fg-muted">
          Next check {dateTime(status.next_check_at)}
          {status.failures > 0 &&
            ` · ${plural(status.failures, "automatic check")} failed in a row, so the next one waits longer`}
        </p>
      )}
      {status.overdue && (
        <p className="flex items-start gap-1.5 text-fg">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-danger" aria-hidden />
          <span>
            That check is overdue: no process has made it. The process that runs scans makes it (the worker, when
            there is one), so it must be running, with <code className="font-mono">RS_UPDATE_SERVER_URL</code> set
            and a way to the vendor&rsquo;s server.
          </span>
        </p>
      )}
      {status.packages.length > 0 && (
        <ul className="space-y-1 pt-0.5">
          {status.packages.map((p) => {
            // The last refusal counts until a later check goes well.
            const refused = p.last_error_at !== null && (p.last_success_at === null || p.last_error_at > p.last_success_at);
            return (
              <li key={p.package} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span className="text-fg">{p.title}</span>
                <span className="text-fg-subtle">
                  checked {dateTime(p.last_check_at)} · last success {dateTime(p.last_success_at, "never")}
                </span>
                {refused && (
                  <span className="text-fg-muted">
                    <Badge tone="danger" mono>
                      refused
                    </Badge>{" "}
                    {p.last_error}
                  </span>
                )}
                {p.update_available && (
                  <span className="text-fg-muted">
                    <span className="font-mono">{p.offered_version}</span> is offered and not installed
                  </span>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/** What changes once definitions are installed: scan configuration reads its
 *  rules from them. */
const DEFINITION_QUERIES: readonly (readonly string[])[] = [
  ["offline"],
  ["offline-bundles"],
  ["definitions"],
  ["scan-engines"],
  ["scan-header-rules"],
  ["scan-wordlists"],
  ["scan-apk-rules"],
];

/** Check for updates: a check of the vendor's Update Server for definitions
 *  made now, because an administrator pressed this (in automatic mode the
 *  same check is also made on a schedule). It answers per package, as a
 *  package bundle does. */
function CheckForUpdatesButton({
  disabled,
  onChecked,
}: {
  disabled?: boolean;
  onChecked: (result: DefinitionsCheck) => void;
}) {
  const qc = useQueryClient();
  const check = useMutation({
    mutationFn: () => api.post<DefinitionsCheck>("/system/definitions/check"),
    onSuccess: (c) => {
      for (const key of [...DEFINITION_QUERIES, ["entitlements"], ["license-activation"], ["definition-updates"]]) {
        qc.invalidateQueries({ queryKey: key });
      }
      onChecked(c);
      const installed = c.packages.filter((p) => p.outcome === "installed").length;
      const refused = c.packages.filter((p) => p.outcome === "refused" && p.code !== "unsupported").length;
      toast(
        installed > 0
          ? `${plural(installed, "package")} installed`
          : refused > 0
            ? "No package installed"
            : c.withdrawn.length > 0
              ? `${plural(c.withdrawn.length, "release")} withdrawn by the vendor`
              : "Definitions are up to date",
        {
          tone: installed > 0 ? "success" : refused > 0 ? "error" : undefined,
          description:
            refused > 0
              ? `${plural(refused, "package")} refused; the reasons are listed under Definition packages.`
              : installed > 0
                ? "Each package was downloaded and verified on its own."
                : undefined,
        },
      );
    },
    onError: (e) => {
      // A check that failed is kept too: the panel says when, and why.
      qc.invalidateQueries({ queryKey: ["definition-updates"] });
      toast("Check failed", { tone: "error", description: (e as ApiError).message });
    },
  });
  return (
    <Button variant="secondary" size="sm" loading={check.isPending} disabled={disabled} onClick={() => check.mutate()}>
      <RefreshCw /> {check.isPending ? "Checking…" : "Check for updates"}
    </Button>
  );
}

/** Import bundle. A license is a few kilobytes (see InstallLicense); a bundle
 *  can be gigabytes, so it goes in pieces: no single request is big or slow
 *  enough for a proxy to end it. A package bundle answers per package. */
function ImportBundleButton({
  disabled,
  onPackages,
}: {
  disabled?: boolean;
  onPackages?: (result: DefinitionsImport) => void;
}) {
  const qc = useQueryClient();
  const ref = useRef<HTMLInputElement>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);

  const upload = useMutation({
    mutationFn: (file: File) =>
      uploadInPieces<OfflineBundle | DefinitionsImport>("bundle", "/system/bundles", file, setProgress),
    onSettled: () => setProgress(null),
    onSuccess: (b) => {
      // Scan configuration reads its rules from what was just installed.
      for (const key of DEFINITION_QUERIES) {
        qc.invalidateQueries({ queryKey: key });
      }
      if ("format" in b) {
        onPackages?.(b);
        const installed = b.packages.filter((p) => p.outcome === "installed").length;
        const refused = b.packages.filter((p) => p.outcome === "refused" && p.code !== "unsupported").length;
        toast(
          installed > 0
            ? `${plural(installed, "package")} installed`
            : refused > 0
              ? "No package installed"
              : "Nothing new in this bundle",
          {
            tone: installed > 0 ? "success" : refused > 0 ? "error" : undefined,
            description:
              refused > 0
                ? `${plural(refused, "package")} refused; the reasons are listed under Definition packages.`
                : "Each package was verified on its own.",
          },
        );
        return;
      }
      toast(`Bundle ${b.bundle_version} imported`, {
        tone: "success",
        description: "Signature verified; content installed and marked active.",
      });
    },
    onError: (e) =>
      toast("Rejected", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <>
      <input
        ref={ref}
        type="file"
        accept=".riftbundle,.gz,application/gzip"
        className="hidden"
        onChange={(ev) => {
          const f = ev.target.files?.[0];
          if (f) upload.mutate(f);
          ev.target.value = "";
        }}
      />
      <Button
        variant="secondary"
        size="sm"
        loading={upload.isPending}
        disabled={disabled}
        onClick={() => ref.current?.click()}
      >
        <Upload />{" "}
        {progress === null
          ? "Import bundle"
          : progress.phase === "uploading"
            ? `Uploading ${uploadProgressLabel(progress)}`
            : "Verifying and importing…"}
      </Button>
    </>
  );
}
