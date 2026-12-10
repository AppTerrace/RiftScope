import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileUp, ListPlus, Plus, RotateCcw, Trash2, Upload } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  ConfirmAction,
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  ErrorState,
  Field,
  InfoTip,
  Input,
  inputClass,
  Panel,
  PanelBody,
  PanelHeader,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  Switch,
  TableSkeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  UploadStatus,
} from "@/components/ui";
import { ApkEnginesPanel } from "@/features/apk/ApkEnginesPanel";
import { ApkRulesPanel } from "@/features/apk/ApkRulesPanel";
import { useUnsavedChanges } from "@/components/layout/useUnsavedChanges";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { ScanConfigHistoryPanel } from "@/features/system/ScanConfigHistoryPanel";
import { formatDuration } from "@/lib/format";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { toast } from "@/lib/toast";
import { uploadInPieces, type UploadProgress } from "@/lib/upload";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { APPROVAL_POLICY, APPROVAL_POLICY_ORDER } from "./approvalPolicy";
import { AttackValuesPanel } from "./AttackValuesPanel";
import { ScanPresetsPanel } from "./ScanPresetsPanel";
import { SourceBadge } from "./SourceBadge";
import type {
  DefinitionPackage,
  DefinitionSource,
  HeaderRule,
  HeaderRules,
  ScanConfigDocument,
  ScanConfigImportResult,
  ScanSettings,
  ScanSettingsPayload,
  SecondApprover,
  WordlistBulkResult,
  WordlistCategory,
  Wordlists,
} from "@/lib/types_ext";

interface NucleiStatus {
  binary: boolean;
  templates: boolean;
  available: boolean;
  source: string | null;
  count: number;
  uploaded: { filename: string; uploaded_at: string; count: number } | null;
  /** The vendor's set (a definition package or a v1 bundle), when one is installed. */
  vendor?: { kind: "package" | "bundle"; version: string; released_at: string; count: number } | null;
  /** An upload or a mounted directory is used instead of the vendor's set. */
  vendor_hidden?: boolean;
}

const PLACEHOLDER: Record<string, string> = {
  dir: "/private/",
  sensitive_file: "/config.bak",
  api_doc: "/internal/openapi.json",
  redirect_param: "returnUrl",
  reflection_param: "comment",
  param_name: "debugMode",
  error_signature: "Unhandled exception at",
};

const TABS = [
  "engine",
  "approval",
  "presets",
  "templates",
  "headers",
  "probes",
  "values",
  "apk",
  "history",
] as const;
type Tab = (typeof TABS)[number];

const TAB_LABEL: Record<Tab, string> = {
  engine: "Engine",
  approval: "Approval policy",
  presets: "Presets",
  templates: "Nuclei templates",
  headers: "Header rules",
  probes: "Probe lists",
  values: "Attack values",
  apk: "APK rules",
  history: "History",
};

/** Configure what every scan does, one tab per part: how the engine behaves on
 *  the wire, saved presets, the external engine's templates, the security-header
 *  rules, the probe lists, the APK rules, and the history of all of it. The open
 *  tab is in the URL (?tab=…), so a tab can be linked to. Anyone who runs scans
 *  can read it; only an admin can change it. */
export function ScanConfigurationPage() {
  const { can } = useAuth();
  const canManage = can("system:manage");
  const [params, setParams] = useQueryState({ tab: "engine" });
  const tab = oneOf<Tab>(params.tab, TABS, "engine");

  return (
    <Tabs value={tab} onValueChange={(v) => setParams({ tab: v })}>
      <PageHeader
        title="Scan configuration"
        info="What every scan does, a tab for each part, and who may approve a plan. A change applies to the next planned scan, or the next APK analysed: a plan keeps the configuration it was made with."
        actions={canManage ? <ConfigTransfer /> : undefined}
      >
        <TabsList aria-label="Scan configuration sections">
          {TABS.map((t) => (
            <TabsTrigger key={t} value={t}>
              {TAB_LABEL[t]}
            </TabsTrigger>
          ))}
        </TabsList>
      </PageHeader>
      <PageBody className="space-y-3">
        {!canManage && (
          <p className="rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 text-xs text-fg-muted">
            Read only: an Admin changes the scan configuration.
          </p>
        )}
        {/* Only the open tab is mounted, so only it asks the API for anything. */}
        <TabsContent value="engine">
          <EngineSettingsPanel canManage={canManage} />
        </TabsContent>
        <TabsContent value="approval">
          <ApprovalPolicyPanel canManage={canManage} />
        </TabsContent>
        <TabsContent value="presets">
          <ScanPresetsPanel canManage={canManage} />
        </TabsContent>
        <TabsContent value="templates">
          <NucleiTemplatesPanel canManage={canManage} />
        </TabsContent>
        <TabsContent value="headers">
          <SecurityHeaderRulesPanel canManage={canManage} />
        </TabsContent>
        <TabsContent value="probes">
          <ProbeLists canManage={canManage} />
        </TabsContent>
        <TabsContent value="values">
          <AttackValuesPanel canManage={canManage} />
        </TabsContent>
        <TabsContent value="apk" className="space-y-4">
          <ApkEnginesPanel />
          <ApkRulesPanel canManage={canManage} />
        </TabsContent>
        <TabsContent value="history">
          <ScanConfigHistoryPanel canManage={canManage} />
        </TabsContent>
      </PageBody>
    </Tabs>
  );
}

/** The directory, file, parameter and error-signature lists the checks probe with. */
function ProbeLists({ canManage }: { canManage: boolean }) {
  const query = useQuery({
    queryKey: ["scan-wordlists"],
    queryFn: () => api.get<Wordlists>("/system/scan-wordlists"),
  });
  if (query.isPending) return <TableSkeleton rows={4} cols={3} />;
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />;
  }
  const source = query.data.source ?? null;
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-1.5">
        <span className="label-mono">
          {query.data.categories.length} probe list{query.data.categories.length === 1 ? "" : "s"}
        </span>
        <InfoTip label="About probe lists">
          What the checks probe with: paths, files, parameters and error signatures. Each list has its built-in
          entries and the ones added here.{canManage ? " Click a built-in entry to switch it off or back on; an added one has its own switch." : ""}
        </InfoTip>
      </div>
      {query.data.categories.map((cat) => (
        // A package may carry some lists and not others: the rest stay built in.
        <CategoryPanel key={cat.category} cat={cat} canManage={canManage} source={cat.vendor ? source : null} />
      ))}
    </div>
  );
}

/** Download the whole scan configuration as JSON, or restore one. */
function ConfigTransfer() {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [pending, setPending] = useState<ScanConfigDocument | null>(null);
  // The rule packages in use here, to say when a file was made over others.
  const definitions = useQuery({
    queryKey: ["definitions"],
    queryFn: () => api.get<DefinitionPackage[]>("/system/definitions"),
    enabled: pending !== null,
  });

  const exportConfig = useMutation({
    mutationFn: () => api.get<ScanConfigDocument>("/system/scan-config/export"),
    onSuccess: (doc) => {
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(doc, null, 2) + "\n"], { type: "application/json" }),
      );
      const a = document.createElement("a");
      a.href = url;
      a.download = "riftscope-scan-config.json";
      a.click();
      URL.revokeObjectURL(url);
    },
    onError: (e) => toast("Couldn't export", { tone: "error", description: (e as ApiError).message }),
  });
  const importConfig = useMutation({
    mutationFn: (doc: ScanConfigDocument) =>
      api.post<ScanConfigImportResult>("/system/scan-config/import", doc),
    onSuccess: (r, doc) => {
      setPending(null);
      for (const key of ["scan-settings", "scan-wordlists", "scan-header-rules", "scan-presets", "scan-apk-rules"]) {
        qc.invalidateQueries({ queryKey: [key] });
      }
      toast("Configuration imported", {
        tone: "success",
        // A file from before presets existed carries none: those are kept.
        description:
          `${r.wordlist_entries} probe-list entries, ${r.header_rules} header rules, ${r.settings_changed} settings changed` +
          (Array.isArray(doc.presets) ? `, ${doc.presets.length} presets.` : "; presets kept as they were."),
      });
    },
    onError: (e) => toast("Import refused — nothing was changed", { tone: "error", description: (e as ApiError).message }),
  });

  async function onFile(file: File) {
    try {
      const doc = JSON.parse(await file.text()) as ScanConfigDocument;
      if (typeof doc !== "object" || doc === null || !("version" in doc)) throw new Error("no version");
      setPending(doc);
    } catch {
      toast("Not a scan configuration file", {
        tone: "error",
        description: "Choose a JSON file exported from this page.",
      });
    }
  }

  return (
    <>
      <input
        ref={fileRef}
        type="file"
        accept="application/json,.json"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void onFile(f);
          e.target.value = "";
        }}
      />
      <Button size="sm" loading={exportConfig.isPending} onClick={() => exportConfig.mutate()}>
        <Download /> Export
      </Button>
      <Button size="sm" onClick={() => fileRef.current?.click()}>
        <FileUp /> Import
      </Button>
      <Dialog open={pending !== null} onOpenChange={(o) => !o && setPending(null)}>
        <DialogContent
          title="Replace the scan configuration?"
          description="Importing replaces the engine settings, every APK-rule change, every probe-list edit, every header-rule override and (when the file carries them) the scan presets with the file's contents. Built-in and vendor rules are untouched. The file is checked first; if anything in it is invalid, nothing changes."
          footer={
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button
                size="sm"
                variant="danger"
                loading={importConfig.isPending}
                onClick={() => pending && importConfig.mutate(pending)}
              >
                Replace configuration
              </Button>
            </>
          }
        >
          {pending && (
            <ul className="space-y-1 text-sm text-fg">
              <li>
                <span className="font-mono tabular-nums">
                  {Object.keys(pending.settings ?? {}).filter((k) => k !== "apk_rules").length}
                </span>{" "}
                engine settings changed from default
              </li>
              <li>
                <span className="font-mono tabular-nums">
                  {Object.keys((pending.settings as { apk_rules?: object } | undefined)?.apk_rules ?? {}).length}
                </span>{" "}
                APK-rule changes
              </li>
              <li>
                <span className="font-mono tabular-nums">{pending.wordlists?.length ?? 0}</span> probe-list entries
              </li>
              <li>
                <span className="font-mono tabular-nums">{pending.header_rules?.length ?? 0}</span> header-rule
                overrides
              </li>
              <li>
                {Array.isArray(pending.presets) ? (
                  <>
                    <span className="font-mono tabular-nums">{pending.presets.length}</span> scan presets
                  </>
                ) : (
                  "No presets in this file — the current presets are kept"
                )}
              </li>
            </ul>
          )}
          {pending && basedOnDiffers(pending.based_on, definitions.data) && (
            <p className="mt-3 border-l-2 border-border-strong bg-bg-subtle px-3 py-2 text-xs text-fg">
              This file was made over {describeBasedOn(pending.based_on)}; this install uses{" "}
              {describeBasedOn(inUse(definitions.data))}. It holds only your own edits, so on other vendor
              rules the same edits can give different results. Check the Header rules tab afterwards for
              rules marked “vendor changed”.
            </p>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}

const RULE_PACKAGES = ["web-rules", "probe-lists", "apk-rules"];

/** The rule packages in use, package → version. */
function inUse(rows: DefinitionPackage[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const r of rows ?? []) if (r.active && RULE_PACKAGES.includes(r.package)) out[r.package] = r.version;
  return out;
}

function describeBasedOn(basedOn: Record<string, string> | null | undefined): string {
  const parts = Object.entries(basedOn ?? {}).map(([name, version]) => `${name} ${version}`);
  return parts.length > 0 ? parts.join(", ") : "the built-in rules";
}

/** Whether a file was made over other rule packages than the ones in use.
 *  Undecided (false) until the installed packages are known. */
function basedOnDiffers(
  basedOn: Record<string, string> | null | undefined,
  rows: DefinitionPackage[] | undefined,
): boolean {
  if (rows === undefined) return false;
  const here = inUse(rows);
  const there = basedOn ?? {};
  return RULE_PACKAGES.some((name) => (here[name] ?? "") !== (there[name] ?? ""));
}


type NumericKey =
  | "rate_passive"
  | "rate_active"
  | "rate_thorough"
  | "request_timeout_seconds"
  | "max_requests_per_scan"
  | "max_scan_minutes"
  | "nuclei_rate_limit"
  | "nuclei_timeout_seconds"
  | "zap_timeout_seconds"
  | "zap_active_timeout_seconds"
  | "max_concurrent_scans"
  | "crawl_max_pages"
  | "crawl_max_depth"
  | "crawl_max_pages_passive"
  | "crawl_max_depth_passive"
  | "crawl_max_pages_thorough"
  | "crawl_max_depth_thorough";

/** A time limit kept in seconds, read in minutes and hours: " (1 hr 00 min)". */
function inTime(unit: string, value: unknown): string {
  const seconds = Number(value);
  return unit === "Seconds" && Number.isFinite(seconds) && seconds >= 60
    ? ` (${formatDuration(seconds * 1000)})`
    : "";
}

/** `unit` stays under the field with the default; `tip` is behind the ⓘ. */
const NUMERIC: {
  key: NumericKey;
  label: string;
  unit: string;
  tip?: string;
  min: number;
  max: number;
  step: number;
}[] = [
  { key: "rate_passive", label: "Passive rate", unit: "Requests per second", min: 0.1, max: 50, step: 0.5 },
  { key: "rate_active", label: "Active rate", unit: "Requests per second", min: 0.1, max: 50, step: 0.5 },
  { key: "rate_thorough", label: "Thorough rate", unit: "Requests per second", min: 0.1, max: 50, step: 0.5 },
  { key: "request_timeout_seconds", label: "Request timeout", unit: "Seconds", tip: "Seconds before a request is abandoned.", min: 1, max: 60, step: 1 },
  { key: "max_requests_per_scan", label: "Request budget", unit: "Requests · 0 = no cap", tip: "Most requests one scan sends: the built-in checks, and Nuclei and ZAP through the scope proxy. 0 = no cap.", min: 0, max: 1000000, step: 100 },
  { key: "max_scan_minutes", label: "Scan time limit", unit: "Minutes · 0 = no limit", tip: "How long one scan may run. At the limit it sends nothing more, keeps what it found and is a partial result. An engine gets what is left of it.", min: 0, max: 10080, step: 10 },
  { key: "nuclei_rate_limit", label: "Nuclei rate, at most", unit: "Requests per second", tip: "The most requests per second Nuclei may send. A scan whose own rate is lower holds Nuclei to that rate.", min: 1, max: 500, step: 1 },
  { key: "nuclei_timeout_seconds", label: "Nuclei time limit", unit: "Seconds", tip: "Seconds before a Nuclei run is stopped and its findings kept; rate × limit caps its requests.", min: 60, max: 86400, step: 60 },
  { key: "zap_timeout_seconds", label: "ZAP time limit", unit: "Seconds", tip: "Seconds one ZAP passive scan may take: its spider gets part of it, and at the limit ZAP is stopped.", min: 180, max: 86400, step: 60 },
  { key: "zap_active_timeout_seconds", label: "ZAP active time limit", unit: "Seconds", tip: "Seconds one ZAP active scan may take: the requests it starts from, the attack and the report.", min: 300, max: 86400, step: 60 },
  { key: "max_concurrent_scans", label: "Max concurrent scans", unit: "Scans", tip: "Scans running at once, one per target; the rest wait in the queue.", min: 1, max: 20, step: 1 },
  { key: "crawl_max_pages_passive", label: "Crawl pages, Passive", unit: "Pages", tip: "Most pages a crawl fetches in a scan of this intensity; each gets the per-page checks.", min: 1, max: 500, step: 5 },
  { key: "crawl_max_depth_passive", label: "Crawl depth, Passive", unit: "Links · 0 = base page only", tip: "Links followed from the base URL in a scan of this intensity; 0 = the base page only.", min: 0, max: 10, step: 1 },
  { key: "crawl_max_pages", label: "Crawl pages, Active", unit: "Pages", tip: "Most pages a crawl fetches in a scan of this intensity; each gets the per-page checks.", min: 1, max: 500, step: 5 },
  { key: "crawl_max_depth", label: "Crawl depth, Active", unit: "Links · 0 = base page only", tip: "Links followed from the base URL in a scan of this intensity; 0 = the base page only.", min: 0, max: 10, step: 1 },
  { key: "crawl_max_pages_thorough", label: "Crawl pages, Thorough", unit: "Pages", tip: "Most pages a crawl fetches in a scan of this intensity; each gets the per-page checks.", min: 1, max: 500, step: 5 },
  { key: "crawl_max_depth_thorough", label: "Crawl depth, Thorough", unit: "Links · 0 = base page only", tip: "Links followed from the base URL in a scan of this intensity; 0 = the base page only.", min: 0, max: 10, step: 1 },
];

/** How every scan behaves on the wire, and which checks are off. Who approves
 *  a plan is its own tab (ApprovalPolicyPanel); it is sent back as it stands. */
function EngineSettingsPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const query = useQuery({
    queryKey: ["scan-settings"],
    queryFn: () => api.get<ScanSettingsPayload>("/system/scan-settings"),
  });
  // The form is the server's settings until the admin edits a field.
  const [draft, setDraft] = useState<Record<string, string | string[]> | null>(null);
  const saved = query.data?.settings;
  const defaults = query.data?.defaults;

  const value = (key: keyof ScanSettings): string =>
    draft && key in draft ? String(draft[key]) : saved ? String(saved[key]) : "";
  const disabledChecks: string[] =
    draft && "disabled_checks" in draft ? (draft.disabled_checks as string[]) : (saved?.disabled_checks ?? []);
  const approver = (value("second_approver") || "off") as SecondApprover;
  const storedXss = value("zap_active_stored_xss") === "true";
  const set = (key: keyof ScanSettings, v: string | string[]) => setDraft((d) => ({ ...(d ?? {}), [key]: v }));

  const errors: Partial<Record<keyof ScanSettings, string>> = {};
  for (const f of NUMERIC) {
    const n = Number(value(f.key));
    if (value(f.key).trim() === "" || Number.isNaN(n) || n < f.min || n > f.max) {
      errors[f.key] = `Between ${f.min} and ${f.max.toLocaleString()}`;
    }
  }
  if (!/^[\x20-\x7e]{1,200}$/.test(value("user_agent").trim())) {
    errors.user_agent = "1–200 printable ASCII characters, no line breaks";
  }
  const invalid = Object.keys(errors).length > 0;

  function body(): ScanSettings {
    return {
      rate_passive: Number(value("rate_passive")),
      rate_active: Number(value("rate_active")),
      rate_thorough: Number(value("rate_thorough")),
      request_timeout_seconds: Number(value("request_timeout_seconds")),
      max_requests_per_scan: Math.round(Number(value("max_requests_per_scan"))),
      max_scan_minutes: Math.round(Number(value("max_scan_minutes"))),
      nuclei_rate_limit: Math.round(Number(value("nuclei_rate_limit"))),
      nuclei_timeout_seconds: Math.round(Number(value("nuclei_timeout_seconds"))),
      zap_timeout_seconds: Math.round(Number(value("zap_timeout_seconds"))),
      zap_active_timeout_seconds: Math.round(Number(value("zap_active_timeout_seconds"))),
      zap_active_stored_xss: storedXss,
      max_concurrent_scans: Math.round(Number(value("max_concurrent_scans"))),
      crawl_max_pages: Math.round(Number(value("crawl_max_pages"))),
      crawl_max_depth: Math.round(Number(value("crawl_max_depth"))),
      crawl_max_pages_passive: Math.round(Number(value("crawl_max_pages_passive"))),
      crawl_max_depth_passive: Math.round(Number(value("crawl_max_depth_passive"))),
      crawl_max_pages_thorough: Math.round(Number(value("crawl_max_pages_thorough"))),
      crawl_max_depth_thorough: Math.round(Number(value("crawl_max_depth_thorough"))),
      user_agent: value("user_agent").trim(),
      disabled_checks: disabledChecks,
      second_approver: approver,
      // Set on the Approval policy panel; sent back as it is, or a save here would reset it.
      letter_second_approver: saved?.letter_second_approver ?? true,
    };
  }

  const done = (p: ScanSettingsPayload, message: string) => {
    qc.setQueryData(["scan-settings"], p);
    setDraft(null);
    toast(message, { tone: "success", description: "Applies to the next planned scan." });
  };
  const save = useMutation({
    mutationFn: () => api.putJson<ScanSettingsPayload>("/system/scan-settings", body()),
    onSuccess: (p) => done(p, "Engine settings saved"),
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });
  const reset = useMutation({
    mutationFn: () => api.del<ScanSettingsPayload>("/system/scan-settings"),
    onSuccess: (p) => done(p, "Engine settings reset to defaults"),
    onError: (e) => toast("Couldn't reset", { tone: "error", description: (e as ApiError).message }),
  });

  const dirty = draft !== null && saved !== undefined && JSON.stringify(body()) !== JSON.stringify(saved);
  useUnsavedChanges({
    dirty: canManage && dirty,
    what: "the engine settings",
    onSave: invalid ? undefined : () => save.mutate(),
    onDiscard: () => setDraft(null),
    saving: save.isPending,
  });
  const customised = saved !== undefined && defaults !== undefined && JSON.stringify(saved) !== JSON.stringify(defaults);

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Engine"
        title="Engine settings"
        info="How every scan behaves on the wire. The values are frozen into each plan, so a reviewer approves exactly what will run; a single scan can still set its own rate and checks."
        actions={
          <div className="flex items-center gap-2">
            {customised ? <Badge tone="accent">customised</Badge> : <Badge tone="outline" mono>defaults</Badge>}
            {canManage && customised && (
              <Button size="sm" variant="ghost" loading={reset.isPending} onClick={() => reset.mutate()}>
                <RotateCcw /> Reset
              </Button>
            )}
          </div>
        }
      />
      <PanelBody className="space-y-4">
        {query.isPending ? (
          <TableSkeleton rows={3} cols={3} />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          <>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {NUMERIC.map((f) => (
                <Field
                  key={f.key}
                  id={`es-${f.key}`}
                  label={f.label}
                  hint={`${f.unit}${inTime(f.unit, value(f.key))} · default ${defaults?.[f.key].toLocaleString()}`}
                  tip={f.tip}
                  error={draft && f.key in draft ? errors[f.key] : undefined}
                >
                  <Input
                    id={`es-${f.key}`}
                    type="number"
                    min={f.min}
                    max={f.max}
                    step={f.step}
                    disabled={!canManage}
                    aria-invalid={!!errors[f.key]}
                    value={value(f.key)}
                    onChange={(e) => set(f.key, e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
              ))}
            </div>

            <Field
              id="es-user-agent"
              label="User-Agent"
              tip="Sent on every request, so the target's owner can recognise or allow-list assessment traffic."
              error={draft && "user_agent" in draft ? errors.user_agent : undefined}
            >
              <Input
                id="es-user-agent"
                disabled={!canManage}
                aria-invalid={!!errors.user_agent}
                value={value("user_agent")}
                onChange={(e) => set("user_agent", e.target.value)}
                className="font-mono text-xs"
              />
            </Field>

            <div>
              <div className="mb-1.5 flex items-center gap-1.5">
                <span className="label-mono">Built-in checks</span>
                <InfoTip label="About built-in checks">
                  An unticked check is left out of every scan, whatever intensity or selection is chosen.
                  Findings it reported earlier are kept and are not treated as fixed.
                </InfoTip>
              </div>
              <div className="grid gap-x-4 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">
                {query.data.checks.map((c) => {
                  const on = !disabledChecks.includes(c.id);
                  return (
                    <label key={c.id} className="flex cursor-pointer items-center gap-2 py-0.5 text-sm text-fg">
                      <Checkbox
                        checked={on}
                        disabled={!canManage}
                        onCheckedChange={() =>
                          set(
                            "disabled_checks",
                            on ? [...disabledChecks, c.id] : disabledChecks.filter((x) => x !== c.id),
                          )
                        }
                        aria-label={c.label}
                      />
                      <span className={cn(!on && "text-fg-subtle line-through")}>{c.label}</span>
                    </label>
                  );
                })}
              </div>
            </div>

            <div>
              <div className="label-mono mb-1.5">ZAP active scan</div>
              <div className="flex items-start gap-2.5">
                <Switch
                  checked={storedXss}
                  disabled={!canManage}
                  onCheckedChange={(v) => set("zap_active_stored_xss", String(v))}
                  aria-label="Run ZAP's persistent cross-site-scripting rules"
                  className="mt-0.5"
                />
                <span className="text-sm text-fg">
                  <span className="inline-flex items-center gap-1.5">
                    Run ZAP&apos;s persistent cross-site-scripting rules
                    <InfoTip label="About ZAP's persistent cross-site-scripting rules">
                      Off by default. These rules write script text into whatever the target keeps — a
                      comment, a profile — and it stays there. Every other rule of an active scan is on a
                      vetted list; the rules that try to crash or exhaust a target never run, whatever is
                      set here. A plan freezes this switch as it stood when the plan was made.
                    </InfoTip>
                  </span>
                  <span className="mt-0.5 block text-xs text-fg-subtle">
                    Writes script text into what the target keeps, and it stays there.
                  </span>
                </span>
              </div>
            </div>

            {canManage && (
              <div className="flex items-center justify-end gap-2 border-t border-border pt-3">
                {dirty && (
                  <Button size="sm" onClick={() => setDraft(null)}>
                    Discard changes
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="primary"
                  loading={save.isPending}
                  disabled={!dirty || invalid}
                  onClick={() => save.mutate()}
                >
                  Save settings
                </Button>
              </div>
            )}
          </>
        )}
      </PanelBody>
    </Panel>
  );
}

/** Who may approve a plan: one approver who may be the person who asked, or
 *  a second person for plans that change the target, or for every plan. Its
 *  own tab, apart from the engine's rates and limits; saved on its own. */
/** What the letter rule means, in a line each way. */
const LETTER_POLICY = {
  on: "A second Lead or Admin approves each letter.",
  off: "Whoever uploaded a letter may approve it; it is recorded as their own approval.",
};

function ApprovalPolicyPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const query = useQuery({
    queryKey: ["scan-settings"],
    queryFn: () => api.get<ScanSettingsPayload>("/system/scan-settings"),
  });
  const saved = query.data?.settings.second_approver ?? "off";
  const [choice, setChoice] = useState<SecondApprover | null>(null);
  const policy = choice ?? saved;
  // A signed letter's own rule: a second person, unless an Admin switches it off.
  const savedLetters = query.data?.settings.letter_second_approver ?? true;
  const [lettersChoice, setLettersChoice] = useState<boolean | null>(null);
  const letters = lettersChoice ?? savedLetters;
  const changed = (choice !== null && choice !== saved) || (lettersChoice !== null && lettersChoice !== savedLetters);
  const save = useMutation({
    // The settings are replaced whole: everything else is sent back as it is.
    mutationFn: () =>
      api.putJson<ScanSettingsPayload>("/system/scan-settings", {
        ...query.data!.settings,
        second_approver: policy,
        letter_second_approver: letters,
      }),
    onSuccess: (p) => {
      qc.setQueryData(["scan-settings"], p);
      // What a target's page and Approvals say of a letter follows the policy.
      void qc.invalidateQueries({ queryKey: ["targets"] });
      void qc.invalidateQueries({ queryKey: ["target"] });
      void qc.invalidateQueries({ queryKey: ["letters"] });
      setChoice(null);
      setLettersChoice(null);
      toast("Approval policy saved", {
        tone: "success",
        description: [
          APPROVAL_POLICY[p.settings.second_approver].line,
          (p.settings.letter_second_approver ?? true) ? LETTER_POLICY.on : LETTER_POLICY.off,
        ].join(" "),
      });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });
  useUnsavedChanges({
    dirty: canManage && changed,
    what: "the approval policy",
    onSave: () => save.mutate(),
    onDiscard: () => {
      setChoice(null);
      setLettersChoice(null);
    },
    saving: save.isPending,
  });

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Who may approve a plan"
        info="Nothing is sent to a target until a person approves its plan. With one approver, whoever may plan scans may approve one, their own included; with a second person, someone other than the person who asked must approve. A plan keeps the policy it was made under."
      />
      <PanelBody className="space-y-3">
        {query.isPending ? (
          <TableSkeleton rows={2} cols={2} />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          <>
            {canManage ? (
              <Segmented<SecondApprover>
                label="Approval policy"
                value={policy}
                onChange={setChoice}
                options={APPROVAL_POLICY_ORDER.map((v) => ({ value: v, label: APPROVAL_POLICY[v].label }))}
              />
            ) : (
              <Badge tone="outline">{APPROVAL_POLICY[saved].label}</Badge>
            )}
            <p className="text-sm text-fg-muted">{APPROVAL_POLICY[policy].line}</p>
            <div className="space-y-1.5 border-t border-border pt-3">
              <div className="flex items-center gap-2">
                <Switch
                  id="letter-second-approver"
                  checked={letters}
                  disabled={!canManage}
                  onCheckedChange={setLettersChoice}
                />
                <label htmlFor="letter-second-approver" className="text-sm text-fg">
                  Letters need a second approver
                </label>
                <InfoTip label="About approving authorization letters">
                  <p>
                    A signed authorization letter proves the right to test a target. On, it is approved by a second
                    Lead or Admin: not whoever uploaded it or added a target it covers.
                  </p>
                  <p>
                    Off is for a team with one Lead or Admin, who has nobody else to ask. The approval is then
                    recorded as the uploader's own, in the target's verification history, the audit log and the
                    audit pack.
                  </p>
                </InfoTip>
              </div>
              <p className={cn("text-sm", letters ? "text-fg-muted" : "text-warning")}>
                {letters ? LETTER_POLICY.on : LETTER_POLICY.off}
              </p>
            </div>
            {canManage && (
              <div className="flex items-center justify-end gap-2 border-t border-border pt-3">
                {changed && (
                  <Button
                    size="sm"
                    onClick={() => {
                      setChoice(null);
                      setLettersChoice(null);
                    }}
                  >
                    Discard
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="primary"
                  loading={save.isPending}
                  disabled={!changed}
                  onClick={() => save.mutate()}
                >
                  Save policy
                </Button>
              </div>
            )}
          </>
        )}
      </PanelBody>
    </Panel>
  );
}

const SOURCE_LABEL: Record<string, string> = {
  uploaded: "Uploaded",
  mounted: "Mounted directory",
  bundle: "Vendor bundle",
  package: "Vendor package",
};

/** Where the Nuclei templates come from. The vendor's set arrives in a signed
 *  bundle (Admin › Licensing & offline); an upload here, or a mounted
 *  directory, is used instead of it — and then hides its updates, which the
 *  panel says. */
function NucleiTemplatesPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  // Uploading templates needs the edition; removing them never does.
  const licensed = useEntitlements().has("scan.nuclei");
  const fileRef = useRef<HTMLInputElement>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const status = useQuery({
    queryKey: ["scan-engines"],
    queryFn: () => api.get<{ nuclei: NucleiStatus }>("/system/scan-engines"),
  });
  const n = status.data?.nuclei;

  const upload = useMutation({
    mutationFn: (file: File) =>
      uploadInPieces<NucleiStatus>("nuclei_templates", "/system/nuclei-templates", file, setProgress),
    onSettled: () => setProgress(null),
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: ["scan-engines"] });
      toast(`Templates uploaded — ${s.count} template${s.count === 1 ? "" : "s"}`, { tone: "success" });
    },
    onError: (e) => toast("Upload failed", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: () => api.del("/system/nuclei-templates"),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan-engines"] });
      toast("Uploaded templates removed");
    },
    onError: (e) => toast("Couldn't remove", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Engine"
        title="Nuclei templates"
        info={
          <>
            Nuclei templates run thousands of non-destructive CVE and misconfiguration checks; all traffic
            stays scope-enforced. The vendor's vetted set arrives with a signed bundle, imported under
            Admin › Licensing &amp; offline. A set of your own (a .zip or .tar.gz) can be uploaded here
            and is then used instead.
          </>
        }
        actions={
          <>
            <EditionBadge feature="scan.nuclei" />
            {n?.available ? (
              <Badge tone="accent" mono>engine ready</Badge>
            ) : n?.templates ? (
              <Badge tone="outline" mono>templates only</Badge>
            ) : (
              <Badge tone="outline" mono>not configured</Badge>
            )}
          </>
        }
      />
      <PanelBody className="space-y-3">
        {n && (
          <div className="rounded-[var(--radius-md)] border border-border px-3 py-2 text-xs">
            {n.templates ? (
              <div className="flex items-center justify-between gap-2">
                <span className="text-fg">
                  <span className="font-mono tabular-nums">{n.count.toLocaleString()}</span> templates ·{" "}
                  {SOURCE_LABEL[n.source ?? ""] ?? n.source}
                  {n.uploaded && n.source === "uploaded" && (
                    <span className="text-fg-subtle"> · {n.uploaded.filename}</span>
                  )}
                  {n.vendor && !n.vendor_hidden && (
                    <span className="font-mono text-fg-subtle"> · {n.vendor.version}</span>
                  )}
                </span>
                {canManage && n.source === "uploaded" && (
                  <ConfirmAction
                    title="Remove the uploaded templates?"
                    description="Every scan from now on runs without them (or with the vendor's set, where there is one). To use them again the archive has to be uploaded again. Findings they already produced are kept."
                    confirmLabel="Remove templates"
                    onConfirm={() => remove.mutate()}
                  >
                    <Button size="sm" variant="ghost" loading={remove.isPending}>
                      <Trash2 /> Remove
                    </Button>
                  </ConfirmAction>
                )}
              </div>
            ) : (
              <span className="text-fg-subtle">No templates yet.</span>
            )}
            {n.vendor && n.vendor_hidden && (
              <p role="status" className="mt-1.5 border-l-2 border-border-strong bg-bg-subtle px-2 py-1.5 text-fg">
                The vendor's templates (<span className="font-mono">{n.vendor.version}</span>,{" "}
                <span className="font-mono tabular-nums">{n.vendor.count.toLocaleString()}</span> templates) are
                installed but not used: {n.source === "mounted" ? "the mounted directory" : "your upload"} takes
                their place, so vendor template updates change nothing.
                {n.source === "uploaded" && " Remove the upload to use them."}
              </p>
            )}
            {!n.binary && (
              <p className="mt-1.5 text-fg-subtle">
                The Nuclei binary isn't installed in this image, so the engine can't run yet even with
                templates. Rebuild the API image (it bakes the binary in) to enable it.
              </p>
            )}
          </div>
        )}

        {canManage && (
          <div className="flex items-center gap-2">
            <input
              ref={fileRef}
              type="file"
              accept=".zip,.tar.gz,.tgz,.tar"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) upload.mutate(f);
                e.target.value = "";
              }}
            />
            <Button
              size="sm"
              variant="primary"
              loading={upload.isPending}
              disabled={!licensed}
              onClick={() => fileRef.current?.click()}
            >
              <Upload />{" "}
              {n?.source === "uploaded" ? "Replace upload" : n?.vendor ? "Upload your own instead" : "Upload templates"}
            </Button>
            <a
              href="https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip"
              className="text-xs text-fg-muted underline hover:text-fg"
              target="_blank"
              rel="noreferrer"
            >
              Upstream library (unvetted)
            </a>
            <InfoTip label="About the upstream library">
              The whole upstream library, not the vendor's vetted set. RiftScope still runs only its HTTP
              templates, none tagged dos or fuzz, and those tagged intrusive only in a scan that carries the
              destructive authorization.
            </InfoTip>
          </div>
        )}
        {upload.isPending && (
          <UploadStatus
            progress={progress}
            name={upload.variables?.name}
            after="Extracting the templates — a full library can take a minute."
            className="rounded-[var(--radius-md)] border border-border"
          />
        )}
      </PanelBody>
    </Panel>
  );
}

const ORIGIN_BADGE: Record<string, { label: string; tone: "accent" | "outline" } | null> = {
  builtin: null,
  overridden: { label: "edited", tone: "accent" },
  disabled: { label: "disabled", tone: "outline" },
  custom: { label: "custom", tone: "accent" },
  // An override of a rule the vendor has removed: kept, but no scan uses it.
  retired: { label: "removed by vendor", tone: "outline" },
};

const FIELD_LABEL: Record<string, string> = {
  title: "title",
  severity: "severity",
  cwe: "CWE",
  owasp: "OWASP category",
  cvss: "CVSS vector",
  description: "description",
  requires_https: "HTTPS only",
};

function shown(value: string | boolean | null): string {
  if (typeof value === "boolean") return value ? "yes" : "no";
  const text = value ?? "";
  return text.length > 60 ? `${text.slice(0, 57)}…` : text || "(empty)";
}

/** The security-header checks, editable like Nuclei templates: tune a rule's
 *  severity / CWE / OWASP / CVSS / description, turn one off, reset an edited
 *  built-in, or add a new header rule. Drives the "Missing security header"
 *  findings on every target. */
function SecurityHeaderRulesPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const query = useQuery({
    queryKey: ["scan-header-rules"],
    queryFn: () => api.get<HeaderRules>("/system/scan-header-rules"),
  });
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["scan-header-rules"] });
  };

  const toggle = useMutation({
    mutationFn: (rule: HeaderRule) =>
      api.putJson(`/system/scan-header-rules/${rule.header}`, {
        ...ruleBody(rule),
        enabled: !rule.enabled,
      }),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });
  const reset = useMutation({
    // One request for both: a vendor's rule goes back to its default, a rule of
    // this install's own (or one the vendor dropped) is deleted. The toast says which.
    mutationFn: ({ header }: { header: string; deleted?: boolean }) => api.del(`/system/scan-header-rules/${header}`),
    onSuccess: (_done, { deleted }) => {
      invalidate();
      toast(deleted ? "Rule deleted" : "Reset to default", { tone: "success" });
    },
    onError: (e, { deleted }) =>
      toast(deleted ? "Couldn't delete the rule" : "Couldn't reset", { tone: "error", description: (e as ApiError).message }),
  });

  // The vendor changed a field this install had changed: keep ours (saving the
  // rule as it stands settles it), or take theirs for those fields.
  const settle = useMutation({
    mutationFn: ({ rule, takeVendor }: { rule: HeaderRule; takeVendor: boolean }) => {
      const body: Record<string, unknown> = { ...ruleBody(rule), enabled: rule.enabled };
      if (takeVendor) for (const d of rule.drift ?? []) body[d.field] = d.now;
      return api.putJson(`/system/scan-header-rules/${rule.header}`, body);
    },
    onSuccess: (_r, v) => {
      invalidate();
      toast(v.takeVendor ? "Vendor's values taken" : "Your values kept", { tone: "success" });
    },
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });

  const active = query.data?.rules.filter((r) => r.enabled).length ?? 0;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Checks"
        title="Security header rules"
        info={
          <>
            Each rule reports a missing response header with the severity, CWE, OWASP category and CVSS
            you set here — the data behind the “Missing security header” findings. Edit a rule, turn one
            off, or add your own; changes apply to the next scan. A field you changed stays yours when the
            vendor's rules are updated; the others follow the update.
          </>
        }
        actions={
          <div className="flex items-center gap-2">
            {query.data && <SourceBadge source={query.data.source} />}
            <Badge tone="outline" mono>
              {active} active
            </Badge>
            {canManage && <HeaderRuleDialog onSaved={invalidate} trigger={<Button size="sm" variant="primary"><Plus /> Add rule</Button>} />}
          </div>
        }
      />
      <PanelBody className="space-y-3">
        {query.isPending ? (
          <TableSkeleton rows={4} cols={3} />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
            {query.data.rules.map((rule) => {
              const badge = ORIGIN_BADGE[rule.origin];
              return (
                <div
                  key={rule.header}
                  className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 px-3 py-2"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className={cn("font-mono text-xs text-fg", !rule.enabled && "line-through opacity-50")}>
                        {rule.header}
                      </code>
                      <SeverityBadge severity={rule.severity} />
                      {rule.cwe && <Badge tone="outline" mono>{rule.cwe}</Badge>}
                      {rule.requires_https && <Badge tone="outline">HTTPS only</Badge>}
                      {badge && <Badge tone={badge.tone}>{badge.label}</Badge>}
                    </div>
                    <p className="mt-0.5 truncate text-xs text-fg-subtle">{rule.description || rule.title}</p>
                    {rule.origin === "retired" && (
                      <p className="mt-1 text-xs text-fg-muted">
                        The vendor removed this rule, so your change to it is kept but no scan uses it.
                        Delete it, or add the header again as a rule of your own.
                      </p>
                    )}
                    {(rule.drift?.length ?? 0) > 0 && (
                      <div role="status" className="mt-1.5 border-l-2 border-border-strong bg-bg-subtle px-2 py-1.5 text-xs text-fg">
                        <div className="font-medium">Vendor changed since your override</div>
                        <ul className="mt-0.5 space-y-0.5">
                          {rule.drift!.map((d) => (
                            <li key={d.field}>
                              {FIELD_LABEL[d.field] ?? d.field}: vendor {shown(d.was)} → {shown(d.now)}; yours is{" "}
                              {shown(d.mine)} and stays in force
                            </li>
                          ))}
                        </ul>
                        {canManage && (
                          <div className="mt-1.5 flex gap-1.5">
                            <Button
                              size="sm"
                              loading={settle.isPending && settle.variables?.rule.header === rule.header}
                              onClick={() => settle.mutate({ rule, takeVendor: false })}
                            >
                              Keep mine
                            </Button>
                            <Button
                              size="sm"
                              disabled={settle.isPending}
                              onClick={() => settle.mutate({ rule, takeVendor: true })}
                            >
                              Take vendor's
                            </Button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                  {canManage && rule.origin === "retired" && (
                    <ConfirmAction
                      title={`Delete the rule for ${rule.header}?`}
                      description="Scans stop checking this header from the next one on. Findings it already produced are kept."
                      confirmLabel="Delete rule"
                      onConfirm={() => reset.mutate({ header: rule.header, deleted: true })}
                    >
                      <Button size="sm" variant="ghost" aria-label={`Delete ${rule.header}`}>
                        <Trash2 />
                      </Button>
                    </ConfirmAction>
                  )}
                  {canManage && rule.origin !== "retired" && (
                    <span className="flex items-center gap-1.5">
                      <Switch
                        checked={rule.enabled}
                        onCheckedChange={() => toggle.mutate(rule)}
                        aria-label={`${rule.enabled ? "Disable" : "Enable"} ${rule.header}`}
                      />
                      <HeaderRuleDialog
                        rule={rule}
                        onSaved={invalidate}
                        trigger={
                          <Button size="sm" variant="ghost">
                            Edit
                          </Button>
                        }
                      />
                      {(rule.origin === "overridden" || rule.origin === "disabled") && (
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Reset ${rule.header}`}
                          onClick={() => reset.mutate({ header: rule.header })}
                        >
                          <RotateCcw />
                        </Button>
                      )}
                      {rule.origin === "custom" && (
                        <ConfirmAction
                          title={`Delete the rule for ${rule.header}?`}
                          description="Scans stop checking this header from the next one on. Findings it already produced are kept."
                          confirmLabel="Delete rule"
                          onConfirm={() => reset.mutate({ header: rule.header, deleted: true })}
                        >
                          <Button size="sm" variant="ghost" aria-label={`Delete ${rule.header}`}>
                            <Trash2 />
                          </Button>
                        </ConfirmAction>
                      )}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </PanelBody>
    </Panel>
  );
}

/** The fields the API's PUT body wants (everything but origin/default). */
function ruleBody(rule: HeaderRule) {
  return {
    title: rule.title,
    severity: rule.severity,
    cwe: rule.cwe,
    owasp: rule.owasp,
    cvss: rule.cvss,
    description: rule.description,
    requires_https: rule.requires_https,
  };
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

/** The rule's own title, or "" when it is just the default wording. */
function customTitle(rule: HeaderRule): string {
  return rule.title === `Missing security header: ${rule.header}` ? "" : rule.title;
}

/** Add a new header rule, or edit an existing one. ``rule`` undefined = add. */
function HeaderRuleDialog({
  rule,
  trigger,
  onSaved,
}: {
  rule?: HeaderRule;
  trigger: ReactNode;
  onSaved: () => void;
}) {
  const [open, setOpen] = useState(false);
  const editing = rule !== undefined;
  const [header, setHeader] = useState(rule?.header ?? "");
  const [title, setTitle] = useState(rule ? customTitle(rule) : "");
  const [severity, setSeverity] = useState<HeaderRule["severity"]>(rule?.severity ?? "low");
  const [cwe, setCwe] = useState(rule?.cwe ?? "");
  const [owasp, setOwasp] = useState(rule?.owasp ?? "");
  const [cvss, setCvss] = useState(rule?.cvss ?? "");
  const [description, setDescription] = useState(rule?.description ?? "");
  const [requiresHttps, setRequiresHttps] = useState(rule?.requires_https ?? false);

  // Start from the rule as it is now every time the dialog opens — after a
  // save, a reset or a toggle, the values from the last visit are stale.
  function onOpenChange(next: boolean) {
    if (next) {
      setHeader(rule?.header ?? "");
      setTitle(rule ? customTitle(rule) : "");
      setSeverity(rule?.severity ?? "low");
      setCwe(rule?.cwe ?? "");
      setOwasp(rule?.owasp ?? "");
      setCvss(rule?.cvss ?? "");
      setDescription(rule?.description ?? "");
      setRequiresHttps(rule?.requires_https ?? false);
    }
    setOpen(next);
  }

  const headerName = header.trim().toLowerCase();
  const headerError =
    !editing && headerName && !/^[a-z0-9][a-z0-9-]{0,127}$/.test(headerName)
      ? "Letters, digits and hyphens only"
      : null;
  const cweError = cwe.trim() && !/^CWE-\d+$/.test(cwe.trim()) ? "Looks like CWE-1021" : null;
  const cvssError =
    cvss.trim() && !/^CVSS:\d\.\d(\/[A-Za-z]{1,3}:[A-Za-z]{1,2})+$/.test(cvss.trim())
      ? "Looks like CVSS:3.1/AV:N/AC:L/…"
      : null;

  const save = useMutation({
    mutationFn: () =>
      api.putJson(`/system/scan-header-rules/${headerName}`, {
        title: title.trim(),
        severity,
        cwe: cwe.trim(),
        owasp: owasp.trim(),
        cvss: cvss.trim(),
        description: description.trim(),
        requires_https: requiresHttps,
        enabled: rule?.enabled ?? true,
      }),
    onSuccess: () => {
      setOpen(false);
      onSaved();
      toast(editing ? "Rule updated" : "Rule added", { tone: "success" });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent
        title={editing ? `Edit ${rule.header}` : "Add header rule"}
        description={
          editing
            ? "Tune how a missing header is reported. Reset from the list to return to the built-in default."
            : "Report a missing response header with your own severity and classification."
        }
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              loading={save.isPending}
              disabled={!headerName || !!headerError || !!cweError || !!cvssError}
              onClick={() => save.mutate()}
            >
              {editing ? "Save" : "Add rule"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="hr-header" label="Response header" hint="Lowercase, e.g. x-frame-options" error={headerError}>
            <Input
              id="hr-header"
              value={header}
              disabled={editing}
              onChange={(e) => setHeader(e.target.value)}
              placeholder="x-frame-options"
              className="font-mono text-xs"
            />
          </Field>
          <Field
            id="hr-title"
            label="Finding title"
            hint={`Optional — defaults to “Missing security header: ${headerName || "<header>"}”`}
          >
            <Input id="hr-title" value={title} maxLength={300} onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <Field id="hr-severity" label="Severity">
            <Select value={severity} onValueChange={(v) => setSeverity(v as HeaderRule["severity"])}>
              <SelectTrigger id="hr-severity">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SEVERITIES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {s.charAt(0).toUpperCase() + s.slice(1)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <div className="grid grid-cols-2 gap-2">
            <Field id="hr-cwe" label="CWE" hint="e.g. CWE-1021" error={cweError}>
              <Input id="hr-cwe" value={cwe} onChange={(e) => setCwe(e.target.value)} placeholder="CWE-1021" className="font-mono text-xs" />
            </Field>
            <Field id="hr-owasp" label="OWASP" hint="e.g. A05:2021">
              <Input id="hr-owasp" value={owasp} onChange={(e) => setOwasp(e.target.value)} placeholder="A05:2021" className="font-mono text-xs" />
            </Field>
          </div>
          <Field id="hr-cvss" label="CVSS vector" hint="Optional; a CVSS 3.1 vector" error={cvssError}>
            <Input id="hr-cvss" value={cvss} onChange={(e) => setCvss(e.target.value)} placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N" className="font-mono text-2xs" />
          </Field>
          <Field id="hr-desc" label="Description" hint="Why the missing header matters">
            <Input id="hr-desc" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="No X-Frame-Options, so the page can be framed (clickjacking)." />
          </Field>
          <div className="flex items-center gap-2 text-sm text-fg">
            <Switch
              checked={requiresHttps}
              onCheckedChange={setRequiresHttps}
              aria-label="Only report on HTTPS origins"
            />
            <span>Only report on HTTPS origins</span>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Probe lists whose entries may carry a body signature the response must contain. */
const SIGNED_CATEGORIES = new Set(["sensitive_file", "api_doc"]);

function CategoryPanel({
  cat,
  canManage,
  source,
}: {
  cat: WordlistCategory;
  canManage: boolean;
  /** The release this list's base entries come from; null = built in. */
  source: DefinitionSource | null;
}) {
  const qc = useQueryClient();
  const [value, setValue] = useState("");
  const [signature, setSignature] = useState("");
  const invalidate = () => qc.invalidateQueries({ queryKey: ["scan-wordlists"] });

  const add = useMutation({
    mutationFn: () =>
      api.post("/system/scan-wordlists", {
        category: cat.category,
        value: value.trim(),
        signature: SIGNED_CATEGORIES.has(cat.category) && signature.trim() ? signature.trim() : null,
      }),
    onSuccess: () => {
      setValue("");
      setSignature("");
      invalidate();
      toast("Added to the list", { tone: "success" });
    },
    onError: (e) => toast("Couldn't add", { tone: "error", description: (e as ApiError).message }),
  });
  const toggle = useMutation({
    mutationFn: (v: { id: string; enabled: boolean }) =>
      api.patch(`/system/scan-wordlists/${v.id}`, { enabled: v.enabled }),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/system/scan-wordlists/${id}`),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't remove", { tone: "error", description: (e as ApiError).message }),
  });
  // Turn a built-in entry off or back on (stored as a disabled row server-side).
  const toggleDefault = useMutation({
    mutationFn: (v: { value: string; enabled: boolean }) =>
      api.putJson<Wordlists>("/system/scan-wordlists/default", { category: cat.category, ...v }),
    onSuccess: (data) => qc.setQueryData(["scan-wordlists"], data),
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });

  const defaults = new Set(cat.defaults);
  // Rows that only switch a built-in off are shown on the built-in itself.
  const custom = cat.entries.filter((e) => !defaults.has(e.value));
  const active = new Set(cat.effective);
  const offCount = cat.defaults.filter((d) => !active.has(d)).length;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Probe list"
        title={cat.label}
        info={cat.hint || undefined}
        actions={
          <div className="flex items-center gap-2">
            <SourceBadge source={source} />
            <Badge tone="outline" mono>
              {cat.effective.length} active
            </Badge>
            {canManage && <BulkAddDialog cat={cat} onDone={invalidate} />}
          </div>
        }
      />
      <PanelBody className="space-y-3">
        {canManage && (
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (value.trim()) add.mutate();
            }}
          >
            {/* Fixed-width wrappers: the input itself is full-width by design. */}
            <div className="w-64 max-w-full">
              <Input
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder={PLACEHOLDER[cat.category] ?? "value"}
                aria-label={`New entry for ${cat.label}`}
                className="font-mono text-xs"
              />
            </div>
            {SIGNED_CATEGORIES.has(cat.category) && (
              <div className="w-64 max-w-full">
                <Input
                  value={signature}
                  onChange={(e) => setSignature(e.target.value)}
                  placeholder="body signature (optional)"
                  aria-label="Body signature"
                  className="text-xs"
                />
              </div>
            )}
            <Button type="submit" size="sm" variant="primary" loading={add.isPending} disabled={!value.trim()}>
              <Plus /> Add
            </Button>
          </form>
        )}

        {/* Operator-added entries (toggle / delete). */}
        {custom.length > 0 && (
          <div>
            <div className="label-mono mb-1.5">Added ({custom.length})</div>
            <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
              {custom.map((e) => (
                <div key={e.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
                  <span className="flex min-w-0 items-center gap-2 font-mono text-xs text-fg">
                    <span className={cn("truncate", !e.enabled && "line-through opacity-50")}>{e.value}</span>
                    {e.signature && <Badge tone="outline" mono>sig: {e.signature}</Badge>}
                    {!e.enabled && <Badge tone="outline">off</Badge>}
                  </span>
                  {canManage && (
                    <span className="flex shrink-0 items-center gap-2">
                      <Switch
                        checked={e.enabled}
                        onCheckedChange={(enabled) => toggle.mutate({ id: e.id, enabled })}
                        aria-label={`${e.enabled ? "Disable" : "Enable"} ${e.value}`}
                      />
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => remove.mutate(e.id)}
                        aria-label={`Remove ${e.value}`}
                      >
                        <Trash2 />
                      </Button>
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Built-in defaults: click one to switch it off or back on. */}
        <div>
          <div className="label-mono mb-1.5">
            Built-in ({cat.defaults.length}
            {offCount > 0 && ` · ${offCount} off`})
          </div>
          <div className="flex flex-wrap gap-1">
            {cat.defaults.map((d) => {
              const on = active.has(d);
              const chip = cn(
                "inline-flex h-5 max-w-full items-center rounded-[var(--radius-sm)] border border-border-strong px-1.5 font-mono text-2xs",
                on ? "text-fg" : "text-fg-subtle line-through opacity-60",
              );
              return canManage ? (
                <button
                  key={d}
                  type="button"
                  aria-pressed={on}
                  title={on ? "Click to stop probing this" : "Off — click to probe it again"}
                  disabled={toggleDefault.isPending}
                  onClick={() => toggleDefault.mutate({ value: d, enabled: !on })}
                  className={cn(chip, "hover:border-fg-muted hover:bg-surface-hover")}
                >
                  <span className="truncate">{d}</span>
                </button>
              ) : (
                <span key={d} className={chip}>
                  <span className="truncate">{d}</span>
                </span>
              );
            })}
          </div>
        </div>
      </PanelBody>
    </Panel>
  );
}

/** Paste many entries at once, one per line. Reports what was added, what was
 *  already there, and which lines were rejected and why. */
function BulkAddDialog({ cat, onDone }: { cat: WordlistCategory; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [result, setResult] = useState<WordlistBulkResult | null>(null);
  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);

  const add = useMutation({
    mutationFn: () =>
      api.post<WordlistBulkResult>("/system/scan-wordlists/bulk", { category: cat.category, values: lines }),
    onSuccess: (r) => {
      onDone();
      if (r.invalid.length === 0) {
        setOpen(false);
        toast(`${r.added} added to ${cat.label}`, {
          tone: "success",
          description: r.skipped.length ? `${r.skipped.length} were already in the list.` : undefined,
        });
      } else {
        // Keep the rejected lines in the box so they can be corrected.
        setResult(r);
        setText(r.invalid.map((i) => i.value).join("\n"));
      }
    },
    onError: (e) => toast("Couldn't add", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (o) {
          setText("");
          setResult(null);
        }
      }}
    >
      <DialogTrigger asChild>
        <Button size="sm">
          <ListPlus /> Add several
        </Button>
      </DialogTrigger>
      <DialogContent
        title={`Add to ${cat.label}`}
        description="One entry per line. Entries already in the list are skipped."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              loading={add.isPending}
              disabled={lines.length === 0 || lines.length > 2000}
              onClick={() => add.mutate()}
            >
              Add {lines.length || ""} {lines.length === 1 ? "entry" : "entries"}
            </Button>
          </>
        }
      >
        <div className="space-y-2">
          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={8}
            spellCheck={false}
            aria-label={`Entries for ${cat.label}, one per line`}
            placeholder={PLACEHOLDER[cat.category] ?? "value"}
            className={cn(inputClass, "h-auto min-h-40 resize-y py-2 font-mono text-xs leading-5")}
          />
          {lines.length > 2000 && <p className="text-xs text-danger">At most 2,000 entries at a time.</p>}
          {result && (
            <div className="rounded-[var(--radius-md)] border border-border p-2.5 text-xs">
              <p className="text-fg">
                {result.added} added
                {result.skipped.length > 0 && ` · ${result.skipped.length} already in the list`} ·{" "}
                <span className="text-danger">{result.invalid.length} rejected</span> (left above to correct)
              </p>
              <ul className="mt-1.5 max-h-32 space-y-0.5 overflow-y-auto">
                {result.invalid.map((i) => (
                  <li key={i.value} className="text-fg-muted">
                    <span className="font-mono text-fg">{i.value}</span> — {i.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
