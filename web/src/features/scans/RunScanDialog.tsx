import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Ban,
  Check,
  ChevronDown,
  EthernetPort,
  ListChecks,
  Network,
  Radar,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Swords,
  Users,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  InfoTip,
  Input,
  Label,
  Segmented,
  Switch,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge, FeatureNote } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError, errorReasons } from "@/lib/api";
import { cn } from "@/lib/cn";
import { DATA_SENSITIVITY, SCAN_INTENSITY, SCAN_PROFILE, TEST_CLASS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type {
  CatalogFunction,
  Project,
  Scan,
  ScanIntensity,
  ScanProfile,
  SystemState,
  Target,
  TestClass,
} from "@/lib/types";
import type { ScanSettingsPayload } from "@/lib/types_ext";
import type { ScanPreset } from "@/lib/types_scans";
import { PlanNotes } from "./PlanNotes";
import { DEFAULT_PORTS, portsFrom, portsProblem } from "./ports";
import { PortsField } from "./PortsField";
import { PresetPicker } from "./PresetPicker";
import { approvedToast } from "./queue";

type Phase = "configure" | "review";

/** What each intensity runs by default; "Choose checks" starts from it. Mirrors
 *  the presets in api/app/scanning/planner.py. */
const PASSIVE: TestClass[] = [
  "security_headers",
  "banner_disclosure",
  "insecure_cookies",
  "cors_misconfig",
  "transport_security",
  "tls_certificate",
  "well_known_files",
  "page_content",
  "client_scripts",
];
const ACTIVE: TestClass[] = [
  ...PASSIVE,
  "verbose_errors",
  "input_reflection",
  "open_redirect",
  "http_methods",
  "api_exposure",
  "host_header",
  "injection_probes",
  "out_of_band",
  "graphql",
  "access_matrix",
  "session_management",
];
const PRESET: Record<ScanIntensity, TestClass[]> = {
  passive: PASSIVE,
  active: ACTIVE,
  safe: ACTIVE,
  thorough: [...ACTIVE, "directory_listing", "sensitive_files"],
};
const BASELINE = PRESET.thorough;

export function RunScanDialog({
  target,
  trigger,
  attack = false,
}: {
  target: Target;
  trigger: React.ReactNode;
  /** Opened from an app's analysis to attack its backend: the dialog starts
   *  open, on a Focus scan of the approved functions with the destructive
   *  checks asked for. Nothing is planned until the tester says so, and the
   *  project's authorization and the reviewer's approval stand as ever. */
  attack?: boolean;
}) {
  const { can, user } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(attack);
  const [phase, setPhase] = useState<Phase>("configure");
  const [profile, setProfile] = useState<ScanProfile>(attack ? "focus" : "full");
  const [intensity, setIntensity] = useState<ScanIntensity>("active");
  const [scan, setScan] = useState<Scan | null>(null);
  const [note, setNote] = useState("");
  const [functionIds, setFunctionIds] = useState<string[]>([]);
  const [destructive, setDestructive] = useState(attack);
  // Advanced: a custom check selection (null = the intensity's preset) and rate.
  const [advanced, setAdvanced] = useState(false);
  const [customChecks, setCustomChecks] = useState<TestClass[] | null>(null);
  const [rate, setRate] = useState("");
  // Opt in to a bounded same-origin crawl; a Focus scan stays on its functions.
  const [crawl, setCrawl] = useState(false);
  // With the crawl: open each page in a browser too (a single-page app).
  const [render, setRender] = useState(false);
  // Opt in to a port scan of the target's host, and the ports it asks.
  const [portScan, setPortScan] = useState(false);
  const [ports, setPorts] = useState<string>(DEFAULT_PORTS);
  // A network range has hosts, not an application: its scan is host discovery
  // and the services of the hosts found, whatever else is asked.
  const range = target.type === "network_range";

  // What the edition includes. Unknown counts as included: the server decides.
  const ent = useEntitlements();
  const focusLicensed = ent.has("focus");
  const nucleiLicensed = ent.has("scan.nuclei");
  const zapLicensed = ent.has("scan.zap");
  const destructiveLicensed = ent.has("scan.destructive");
  // Any scan of a target with login credentials is an authenticated scan.
  const authBlocked = target.auth_kind !== "none" && !ent.has("scan.authenticated");

  const settings = useQuery({
    queryKey: ["scan-settings"],
    queryFn: () => api.get<ScanSettingsPayload>("/system/scan-settings"),
    enabled: open,
  });
  const engines = useQuery({
    queryKey: ["scan-engines"],
    queryFn: () =>
      api.get<{
        nuclei: { available: boolean; templates: boolean };
        zap?: { available: boolean };
        render?: { available: boolean };
        out_of_band?: { available: boolean; listening: boolean };
      }>(
        "/system/scan-engines",
      ),
    enabled: open,
  });
  const disabledChecks = new Set(settings.data?.settings.disabled_checks ?? []);
  // The out-of-band check needs a callback address the target can reach. Until
  // one is configured the server leaves the check out of every plan, so it is
  // shown as unavailable rather than counted.
  const oobAvailable = engines.data?.out_of_band?.available ?? false;
  if (!oobAvailable) disabledChecks.add("out_of_band");
  // The checks that ask as an account need one: the server plans them only
  // for a target that has a login.
  const signsIn = (target.auth_kind ?? "none") !== "none";
  if (!signsIn) {
    disabledChecks.add("access_matrix");
    disabledChecks.add("session_management");
  }
  const renderAvailable = engines.data?.render?.available ?? false;
  const defaultRate = settings.data
    ? { passive: settings.data.settings.rate_passive, thorough: settings.data.settings.rate_thorough }[
        intensity as "passive" | "thorough"
      ] ?? settings.data.settings.rate_active
    : null;
  const selectedChecks = (customChecks ?? PRESET[intensity]).filter((c) => !disabledChecks.has(c));
  const rateNumber = rate.trim() === "" ? null : Number(rate);
  const rateInvalid = rateNumber !== null && !(rateNumber >= 0.1 && rateNumber <= 50);

  const halted = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
    enabled: open,
  });

  const project = useQuery({
    queryKey: ["project", target.project_id],
    queryFn: () => api.get<Project>(`/projects/${target.project_id}`),
    enabled: open,
  });
  const destructiveAuthorized = project.data?.allow_destructive ?? false;
  // A port scan needs the project's authorization, as a destructive scan does.
  const portScanAuthorized = project.data?.allow_port_scan ?? false;
  // Known to be off (not merely still loading): said, with where to change it.
  const portScanRefused = project.data !== undefined && !portScanAuthorized;
  const withPortScan = portScan && portScanAuthorized;
  const portsMissing = (range || withPortScan) && portsProblem(ports) !== "";

  const nucleiAvailable = engines.data?.nuclei.available ?? false;
  const [useNuclei, setUseNuclei] = useState(false);
  const zapAvailable = engines.data?.zap?.available ?? false;
  const [useZap, setUseZap] = useState(false);
  const withNuclei = useNuclei && nucleiAvailable && nucleiLicensed;
  const withZap = useZap && zapAvailable && zapLicensed;
  // ZAP attacks only in a scan that carries both keys of the destructive
  // authorization; without them the switch is not offered.
  const [zapActive, setZapActive] = useState(false);
  const mayAttack = destructive && destructiveAuthorized && destructiveLicensed;
  const withZapActive = withZap && zapActive && mayAttack;

  const catalog = useQuery({
    queryKey: ["target-catalog", target.id],
    queryFn: () => api.get<CatalogFunction[]>(`/targets/${target.id}/catalog`),
    enabled: open && profile === "focus",
  });

  // Default the Focus scope to the whole approved pool; re-sync when it changes
  // (render-time state adjustment — the documented alternative to an effect).
  const poolKey = profile === "focus" ? (catalog.data?.map((f) => f.id).join(",") ?? "") : "";
  const [syncedPool, setSyncedPool] = useState("");
  if (poolKey !== syncedPool) {
    setSyncedPool(poolKey);
    setFunctionIds(profile === "focus" && catalog.data ? catalog.data.map((f) => f.id) : []);
  }

  const rateBody = rateNumber !== null && !rateInvalid ? { rate_per_second: rateNumber } : {};
  const plan = useMutation({
    mutationFn: () =>
      api.post<Scan>(
        `/targets/${target.id}/scans`,
        range
          ? // Only these matter for a range; the plan is the same whatever else is said.
            { profile, ports: ports.trim(), ...rateBody }
          : {
              profile,
              intensity,
              function_ids: profile === "focus" ? functionIds : [],
              destructive: destructive && destructiveAuthorized && destructiveLicensed,
              use_nuclei: withNuclei,
              use_zap: withZap,
              zap_active: withZapActive,
              // Only sent when the selection differs from the preset, so an ordinary
              // scan keeps following the intensity.
              ...(customChecks ? { checks: selectedChecks } : {}),
              ...rateBody,
              crawl: crawl && profile !== "focus",
              render: crawl && render && renderAvailable && profile !== "focus",
              port_scan: withPortScan,
              ports: withPortScan ? ports.trim() : null,
            },
      ),
    onSuccess: (s) => {
      setScan(s);
      setPhase("review");
      invalidate();
    },
    onError: (e) => {
      // A 409 is a refusal with reasons: the form shows it (PlanRefusal).
      if (!(e instanceof ApiError && e.status === 409)) {
        toast("Couldn't plan scan", { tone: "error", description: (e as ApiError).message });
      }
    },
  });
  // Four eyes: when the approval policy asks for it, the requester cannot approve.
  const needsOther = !!scan?.plan.second_approver_required && scan.requested_by === user?.id;

  const approve = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan!.id}/approve`, { note }),
    onSuccess: (s) => {
      invalidate();
      setOpen(false);
      const { title, description } = approvedToast(s);
      toast(title, {
        tone: "success",
        description: description ?? "Track it on the Scans dashboard.",
      });
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: (e as ApiError).message }),
  });

  const reject = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan!.id}/reject`, { note }),
    onSuccess: () => {
      invalidate();
      setOpen(false);
      toast("Plan rejected", { tone: "default" });
    },
    onError: (e) => toast("Couldn't reject", { tone: "error", description: (e as ApiError).message }),
  });

  function invalidate() {
    qc.invalidateQueries({ queryKey: ["scans"] });
    qc.invalidateQueries({ queryKey: ["target", target.id, "scans"] });
    qc.invalidateQueries({ queryKey: ["project-targets"] });
  }

  function reset() {
    setPhase("configure");
    setScan(null);
    setNote("");
    setProfile("full");
    setIntensity("active");
    setFunctionIds([]);
    setDestructive(false);
    setUseNuclei(false);
    setUseZap(false);
    setAdvanced(false);
    setCustomChecks(null);
    setRate("");
    setCrawl(false);
    setPortScan(false);
    setPorts(DEFAULT_PORTS);
    setSyncedPool("");
    plan.reset();
  }

  /** A preset fills the form; every field stays editable afterwards. A preset
   *  never carries the destructive opt-in, and a Focus preset still needs its
   *  functions chosen here. */
  function applyPreset(p: ScanPreset) {
    setProfile(p.profile);
    setIntensity(p.intensity === "safe" ? "active" : p.intensity);
    setCustomChecks(p.checks ? BASELINE.filter((c) => p.checks!.includes(c)) : null);
    setRate(p.rate_per_second === null ? "" : String(p.rate_per_second));
    // An engine the edition lacks stays off; the preset is still usable.
    setUseNuclei(p.use_nuclei && nucleiLicensed);
    setCrawl(p.options?.crawl === true);
    setRender(p.options?.render === true);
    setUseZap(p.options?.zap === true && zapLicensed);
    // Without the project's authorization the switch stays off (withPortScan).
    setPortScan(p.options?.port_scan === true);
    setPorts(portsFrom(p.options?.ports));
    // Show what the preset changed from the plain intensity.
    setAdvanced(p.checks !== null || p.rate_per_second !== null);
  }

  function toggleCheck(c: TestClass) {
    setCustomChecks((cur) => {
      const base = cur ?? PRESET[intensity];
      return base.includes(c) ? base.filter((x) => x !== c) : BASELINE.filter((x) => x === c || base.includes(x));
    });
  }

  function toggleFn(id: string) {
    setFunctionIds((ids) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]));
  }

  const focusEmpty = profile === "focus" && (catalog.data?.length ?? 0) === 0;
  const focusUnselected = profile === "focus" && functionIds.length === 0;
  const focusBlocked = profile === "focus" && !focusLicensed;

  const nothingToRun = !range && selectedChecks.length === 0 && !withNuclei && !withZap && !withPortScan;

  const blocked = plan.error instanceof ApiError && plan.error.status === 409;
  const blockReasons = blocked ? errorReasons(plan.error) : [];
  // The gate answers with its reasons as a list. Any other 409 (the kill
  // switch, a destructive scan the project has not granted) is one sentence.
  const gateRefused =
    blocked && Array.isArray(((plan.error as ApiError).detail as { reasons?: unknown } | null)?.reasons);
  const canApprove = can("scans:run");

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) reset();
      }}
    >
      {trigger}
      <DialogContent
        className="max-w-md"
        title={phase === "review" ? "Review plan" : "Plan a scan"}
        description={<span className="font-mono text-xs">{target.hostname}</span>}
        footer={
          phase === "review" && scan ? (
            <>
              <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => reject.mutate()}>
                <X /> Reject
              </Button>
              {needsOther ? (
                // The plan is saved and waiting; leaving it is the way forward.
                <Button size="sm" variant="primary" onClick={() => setOpen(false)}>
                  <Users /> Leave for a second approver
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="primary"
                  loading={approve.isPending}
                  disabled={!canApprove}
                  onClick={() => approve.mutate()}
                >
                  <Check /> Approve & run
                </Button>
              )}
            </>
          ) : (
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button
                size="sm"
                variant="primary"
                loading={plan.isPending}
                disabled={
                  halted.data?.scanning_halted ||
                  focusUnselected ||
                  focusBlocked ||
                  authBlocked ||
                  nothingToRun ||
                  rateInvalid ||
                  portsMissing ||
                  (range && portScanRefused)
                }
                onClick={() => plan.mutate()}
              >
                <Radar /> Build plan
              </Button>
            </>
          )
        }
      >
        {halted.data?.scanning_halted && phase === "configure" ? (
          <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" />
            <div className="text-sm text-fg">
              Scanning is halted by the kill switch. Resume from the Scans dashboard before planning.
            </div>
          </div>
        ) : phase === "review" && scan ? (
          <PlanReview
            scan={scan}
            note={note}
            setNote={setNote}
            canApprove={canApprove}
            needsOther={needsOther}
          />
        ) : range ? (
          <RangeScanForm
            projectId={target.project_id}
            refused={portScanRefused}
            profile={profile}
            setProfile={setProfile}
            ports={ports}
            setPorts={setPorts}
            rate={rate}
            setRate={setRate}
            rateInvalid={rateInvalid}
            defaultRate={defaultRate}
          >
            {blocked && (
              <PlanRefusal
                title={gateRefused ? "The gate refused this scan" : "This scan was not planned"}
                reasons={blockReasons}
              />
            )}
          </RangeScanForm>
        ) : (
          <div className="space-y-4">
            <PresetPicker onPick={applyPreset} />
            <div>
              <Label className="mb-2 block">Profile</Label>
              <div className="flex flex-wrap items-center gap-2">
                <Segmented<ScanProfile>
                  label="Scan profile"
                  value={profile}
                  onChange={setProfile}
                  options={(["quick", "full", "focus"] as ScanProfile[]).map((p) => ({
                    value: p,
                    label: SCAN_PROFILE[p].label,
                  }))}
                />
                {/* Next to Focus, the profile the edition may lack. */}
                <EditionBadge feature="focus" />
              </div>
              <p className="mt-1.5 text-xs text-fg-subtle">{SCAN_PROFILE[profile].hint}</p>
              {focusBlocked && <FeatureNote feature="focus" className="mt-1.5" />}
            </div>
            {authBlocked && (
              <FeatureNote feature="scan.authenticated">
                This target has login credentials: clear them on its page to scan it anonymously.
              </FeatureNote>
            )}
            <div>
              <Label className="mb-2 block">Intensity</Label>
              <Segmented<ScanIntensity>
                label="Scan intensity"
                value={intensity}
                onChange={(i) => {
                  setIntensity(i);
                  setCustomChecks(null); // a new preset replaces a custom selection
                }}
                options={(["passive", "active", "thorough"] as ScanIntensity[]).map((i) => ({
                  value: i,
                  label: SCAN_INTENSITY[i].label,
                }))}
              />
              <p className="mt-1.5 text-xs text-fg-subtle">{SCAN_INTENSITY[intensity].hint}</p>
            </div>

            {profile === "focus" && (
              <div>
                <Label className="mb-2 block">Scope — approved functions</Label>
                {focusEmpty ? (
                  <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3">
                    <ListChecks className="mt-0.5 size-4 shrink-0 text-fg-subtle" />
                    <div className="text-xs text-fg-muted">
                      No approved functions for this target yet. Build and approve a Function
                      Catalog from the target's panel first.
                    </div>
                  </div>
                ) : (
                  <div className="max-h-44 space-y-1 overflow-y-auto rounded-[var(--radius-md)] border border-border p-1.5">
                    {catalog.data?.map((fn) => (
                      <label
                        key={fn.id}
                        className="flex cursor-pointer items-center gap-2 rounded-[var(--radius-sm)] px-1.5 py-1 hover:bg-surface-hover"
                      >
                        <Checkbox
                          checked={functionIds.includes(fn.id)}
                          onCheckedChange={() => toggleFn(fn.id)}
                          aria-label={`Scope ${fn.path}`}
                        />
                        <Badge tone="outline" mono>{fn.method}</Badge>
                        <span className="min-w-0 flex-1 truncate font-mono text-xs text-fg">{fn.path}</span>
                        <span className="text-2xs text-fg-subtle">{DATA_SENSITIVITY[fn.data_sensitivity].label}</span>
                      </label>
                    ))}
                  </div>
                )}
                {!focusEmpty && (
                  <p className="mt-1.5 text-xs text-fg-subtle">
                    {functionIds.length} of {catalog.data?.length ?? 0} functions in scope.
                    Findings trace back to their function and spec section.
                  </p>
                )}
              </div>
            )}

            {/* Advanced: pick the checks yourself and set this scan's request rate. */}
            <div className="rounded-[var(--radius-md)] border border-border">
              <button
                type="button"
                aria-expanded={advanced}
                onClick={() => setAdvanced((v) => !v)}
                className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-sm text-fg hover:bg-surface-hover"
              >
                <span>
                  <span className="font-medium">Checks and rate</span>
                  <span className="ml-2 font-mono text-2xs text-fg-subtle">
                    {selectedChecks.length} check{selectedChecks.length === 1 ? "" : "s"}
                    {customChecks ? " · custom" : ""}
                    {(rateNumber ?? defaultRate) !== null && ` · ${rateNumber ?? defaultRate} req/s`}
                  </span>
                </span>
                <ChevronDown className={cn("size-3.5 text-fg-subtle transition-transform", advanced && "rotate-180")} />
              </button>
              {advanced && (
                <div className="space-y-3 border-t border-border p-3">
                  <div className="grid grid-cols-2 gap-x-3 gap-y-1">
                    {BASELINE.map((c) => {
                      const off = disabledChecks.has(c);
                      return (
                        <label
                          key={c}
                          title={
                            off
                              ? c === "out_of_band" && !oobAvailable
                                ? "Needs the callback listener: set RS_OAST_PUBLIC_URL and run it"
                                : TEST_CLASS[c].accounts && !signsIn
                                  ? "Needs a login: set one under Login on the target's page"
                                  : "Switched off in Scan configuration"
                              : TEST_CLASS[c].hint
                          }
                          className={cn(
                            "flex items-center gap-2 rounded-[var(--radius-sm)] px-1 py-0.5 text-xs",
                            off ? "cursor-not-allowed text-fg-subtle line-through" : "cursor-pointer text-fg hover:bg-surface-hover",
                          )}
                        >
                          <Checkbox
                            checked={!off && selectedChecks.includes(c)}
                            disabled={off}
                            onCheckedChange={() => toggleCheck(c)}
                            aria-label={TEST_CLASS[c].label}
                          />
                          {TEST_CLASS[c].label}
                        </label>
                      );
                    })}
                  </div>
                  {customChecks && (
                    <button
                      type="button"
                      className="text-xs text-fg-muted underline hover:text-fg"
                      onClick={() => setCustomChecks(null)}
                    >
                      Back to the {SCAN_INTENSITY[intensity].label} preset
                    </button>
                  )}
                  <div>
                    <Label htmlFor="scan-rate" className="mb-1.5 block">
                      Requests per second
                    </Label>
                    <div className="flex items-center gap-2.5">
                      <div className="w-24 shrink-0">
                        <Input
                          id="scan-rate"
                          type="number"
                          min={0.1}
                          max={50}
                          step={0.5}
                          value={rate}
                          aria-invalid={rateInvalid}
                          onChange={(e) => setRate(e.target.value)}
                          placeholder={defaultRate !== null ? String(defaultRate) : "default"}
                          className="font-mono text-xs"
                        />
                      </div>
                      <span className={cn("text-xs", rateInvalid ? "text-danger" : "text-fg-subtle")}>
                        {rateInvalid
                          ? "Between 0.1 and 50"
                          : "Leave empty for the intensity's rate; lower it for a fragile target."}
                      </span>
                    </div>
                  </div>
                  {nothingToRun && (
                    <p className="text-xs text-danger">Select at least one check.</p>
                  )}
                </div>
              )}
            </div>

            {profile !== "focus" && (
              <div className="rounded-[var(--radius-md)] border border-border p-3">
                <div className="flex items-start gap-2.5">
                  <Switch
                    checked={crawl}
                    onCheckedChange={setCrawl}
                    aria-label="Crawl the site first"
                    className="mt-0.5"
                  />
                  <span>
                    <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                      <Network className="size-3.5 text-fg-muted" /> Crawl the site first
                      <InfoTip label="About Crawl the site first">
                        Follows links, GET forms, robots.txt and sitemap.xml on this origin
                        {settings.data
                          ? ` — up to ${settings.data.settings.crawl_max_pages} pages, ${settings.data.settings.crawl_max_depth} links deep`
                          : ""}
                        . The per-page checks then run on every page found, not just the base URL.
                        GET only; excluded paths and logout links are left alone.
                      </InfoTip>
                    </span>
                  </span>
                </div>
                {crawl && renderAvailable && (
                  <div className="mt-3 flex items-start gap-2.5 border-t border-border pt-3">
                    <Switch
                      checked={render}
                      onCheckedChange={setRender}
                      aria-label="Render pages in a browser"
                      className="mt-0.5"
                    />
                    <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                      Render pages in a browser
                      <InfoTip label="About Render pages in a browser">
                        For JavaScript applications: each page is also opened in Chromium, so links and
                        API calls its scripts make are found. The browser sends nothing by itself — every
                        request a page makes is held to this scan&apos;s scope, rate and budget, and only
                        GET requests are sent. Nothing is clicked. Adds requests to the estimate.
                      </InfoTip>
                    </span>
                  </div>
                )}
              </div>
            )}

            {nucleiAvailable && (
              <div className="rounded-[var(--radius-md)] border border-border p-3">
                <div className="flex items-start gap-2.5">
                  <Switch
                    checked={useNuclei && nucleiLicensed}
                    onCheckedChange={setUseNuclei}
                    disabled={!canApprove || !nucleiLicensed}
                    aria-label="Include Nuclei templates"
                    className="mt-0.5"
                  />
                  <span>
                    <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                      <Radar className="size-3.5 text-fg-muted" /> Include Nuclei templates (CVE)
                      <InfoTip label="About Include Nuclei templates (CVE)">
                        Runs the imported Nuclei template library on top of the baseline — thousands of
                        non-destructive CVE and misconfiguration checks. All traffic goes through the
                        same scope-enforced egress proxy.
                      </InfoTip>
                      <EditionBadge feature="scan.nuclei" />
                    </span>
                  </span>
                </div>
              </div>
            )}

            {zapAvailable && (
              <div className="rounded-[var(--radius-md)] border border-border p-3">
                <div className="flex items-start gap-2.5">
                  <Switch
                    checked={useZap && zapLicensed}
                    onCheckedChange={setUseZap}
                    disabled={!canApprove || !zapLicensed}
                    aria-label="Include ZAP passive scan"
                    className="mt-0.5"
                  />
                  <span>
                    <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                      <ScanSearch className="size-3.5 text-fg-muted" /> Include ZAP passive scan
                      <InfoTip label="About Include ZAP passive scan">
                        ZAP&apos;s spider follows the site&apos;s links (GET only; forms are not submitted) and
                        ZAP reads every response for what it gives away. No attack requests are sent. All
                        traffic goes through the same scope-enforced egress proxy.
                      </InfoTip>
                      <EditionBadge feature="scan.zap" />
                    </span>
                  </span>
                </div>
                {withZap && (
                  <div className="mt-3 flex items-start gap-2.5 border-t border-border pt-3">
                    <Switch
                      checked={withZapActive}
                      onCheckedChange={setZapActive}
                      disabled={!canApprove || !mayAttack}
                      aria-label="Have ZAP attack (active scan)"
                      className="mt-0.5"
                    />
                    <span>
                      <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                        Have ZAP attack (active scan)
                        <InfoTip label="About Have ZAP attack (active scan)">
                          Instead of reading: ZAP writes attack values into the parameters of the pages,
                          forms and approved functions this run hands it — nothing it finds by itself — with
                          a vetted list of rules. A form sent by POST is sent many times, each time doing
                          what it does. The plan lists the rules.
                        </InfoTip>
                      </span>
                      <span className="mt-1 block text-xs text-fg-muted">
                        {mayAttack
                          ? "A form sent by POST is sent many times, each time doing what it does."
                          : "Needs destructive testing switched on below, and the project's authorization for it: an active scan sends attack requests."}
                      </span>
                    </span>
                  </div>
                )}
              </div>
            )}

            <div className="rounded-[var(--radius-md)] border border-border p-3">
              <div className="flex items-start gap-2.5">
                <Switch
                  checked={withPortScan}
                  onCheckedChange={setPortScan}
                  disabled={!canApprove || !portScanAuthorized}
                  aria-label="Include network services (port scan)"
                  className="mt-0.5"
                />
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                    <EthernetPort className="size-3.5 text-fg-muted" /> Include network services (port scan)
                    <InfoTip label="About Include network services (port scan)">
                      For each listed TCP port of this target&apos;s host a connection is opened, what the
                      service says first is read for a moment, and it is closed. Nothing is sent and no
                      login is tried. Reports the open ports, services that should not be reachable
                      (Telnet, FTP, databases, remote desktop, container control ports) and
                      known-vulnerable versions a service announces.
                    </InfoTip>
                  </span>
                  {portScanRefused && <PortScanNotAuthorized projectId={target.project_id} className="mt-1.5" />}
                </span>
              </div>
              {withPortScan && (
                <div className="mt-3 border-t border-border pt-3">
                  <PortsField id="scan-ports" value={ports} onChange={setPorts} />
                </div>
              )}
            </div>

            <DestructiveOptIn
              authorized={destructiveAuthorized}
              licensed={destructiveLicensed}
              value={destructive}
              onChange={setDestructive}
              canRun={canApprove}
            />

            {blocked && (
              <PlanRefusal
                title={gateRefused ? "The gate refused this scan" : "This scan was not planned"}
                reasons={blockReasons}
              />
            )}

            <p className="border-t border-border pt-3 font-mono text-2xs text-fg-subtle uppercase">
              {destructive && destructiveAuthorized && destructiveLicensed
                ? "Destructive · state-changing · scope-enforced · awaits your approval"
                : "Non-destructive · read-only requests · scope-enforced · awaits your approval"}
            </p>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

/** Said where a port scan is offered but the project has not authorized one. */
function PortScanNotAuthorized({ projectId, className }: { projectId: string; className?: string }) {
  return (
    <span className={cn("flex items-start gap-1.5 text-xs text-fg-subtle", className)}>
      <Ban className="mt-0.5 size-3 shrink-0" aria-hidden />
      <span>
        Not authorized for this project — switch on Allow port scans in{" "}
        <Link to={`/projects/${projectId}`} className="text-fg-muted underline hover:text-fg">
          the project
        </Link>
        .
      </span>
    </span>
  );
}

const RANGE_PROFILE_HINT: Record<"quick" | "full", string> = {
  quick: "Report High/Critical findings only; the lists of hosts and of open ports are left out",
  full: "Report findings at every severity, with the lists of hosts and of open ports",
};

/** What is asked for a scan of a network range: the profile, the ports and the
 *  rate. Intensity, checks, the crawl, the engines, Focus and destructive tests
 *  are about an application, and a range has none. */
function RangeScanForm({
  projectId,
  refused,
  profile,
  setProfile,
  ports,
  setPorts,
  rate,
  setRate,
  rateInvalid,
  defaultRate,
  children,
}: {
  projectId: string;
  /** The project has not authorized port scans, so the range cannot be scanned. */
  refused: boolean;
  profile: ScanProfile;
  setProfile: (p: ScanProfile) => void;
  ports: string;
  setPorts: (p: string) => void;
  rate: string;
  setRate: (r: string) => void;
  rateInvalid: boolean;
  defaultRate: number | null;
  children?: React.ReactNode;
}) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-1.5 text-xs text-fg-muted">
        Host discovery, then the network services of each host found.
        <InfoTip label="About scanning a range">
          <p>
            <span className="font-medium text-fg">Host discovery.</span> Each address of the range is
            asked for a TCP connection on ports 22, 80, 135, 443, 445 and 3389. An address that accepts
            or refuses any of them is taken as a host. A host that drops them all is not found; ICMP is
            not used.
          </p>
          <p>
            <span className="font-medium text-fg">Network services.</span> Each host found is then asked
            on the ports chosen below: a connection is opened, what the service says first is read for a
            moment, and it is closed. Nothing is sent and no login is tried.
          </p>
        </InfoTip>
      </div>

      {refused && (
        <div className="rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3">
          <PortScanNotAuthorized projectId={projectId} />
        </div>
      )}

      <div>
        <Label className="mb-2 block">Profile</Label>
        <Segmented<ScanProfile>
          label="Scan profile"
          value={profile}
          onChange={setProfile}
          options={(["quick", "full"] as ScanProfile[]).map((p) => ({ value: p, label: SCAN_PROFILE[p].label }))}
        />
        <p className="mt-1.5 text-xs text-fg-subtle">{RANGE_PROFILE_HINT[profile === "quick" ? "quick" : "full"]}</p>
      </div>

      <PortsField id="scan-ports" value={ports} onChange={setPorts} />

      <div>
        <Label htmlFor="scan-rate" className="mb-1.5 block">
          Connection attempts per second
        </Label>
        <div className="flex items-center gap-2.5">
          <div className="w-24 shrink-0">
            <Input
              id="scan-rate"
              type="number"
              min={0.1}
              max={50}
              step={0.5}
              value={rate}
              aria-invalid={rateInvalid}
              onChange={(e) => setRate(e.target.value)}
              placeholder={defaultRate !== null ? String(defaultRate) : "default"}
              className="font-mono text-xs"
            />
          </div>
          <span className={cn("text-xs", rateInvalid ? "text-danger" : "text-fg-subtle")}>
            {rateInvalid
              ? "Between 0.1 and 50"
              : "For the whole range. Leave empty for the configured rate; lower it for a fragile network."}
          </span>
        </div>
      </div>

      {children}

      <p className="border-t border-border pt-3 font-mono text-2xs text-fg-subtle uppercase">
        Non-destructive · TCP connections only · nothing is sent · scope-enforced · awaits your approval
      </p>
    </div>
  );
}

/** Why "Build plan" was refused. It sits at the end of a form that scrolls and
 *  no toast says it, so it brings itself into view and is announced. */
function PlanRefusal({ title, reasons }: { title: string; reasons: string[] }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => ref.current?.scrollIntoView({ block: "nearest" }), []);
  return (
    <div
      ref={ref}
      role="alert"
      className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3"
    >
      <div className="text-sm font-medium text-fg">{title}</div>
      <ul className="mt-1.5 space-y-1">
        {reasons.map((r) => (
          <li key={r} className="flex items-start gap-1.5 text-xs text-fg-muted">
            <X className="mt-0.5 size-3 shrink-0 text-danger" />
            {r}
          </li>
        ))}
      </ul>
    </div>
  );
}

function PlanReview({
  scan,
  note,
  setNote,
  canApprove,
  needsOther,
}: {
  scan: Scan;
  note: string;
  setNote: (v: string) => void;
  canApprove: boolean;
  needsOther: boolean;
}) {
  const checks = scan.plan.test_classes ?? [];
  const destructiveClasses = scan.plan.destructive_classes ?? [];
  // A range's plan: its intensity says nothing, its ports do, and what it
  // counts are connection attempts.
  const range = checks.includes("host_discovery");
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="accent">
          <ShieldCheck /> Gate cleared
        </Badge>
        <Badge tone="outline" mono>awaiting approval</Badge>
        {scan.destructive && (
          <Badge tone="danger">
            <Swords /> Destructive · {destructiveClasses.length} class
            {destructiveClasses.length === 1 ? "" : "es"}
          </Badge>
        )}
      </div>

      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border">
        <Stat label="Profile" value={SCAN_PROFILE[scan.profile].label} />
        {range ? (
          <Stat label="Ports per host" value={String(scan.plan.ports?.length ?? "—")} />
        ) : (
          <Stat label="Intensity" value={SCAN_INTENSITY[scan.intensity].label} />
        )}
        <Stat
          label={range ? "Est. attempts" : "Est. requests"}
          value={`≤ ${scan.plan.estimated_requests ?? "—"}`}
        />
        <Stat label="Rate" value={`${scan.plan.rate_per_second ?? "—"} ${range ? "attempts/s" : "req/s"}`} />
      </div>

      <CheckBadges checks={checks} />

      <PlanNotes notes={scan.plan.notes ?? []} />

      {needsOther ? (
        <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
          <Users className="mt-0.5 size-4 shrink-0 text-fg-muted" />
          <p className="text-xs text-fg-muted">
            The approval policy requires a second person. This plan is saved and waiting on the
            Scans dashboard — ask another reviewer to approve it. You can still reject it.
          </p>
        </div>
      ) : canApprove ? (
        <div>
          <Label htmlFor="approve-note" className="mb-1.5 block">
            Decision note
          </Label>
          <Input
            id="approve-note"
            placeholder="Optional — why you're approving or rejecting"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
      ) : (
        <p className="text-xs text-fg-subtle">
          You don't have permission to approve. A reviewer must approve this plan.
        </p>
      )}
    </div>
  );
}

function DestructiveOptIn({
  authorized,
  licensed,
  value,
  onChange,
  canRun,
}: {
  authorized: boolean;
  licensed: boolean;
  value: boolean;
  onChange: (v: boolean) => void;
  canRun: boolean;
}) {
  // Not in this edition: say which edition adds it, no toggle.
  if (!licensed) {
    return (
      <div className="rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3">
        <div className="flex items-center gap-2">
          <Ban className="size-3.5 text-fg-subtle" />
          <span className="text-sm font-medium text-fg-muted">Destructive tests</span>
          <EditionBadge feature="scan.destructive" />
        </div>
        <FeatureNote feature="scan.destructive" className="mt-1.5" />
      </div>
    );
  }
  // Not authorized at the project level: show the gate, no toggle.
  if (!authorized) {
    return (
      <div className="rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3 opacity-80">
        <div className="flex items-center gap-2">
          <Ban className="size-3.5 text-fg-subtle" />
          <span className="text-sm font-medium text-fg-muted">Destructive tests</span>
          <InfoTip label="About Destructive tests">
            Active SQL injection, brute force and similar require a second authorization. A manager must
            enable destructive testing on the project (after the RoE authorizes it) first.
          </InfoTip>
          <Badge tone="outline" mono>not authorized</Badge>
        </div>
        <p className="mt-1.5 text-xs text-fg-subtle">
          A manager must enable destructive testing on the project (after the RoE authorizes it) first.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
      <div className="flex items-start gap-2.5">
        <Switch
          checked={value}
          onCheckedChange={onChange}
          disabled={!canRun}
          aria-label="Include destructive checks"
          className="mt-0.5 data-[state=checked]:border-danger data-[state=checked]:bg-danger"
        />
        <span>
          <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
            <Swords className="size-3.5 text-danger" /> Include destructive checks
            <InfoTip label="About Include destructive checks">
              Attacks run on top of the baseline: SQL and command injection on the target&apos;s
              parameters and forms, default passwords on its login, script files sent to its upload
              forms (they stay on the target), and Nuclei templates that post or are marked
              intrusive. A Focus scan also attacks its approved functions as an API&apos;s — a
              mobile app&apos;s backend: injection in the placeholders of a path, default passwords
              on a sign-in function, and who is answered (without the session, for another
              account&apos;s object numbers, with a forged token). Still scope-, window- and
              kill-switch-enforced, and a reviewer must approve the plan.
            </InfoTip>
          </span>
          <span className="mt-1 block text-xs text-fg-muted">
            Attacks run on top of the baseline; script files sent to its upload forms stay on the target.
          </span>
        </span>
      </div>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="bg-surface px-3 py-2">
      <div className="text-sm font-medium text-fg">{value}</div>
      <div className="label-mono mt-0.5">{label}</div>
    </div>
  );
}

/** The checks a plan runs, the first few as badges and the rest a click
 *  away: a full plan runs twenty and more. */
function CheckBadges({ checks, first = 8 }: { checks: string[]; first?: number }) {
  const [all, setAll] = useState(false);
  const shown = all ? checks : checks.slice(0, first);
  return (
    <div className="flex flex-wrap items-center gap-1">
      {shown.map((tc) => (
        <Badge key={tc} tone="outline" mono>
          {TEST_CLASS[tc as TestClass]?.label ?? tc}
        </Badge>
      ))}
      {checks.length > shown.length && (
        <button
          type="button"
          onClick={() => setAll(true)}
          className="px-1 text-xs text-fg-subtle underline-offset-2 hover:text-fg hover:underline"
        >
          +{checks.length - shown.length} more
        </button>
      )}
    </div>
  );
}
