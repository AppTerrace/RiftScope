/* What the settings step of the New scan flow holds and works out for one
   target: the state is a hook, so the flow keeps it while it moves between
   steps and sends exactly what was chosen. */
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { useAuth } from "@/features/auth/useAuth";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api } from "@/lib/api";
import type { CatalogFunction, Project, ScanIntensity, ScanProfile, Target, TestClass } from "@/lib/types";
import type { ScanSettingsPayload } from "@/lib/types_ext";
import type { ScanPreset } from "@/lib/types_scans";
import { DEFAULT_PORTS, portsFrom, portsProblem } from "./ports";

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
export const BASELINE = PRESET.thorough;

/** What the planner agent proposes for a target (api/app/ai/agents/planner.py). */
export interface PlannerSuggestion {
  profile: ScanProfile;
  intensity: ScanIntensity;
  use_focus?: boolean;
  rationale?: string;
}

/** Everything the settings step holds and works out for one target.
 *  `attack`: opened from an app's analysis to attack its backend — a Focus
 *  scan of the approved functions with the destructive checks asked for. */
export function useScanForm(target: Target, { attack = false, enabled = true }: { attack?: boolean; enabled?: boolean } = {}) {
  const { can } = useAuth();
  const [profile, setProfile] = useState<ScanProfile>(attack ? "focus" : "full");
  const [intensity, setIntensity] = useState<ScanIntensity>("active");
  const [functionIds, setFunctionIds] = useState<string[]>([]);
  const [destructive, setDestructive] = useState(attack);
  // Advanced: a custom check selection (null = the intensity's preset) and rate.
  const [advanced, setAdvanced] = useState(false);
  const [customChecks, setCustomChecks] = useState<TestClass[] | null>(null);
  const [rate, setRate] = useState("");
  // A bounded same-origin crawl. Until a person (or a preset) says yes or no,
  // a Full scan crawls and a Quick scan does not: a Full scan that stays on
  // the first page covers almost nothing of an application. A Focus scan
  // stays on its functions whatever is set.
  const [crawlChoice, setCrawl] = useState<boolean | null>(null);
  const crawl = crawlChoice ?? profile === "full";
  // With the crawl: open each page in a browser too (a single-page app).
  // Unsaid, a scan that crawls does.
  const [renderChoice, setRender] = useState<boolean | null>(null);
  const render = renderChoice ?? true;
  // Opt in to a port scan of the target's host, and the ports it asks.
  const [portScan, setPortScan] = useState(false);
  const [ports, setPorts] = useState<string>(DEFAULT_PORTS);
  const [useNuclei, setUseNuclei] = useState(false);
  const [useZap, setUseZap] = useState(false);
  // ZAP attacks only in a scan that carries both keys of the destructive
  // authorization; without them the switch is not offered.
  const [zapActive, setZapActive] = useState(false);
  const [suggested, setSuggested] = useState<PlannerSuggestion | null>(null);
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
    enabled,
  });
  const engines = useQuery({
    queryKey: ["scan-engines"],
    queryFn: () =>
      api.get<{
        nuclei: { available: boolean; templates: boolean };
        zap?: { available: boolean };
        render?: { available: boolean };
        out_of_band?: { available: boolean; listening: boolean };
      }>("/system/scan-engines"),
    enabled,
  });
  const project = useQuery({
    queryKey: ["project", target.project_id],
    queryFn: () => api.get<Project>(`/projects/${target.project_id}`),
    enabled,
  });
  const catalog = useQuery({
    queryKey: ["target-catalog", target.id],
    queryFn: () => api.get<CatalogFunction[]>(`/targets/${target.id}/catalog`),
    enabled: enabled && profile === "focus",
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
    ? ({ passive: settings.data.settings.rate_passive, thorough: settings.data.settings.rate_thorough }[
        intensity as "passive" | "thorough"
      ] ?? settings.data.settings.rate_active)
    : null;
  const selectedChecks = (customChecks ?? PRESET[intensity]).filter((c) => !disabledChecks.has(c));
  const rateNumber = rate.trim() === "" ? null : Number(rate);
  const rateInvalid = rateNumber !== null && !(rateNumber >= 0.1 && rateNumber <= 50);

  const destructiveAuthorized = project.data?.allow_destructive ?? false;
  // A port scan needs the project's authorization, as a destructive scan does.
  const portScanAuthorized = project.data?.allow_port_scan ?? false;
  // Known to be off (not merely still loading): said, with who can change it.
  const portScanRefused = project.data !== undefined && !portScanAuthorized;
  const withPortScan = portScan && portScanAuthorized;
  const portsMissing = (range || withPortScan) && portsProblem(ports) !== "";

  const nucleiAvailable = engines.data?.nuclei.available ?? false;
  const zapAvailable = engines.data?.zap?.available ?? false;
  const withNuclei = useNuclei && nucleiAvailable && nucleiLicensed;
  const withZap = useZap && zapAvailable && zapLicensed;
  const mayAttack = destructive && destructiveAuthorized && destructiveLicensed;
  const withZapActive = withZap && zapActive && mayAttack;

  // Default the Focus scope to the whole approved pool; re-sync when it changes
  // (render-time state adjustment — the documented alternative to an effect).
  const poolKey = profile === "focus" ? (catalog.data?.map((f) => f.id).join(",") ?? "") : "";
  const [syncedPool, setSyncedPool] = useState("");
  if (poolKey !== syncedPool) {
    setSyncedPool(poolKey);
    setFunctionIds(profile === "focus" && catalog.data ? catalog.data.map((f) => f.id) : []);
  }

  const focusEmpty = profile === "focus" && catalog.isSuccess && catalog.data.length === 0;
  const focusUnselected = profile === "focus" && functionIds.length === 0;
  const focusBlocked = profile === "focus" && !focusLicensed;
  const nothingToRun = !range && selectedChecks.length === 0 && !withNuclei && !withZap && !withPortScan;

  const rateBody = rateNumber !== null && !rateInvalid ? { rate_per_second: rateNumber } : {};
  /** What POST /targets/{id}/scans (and its preview) is asked. */
  const body = (): Record<string, unknown> =>
    range
      ? // Only these are asked for a range here. (Through the API a range may also be
        // asked with the destructive authorization, which adds default credentials at
        // its services; this form does not offer it.)
        { profile, ports: ports.trim(), ...rateBody }
      : {
          profile,
          intensity,
          function_ids: profile === "focus" ? functionIds : [],
          destructive: mayAttack,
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
        };

  /** Why the settings cannot go on to the review ("" when they can). */
  const problem = focusBlocked
    ? "Focus scans need another edition"
    : authBlocked
      ? "Authenticated scanning needs another edition"
      : focusEmpty
        ? "No approved functions to scope a Focus scan to"
        : focusUnselected
          ? "Choose at least one function"
          : nothingToRun
            ? "Select at least one check"
            : rateInvalid
              ? "The rate must be between 0.1 and 50"
              : portsMissing
                ? "List the ports to ask"
                : range && portScanRefused
                  ? "This project does not allow port scans"
                  : "";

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

  /** The planner agent's suggestion, applied: its profile and intensity
   *  (Focus only where the edition has it). Everything stays editable. */
  function applySuggestion(s: PlannerSuggestion) {
    setSuggested(s);
    setProfile(s.profile === "focus" && !focusLicensed ? "full" : s.profile);
    setIntensity(s.intensity === "safe" ? "active" : s.intensity);
    setCustomChecks(null);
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

  return {
    target,
    range,
    canRun: can("scans:run"),
    profile,
    setProfile,
    intensity,
    setIntensity: (i: ScanIntensity) => {
      setIntensity(i);
      setCustomChecks(null); // a new preset replaces a custom selection
    },
    functionIds,
    toggleFn,
    destructive,
    setDestructive,
    advanced,
    setAdvanced,
    customChecks,
    setCustomChecks,
    toggleCheck,
    rate,
    setRate,
    rateNumber,
    rateInvalid,
    defaultRate,
    crawl,
    setCrawl,
    render,
    setRender,
    portScan,
    setPortScan,
    ports,
    setPorts,
    useNuclei,
    setUseNuclei,
    useZap,
    setUseZap,
    zapActive,
    setZapActive,
    suggested,
    applyPreset,
    applySuggestion,
    settings: settings.data,
    project: project.data,
    catalog: catalog.data,
    focusLicensed,
    nucleiLicensed,
    zapLicensed,
    destructiveLicensed,
    authBlocked,
    disabledChecks,
    oobAvailable,
    signsIn,
    renderAvailable,
    selectedChecks,
    destructiveAuthorized,
    portScanAuthorized,
    portScanRefused,
    withPortScan,
    nucleiAvailable,
    zapAvailable,
    withNuclei,
    withZap,
    mayAttack,
    withZapActive,
    focusEmpty,
    nothingToRun,
    problem,
    body,
  };
}

export type ScanForm = ReturnType<typeof useScanForm>;
