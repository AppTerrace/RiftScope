/* The settings of one scan of one target — what the New scan flow asks in
   its second step: profile, intensity, a preset, the checks and rate, the
   crawl, the engines, a port scan and the destructive checks. Its state is
   `useScanForm` (useScanForm.ts). */
import { useMutation } from "@tanstack/react-query";
import { Ban, ChevronDown, EthernetPort, ListChecks, Network, Radar, ScanSearch, Sparkles, Swords, X } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, Checkbox, InfoTip, Input, Label, Segmented, Switch } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionLock } from "@/features/licensing/EditionLock";
import { api, ApiError, errorReasons } from "@/lib/api";
import { cn } from "@/lib/cn";
import { DATA_SENSITIVITY, SCAN_INTENSITY, SCAN_PROFILE, TEST_CLASS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { ScanIntensity, ScanProfile } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { crawlLimits } from "./crawlLimits";
import { PortsField } from "./PortsField";
import { AttackerProfilePicker } from "./AttackerProfile";
import { PresetPicker } from "./PresetPicker";
import { whoCanAllow } from "./scanWords";
import { BASELINE, type PlannerSuggestion, type ScanForm } from "./useScanForm";
import { usePeople } from "./usePeople";

/** Said where the project does not allow something a scan could ask for:
 *  who may allow it, by name — or, to someone who may, where. Never tells a
 *  tester to switch it on. */
export function NotAllowed({
  what,
  projectId,
  pic,
  sample,
  className,
}: {
  what: string;
  projectId: string;
  pic?: string;
  /** The sample project: its scope is fixed, so nobody is sent to change it. */
  sample?: boolean;
  className?: string;
}) {
  const { can } = useAuth();
  const people = usePeople();
  return (
    <span className={cn("flex items-start gap-1.5 text-xs text-sev-medium", className)}>
      <Ban className="mt-0.5 size-3 shrink-0" aria-hidden />
      <span>
        {what} not allowed in {sample ? "the sample" : "this"} project.{" "}
        {sample ? null : can("projects:manage") ? (
          <Link to={`/projects/${projectId}?tab=settings`} className="text-fg underline underline-offset-2">
            Change it in the project
          </Link>
        ) : (
          <>Ask {whoCanAllow(people.data, pic)}.</>
        )}
      </span>
    </span>
  );
}

/** The settings of one scan: every control of the old Run-scan form. */
export function ScanSettingsForm({ form, refusal }: { form: ScanForm; refusal?: React.ReactNode }) {
  const f = form;
  const t = f.target;
  const pic = f.project?.pic;
  const reach = f.settings ? crawlLimits(f.settings.settings, f.intensity) : null;
  if (f.range) return <RangeScanForm form={f}>{refusal}</RangeScanForm>;
  return (
    <div className="space-y-4">
      <AttackerProfilePicker form={f} />
      <div className="flex flex-wrap items-end justify-between gap-2">
        <PresetPicker onPick={f.applyPreset} />
        <SuggestButton form={f} />
      </div>
      {f.suggested && (
        <p className="flex items-center gap-1.5 text-xs text-fg-muted">
          <Sparkles className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
          Suggested by the Planner: {SCAN_PROFILE[f.suggested.profile]?.label} ·{" "}
          {SCAN_INTENSITY[f.suggested.intensity]?.label}
          {f.suggested.rationale && <InfoTip label="Why the Planner suggests it">{f.suggested.rationale}</InfoTip>}
        </p>
      )}
      <div>
        <Label className="mb-2 block">Profile</Label>
        <Segmented<ScanProfile>
          label="Scan profile"
          value={f.profile}
          onChange={f.setProfile}
          // Focus is offered where the edition has it (or where it was asked for: an attack).
          options={(["quick", "full", "focus"] as ScanProfile[])
            .filter((p) => p !== "focus" || f.focusLicensed || f.profile === "focus")
            .map((p) => ({ value: p, label: SCAN_PROFILE[p].label }))}
        />
        <p className="mt-1.5 text-xs text-fg-subtle">{SCAN_PROFILE[f.profile].hint}</p>
        <EditionLock feature="focus" name="Focus scans" plural className="mt-1.5" />
      </div>
      {f.authBlocked && (
        <EditionLock feature="scan.authenticated" name="Authenticated scanning">
          <InfoTip label="About scanning this target">
            This target has login credentials, so every scan of it signs in. Clear them on its page to scan it
            anonymously.
          </InfoTip>
        </EditionLock>
      )}
      <div>
        <Label className="mb-2 block">Intensity</Label>
        <Segmented<ScanIntensity>
          label="Scan intensity"
          value={f.intensity}
          onChange={f.setIntensity}
          options={(["passive", "active", "thorough"] as ScanIntensity[]).map((i) => ({
            value: i,
            label: SCAN_INTENSITY[i].label,
          }))}
        />
        <p className="mt-1.5 text-xs text-fg-subtle">{SCAN_INTENSITY[f.intensity].hint}</p>
      </div>

      {f.profile === "focus" && (
        <div>
          <Label className="mb-2 block">Scope — approved functions</Label>
          {f.focusEmpty ? (
            <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3">
              <ListChecks className="mt-0.5 size-4 shrink-0 text-fg-subtle" />
              <div className="text-xs text-fg-muted">
                No approved functions for this target yet.{" "}
                {f.canRun ? (
                  <Link to={`/targets/${t.id}?tab=settings`} className="text-fg underline underline-offset-2">
                    Build the function catalog
                  </Link>
                ) : (
                  "A Lead or Admin builds its function catalog."
                )}
              </div>
            </div>
          ) : (
            <div className="max-h-44 space-y-1 overflow-y-auto rounded-[var(--radius-md)] border border-border p-1.5">
              {f.catalog?.map((fn) => (
                <label
                  key={fn.id}
                  className="flex cursor-pointer items-center gap-2 rounded-[var(--radius-sm)] px-1.5 py-1 hover:bg-surface-hover"
                >
                  <Checkbox
                    checked={f.functionIds.includes(fn.id)}
                    onCheckedChange={() => f.toggleFn(fn.id)}
                    aria-label={`Scope ${fn.path}`}
                  />
                  <Badge tone="outline" mono>
                    {fn.method}
                  </Badge>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs text-fg">{fn.path}</span>
                  <span className="text-2xs text-fg-subtle">{DATA_SENSITIVITY[fn.data_sensitivity].label}</span>
                </label>
              ))}
            </div>
          )}
          {!f.focusEmpty && (
            <p className="mt-1.5 flex items-center gap-1.5 text-xs text-fg-subtle">
              {f.functionIds.length} of {f.catalog?.length ?? 0} functions in scope
              <InfoTip label="About the Focus scope">Findings trace back to their function and spec section.</InfoTip>
            </p>
          )}
        </div>
      )}

      {/* Advanced: pick the checks yourself and set this scan's request rate. */}
      <div className="rounded-[var(--radius-md)] border border-border">
        <button
          type="button"
          aria-expanded={f.advanced}
          onClick={() => f.setAdvanced(!f.advanced)}
          className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-sm text-fg hover:bg-surface-hover"
        >
          <span>
            <span className="font-medium">Checks and rate</span>
            <span className="ml-2 font-mono text-2xs text-fg-subtle">
              {f.selectedChecks.length} check{f.selectedChecks.length === 1 ? "" : "s"}
              {f.customChecks ? " · custom" : ""}
              {(f.rateNumber ?? f.defaultRate) !== null && ` · ${f.rateNumber ?? f.defaultRate} req/s`}
            </span>
          </span>
          <ChevronDown className={cn("size-3.5 text-fg-subtle transition-transform", f.advanced && "rotate-180")} />
        </button>
        {f.advanced && (
          <div className="space-y-3 border-t border-border p-3">
            <div className="grid grid-cols-2 gap-x-3 gap-y-1">
              {BASELINE.map((c) => {
                const off = f.disabledChecks.has(c);
                return (
                  <label
                    key={c}
                    title={
                      off
                        ? c === "out_of_band" && !f.oobAvailable
                          ? "Needs the callback listener: set RS_OAST_PUBLIC_URL and run it"
                          : TEST_CLASS[c].accounts && !f.signsIn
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
                      checked={!off && f.selectedChecks.includes(c)}
                      disabled={off}
                      onCheckedChange={() => f.toggleCheck(c)}
                      aria-label={TEST_CLASS[c].label}
                    />
                    {TEST_CLASS[c].label}
                  </label>
                );
              })}
            </div>
            {f.customChecks && (
              <button
                type="button"
                className="text-xs text-fg-muted underline hover:text-fg"
                onClick={() => f.setCustomChecks(null)}
              >
                Back to the {SCAN_INTENSITY[f.intensity].label} preset
              </button>
            )}
            <RateField form={f} label="Requests per second" hint="Leave empty for the intensity's rate" />
            {f.nothingToRun && <p className="text-xs text-danger">Select at least one check.</p>}
          </div>
        )}
      </div>

      {f.profile !== "focus" && (
        <div className="rounded-[var(--radius-md)] border border-border p-3">
          <div className="flex items-start gap-2.5">
            <Switch
              checked={f.crawl}
              onCheckedChange={f.setCrawl}
              aria-label="Crawl the site first"
              className="mt-0.5"
            />
            <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
              <Network className="size-3.5 text-fg-muted" /> Crawl the site first
              <InfoTip label="About Crawl the site first">
                Follows links, GET forms, robots.txt and sitemap.xml on this origin
                {reach ? ` — up to ${reach.pages} pages, ${reach.depth} links deep at this intensity` : ""}.
                {f.intensity === "passive"
                  ? ""
                  : " It fills in a search or a filter sent by GET once and reads what it answers."}{" "}
                The per-page checks then run on every page found, not just the base URL. GET only; excluded paths,
                logout links, sign-ins and forms named for what they do are left alone.
              </InfoTip>
            </span>
          </div>
          {f.crawl && f.renderAvailable && (
            <div className="mt-3 flex items-start gap-2.5 border-t border-border pt-3">
              <Switch
                checked={f.render}
                onCheckedChange={f.setRender}
                aria-label="Render pages in a browser"
                className="mt-0.5"
              />
              <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                Render pages in a browser
                <InfoTip label="About Render pages in a browser">
                  For JavaScript applications: each page is also opened in Chromium, so links and API calls its
                  scripts make are found. The browser sends nothing by itself — every request a page makes is held to
                  this scan&apos;s scope, rate and budget, and only GET requests are sent. Nothing is clicked. Adds
                  requests to the estimate.
                </InfoTip>
              </span>
            </div>
          )}
        </div>
      )}

      {f.nucleiAvailable &&
        (f.nucleiLicensed ? (
          <div className="rounded-[var(--radius-md)] border border-border p-3">
            <div className="flex items-start gap-2.5">
              <Switch
                checked={f.useNuclei}
                onCheckedChange={f.setUseNuclei}
                disabled={!f.canRun}
                aria-label="Include Nuclei templates"
                className="mt-0.5"
              />
              <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                <Radar className="size-3.5 text-fg-muted" /> Include Nuclei templates (CVE)
                <InfoTip label="About Include Nuclei templates (CVE)">
                  Runs the imported Nuclei template library on top of the baseline — thousands of non-destructive CVE
                  and misconfiguration checks. All traffic goes through the same scope-enforced egress proxy.
                </InfoTip>
              </span>
            </div>
          </div>
        ) : (
          <EditionLock feature="scan.nuclei" name="Nuclei templates" plural className="px-1" />
        ))}

      {f.zapAvailable && !f.zapLicensed && <EditionLock feature="scan.zap" name="ZAP scans" plural className="px-1" />}
      {f.zapAvailable && f.zapLicensed && (
        <div className="rounded-[var(--radius-md)] border border-border p-3">
          <div className="flex items-start gap-2.5">
            <Switch
              checked={f.useZap}
              onCheckedChange={f.setUseZap}
              disabled={!f.canRun}
              aria-label="Include ZAP passive scan"
              className="mt-0.5"
            />
            <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
              <ScanSearch className="size-3.5 text-fg-muted" /> Include ZAP passive scan
              <InfoTip label="About Include ZAP passive scan">
                ZAP&apos;s spider follows the site&apos;s links (GET only; forms are not submitted) and ZAP reads every
                response for what it gives away. No attack requests are sent. All traffic goes through the same
                scope-enforced egress proxy.
              </InfoTip>
            </span>
          </div>
          {f.withZap && (
            <div className="mt-3 flex items-start gap-2.5 border-t border-border pt-3">
              <Switch
                checked={f.withZapActive}
                onCheckedChange={f.setZapActive}
                disabled={!f.canRun || !f.mayAttack}
                aria-label="Have ZAP attack (active scan)"
                className="mt-0.5"
              />
              <span>
                <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                  Have ZAP attack (active scan)
                  <InfoTip label="About Have ZAP attack (active scan)">
                    Instead of reading: ZAP writes attack values into the parameters of the pages, forms and approved
                    functions this run hands it — nothing it finds by itself — with a vetted list of rules. A form sent
                    by POST is sent many times, each time doing what it does. The plan lists the rules.
                  </InfoTip>
                </span>
                <span className="mt-1 block text-xs text-fg-muted">
                  {f.mayAttack
                    ? "A form sent by POST is sent many times, each time doing what it does."
                    : f.destructiveAuthorized && f.destructiveLicensed
                      ? "Needs destructive testing switched on below."
                      : "Needs destructive testing, which this project does not allow."}
                </span>
              </span>
            </div>
          )}
        </div>
      )}

      <div className="rounded-[var(--radius-md)] border border-border p-3">
        <div className="flex items-start gap-2.5">
          <Switch
            checked={f.withPortScan}
            onCheckedChange={f.setPortScan}
            disabled={!f.canRun || !f.portScanAuthorized}
            aria-label="Include network services (port scan)"
            className="mt-0.5"
          />
          <span className="min-w-0 flex-1">
            <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
              <EthernetPort className="size-3.5 text-fg-muted" /> Include network services (port scan)
              <InfoTip label="About Include network services (port scan)">
                For each listed TCP port of this target&apos;s host a connection is opened and what the service says
                first is read. A service that says nothing is sent a short greeting to learn what it is, and a short
                list of UDP services is sent one query each; neither carries a credential. A service that announces
                itself as SSH is connected to once more, to read the algorithms it offers for the report&apos;s
                cryptographic inventory. No login is tried, unless
                destructive checks are on as well: then a short fixed list of default credentials is tried at FTP,
                Telnet, Redis, PostgreSQL and SNMP. Reports the open ports, services that should not be reachable
                (Telnet, FTP, databases, remote desktop, container control ports), services that ask for no login and
                known-vulnerable versions a service announces.
              </InfoTip>
            </span>
            {f.portScanRefused && <NotAllowed what="A port scan is" projectId={t.project_id} pic={pic} sample={t.is_sample} className="mt-1.5" />}
          </span>
        </div>
        {f.withPortScan && (
          <div className="mt-3 border-t border-border pt-3">
            <PortsField id="scan-ports" value={f.ports} onChange={f.setPorts} />
          </div>
        )}
      </div>

      <DestructiveOptIn form={f} pic={pic} />

      {refusal}

      <p className="border-t border-border pt-3 font-mono text-2xs text-fg-subtle uppercase">
        {f.mayAttack
          ? "Destructive · state-changing · scope-enforced · waits for approval"
          : "Non-destructive · read-only requests · scope-enforced · waits for approval"}
      </p>
    </div>
  );
}

/** "Suggest settings with AI": the Planner agent proposes a profile and an
 *  intensity for this target, applied here at once. For those who may ask an
 *  agent; not for a network range, whose plan is fixed. */
function SuggestButton({ form: f }: { form: ScanForm }) {
  const { can } = useAuth();
  const suggest = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent: "planner", subject_id: f.target.id }),
    onSuccess: (p) => {
      const s = p.proposed as Partial<PlannerSuggestion>;
      if (!s.profile || !s.intensity) {
        toast("The Planner suggested nothing", { tone: "error" });
        return;
      }
      f.applySuggestion({ profile: s.profile, intensity: s.intensity, use_focus: s.use_focus, rationale: s.rationale ?? p.rationale });
    },
    onError: (e) => toast("Couldn't ask the Planner", { tone: "error", description: (e as ApiError).message }),
  });
  if (!can("ai:propose") || f.range) return null;
  return (
    <span className="flex items-center gap-1.5">
      <Button size="sm" variant="ghost" loading={suggest.isPending} onClick={() => suggest.mutate()}>
        <Sparkles /> Suggest settings with AI
      </Button>
      <InfoTip label="About Suggest settings with AI">
        The Planner agent proposes a profile and an intensity for this target from its type, its approved functions
        and what earlier scans found. Its suggestion fills the form; you can change anything. The proposal is kept
        in AI agents.
      </InfoTip>
    </span>
  );
}

function RateField({ form: f, label, hint }: { form: ScanForm; label: string; hint: string }) {
  return (
    <div>
      <Label htmlFor="scan-rate" className="mb-1.5 block">
        {label}
      </Label>
      <div className="flex items-center gap-2.5">
        <div className="w-24 shrink-0">
          <Input
            id="scan-rate"
            type="number"
            min={0.1}
            max={50}
            step={0.5}
            value={f.rate}
            aria-invalid={f.rateInvalid}
            onChange={(e) => f.setRate(e.target.value)}
            placeholder={f.defaultRate !== null ? String(f.defaultRate) : "default"}
            className="font-mono text-xs"
          />
        </div>
        <span className={cn("text-xs", f.rateInvalid ? "text-danger" : "text-fg-subtle")}>
          {f.rateInvalid ? "Between 0.1 and 50" : hint}
        </span>
      </div>
    </div>
  );
}

const RANGE_PROFILE_HINT: Record<"quick" | "full", string> = {
  quick: "Report High/Critical findings only; the lists of hosts and of open ports are left out",
  full: "Report findings at every severity, with the lists of hosts and of open ports",
};

/** What is asked for a scan of a network range: the profile, the ports and the
 *  rate. Intensity, checks, the crawl, the engines, Focus and destructive tests
 *  are about an application, and a range has none. */
function RangeScanForm({ form: f, children }: { form: ScanForm; children?: React.ReactNode }) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-1.5 text-xs text-fg-muted">
        Host discovery, then the network services of each host found.
        <InfoTip label="About scanning a range">
          <p>
            <span className="font-medium text-fg">Host discovery.</span> Each address of the range is asked for a TCP
            connection on ports 22, 80, 135, 443, 445 and 3389, sent one query on UDP ports 53, 123 and 161, and sent
            one ICMP echo where the scanner&apos;s host permits it. An address that answers any of them is taken as a
            host. A host that drops them all is not found; ARP is not used.
          </p>
          <p>
            <span className="font-medium text-fg">Network services.</span> Each host found is then asked on the ports
            chosen below: a connection is opened and what the service says first is read. A service that says nothing
            is sent a short greeting to learn what it is, and a short list of UDP services is sent one query each.
            No login is tried.
          </p>
        </InfoTip>
      </div>

      {f.portScanRefused && (
        <div className="rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3">
          <NotAllowed what="A port scan is" projectId={f.target.project_id} pic={f.project?.pic} sample={f.target.is_sample} />
        </div>
      )}

      <div>
        <Label className="mb-2 block">Profile</Label>
        <Segmented<ScanProfile>
          label="Scan profile"
          value={f.profile}
          onChange={f.setProfile}
          options={(["quick", "full"] as ScanProfile[]).map((p) => ({ value: p, label: SCAN_PROFILE[p].label }))}
        />
        <p className="mt-1.5 text-xs text-fg-subtle">{RANGE_PROFILE_HINT[f.profile === "quick" ? "quick" : "full"]}</p>
      </div>

      <PortsField id="scan-ports" value={f.ports} onChange={f.setPorts} />

      <RateField form={f} label="Connection attempts per second" hint="For the whole range; empty for the configured rate" />

      {children}

      <p className="border-t border-border pt-3 font-mono text-2xs text-fg-subtle uppercase">
        Non-destructive · connections, greetings and UDP queries · no login tried · scope-enforced · waits for approval
      </p>
    </div>
  );
}

/** Why a plan was refused. It sits at the end of a form that scrolls and no
 *  toast says it, so it brings itself into view and is announced. A refusal
 *  that tells someone to switch something on in the project is said with who
 *  may, for someone who may not. */
export function PlanRefusal({ error, projectId, pic }: { error: unknown; projectId: string; pic?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const { can } = useAuth();
  const people = usePeople();
  useEffect(() => ref.current?.scrollIntoView({ block: "nearest" }), []);
  // The gate answers with its reasons as a list. Any other refusal (the kill
  // switch, a destructive scan the project has not granted) is one sentence.
  const gate = Array.isArray(((error as ApiError).detail as { reasons?: unknown } | null)?.reasons);
  const reasons = errorReasons(error);
  const projectSetting = reasons.some((r) => /in the project|on the project/i.test(r));
  return (
    <div
      ref={ref}
      role="alert"
      className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3"
    >
      <div className="text-sm font-medium text-fg">{gate ? "The gate refused this scan" : "This scan was not planned"}</div>
      <ul className="mt-1.5 space-y-1">
        {reasons.map((r) => (
          <li key={r} className="flex items-start gap-1.5 text-xs text-fg-muted">
            <X className="mt-0.5 size-3 shrink-0 text-danger" />
            {r}
          </li>
        ))}
      </ul>
      {projectSetting && !can("projects:manage") && (
        <p className="mt-1.5 text-xs text-fg">
          Only a Lead or Admin changes the project: ask {whoCanAllow(people.data, pic)}.{" "}
          <Link to={`/projects/${projectId}`} className="underline underline-offset-2">
            Open the project
          </Link>
        </p>
      )}
    </div>
  );
}

/** Destructive checks: a switch where the project and the edition allow
 *  them, one line saying who may allow them where the project does not. */
function DestructiveOptIn({ form: f, pic }: { form: ScanForm; pic?: string }) {
  // Not in this edition: one line saying which edition adds it, no switch.
  if (!f.destructiveLicensed) {
    return <EditionLock feature="scan.destructive" name="Destructive tests" plural className="px-1" />;
  }
  // Not authorized at the project level: one line, who may allow it, the why behind its ⓘ.
  if (!f.destructiveAuthorized) {
    return (
      <div className="flex items-start gap-1.5 px-1">
        <NotAllowed what="Destructive tests are" projectId={f.target.project_id} pic={pic} sample={f.target.is_sample} />
        <InfoTip label="About Destructive tests">
          Active SQL injection, brute force and similar require a second authorization: a Lead or Admin allows
          destructive testing on the project, after the RoE authorizes it.
        </InfoTip>
      </div>
    );
  }
  return (
    <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
      <div className="flex items-start gap-2.5">
        <Switch
          checked={f.destructive}
          onCheckedChange={f.setDestructive}
          disabled={!f.canRun}
          aria-label="Include destructive checks"
          className="mt-0.5 data-[state=checked]:border-danger data-[state=checked]:bg-danger"
        />
        <span>
          <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
            <Swords className="size-3.5 text-danger" /> Include destructive checks
            <InfoTip label="About Include destructive checks">
              Attacks run on top of the baseline: SQL and command injection on the target&apos;s parameters and forms,
              default passwords on its login, script files sent to its upload forms (they stay on the target), and
              Nuclei templates that post or are marked intrusive. With a port scan included, a short fixed list of
              default credentials is also tried at the network services found (FTP, Telnet, Redis, PostgreSQL, SNMP).
              A Focus scan also attacks its approved functions as an API&apos;s — a mobile app&apos;s backend: injection
              in the placeholders of a path, default passwords on a sign-in function, and who is answered (without the
              session, for another account&apos;s object numbers, with a forged token). Still scope-, window- and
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
