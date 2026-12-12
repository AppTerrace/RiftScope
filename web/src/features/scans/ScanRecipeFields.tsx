import { useQuery } from "@tanstack/react-query";

import { Checkbox, Field, InfoTip, Input, Label, Segmented, Switch } from "@/components/ui";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import type { ScanIntensity, ScanProfile, TestClass } from "@/lib/types";
import type { ScanSettingsPayload } from "@/lib/types_ext";
import { DEFAULT_PORTS } from "./ports";
import { PortsField } from "./PortsField";
import { draftPorts, withPortScan, type RecipeDraft } from "./recipe";

/** The "what to run" part of a preset or a schedule: profile, intensity, an
 *  optional check selection, an optional rate, and Nuclei. Destructive testing
 *  is deliberately not here — it is decided per scan, never saved. What the
 *  edition lacks is marked, not refused: a recipe is saved as configuration,
 *  and the license is checked when a scan runs.
 *
 *  `range` is for a target that is a network range: its scan is host discovery
 *  and the services of the hosts found, so only the profile, the ports and the
 *  rate are asked. */
export function ScanRecipeFields({
  idPrefix,
  value,
  onChange,
  profiles = ["quick", "full", "focus"],
  range = false,
}: {
  idPrefix: string;
  value: RecipeDraft;
  onChange: (next: RecipeDraft) => void;
  profiles?: ScanProfile[];
  range?: boolean;
}) {
  // The check list comes from the server, so checks added later appear here too.
  const settings = useQuery({
    queryKey: ["scan-settings"],
    queryFn: () => api.get<ScanSettingsPayload>("/system/scan-settings"),
  });
  const all = settings.data?.checks ?? [];
  const off = new Set(settings.data?.settings.disabled_checks ?? []);
  const set = (patch: Partial<RecipeDraft>) => onChange({ ...value, ...patch });
  const custom = value.checks !== null;
  const rateNumber = value.rate.trim() === "" ? null : Number(value.rate);
  const rateInvalid = rateNumber !== null && !(rateNumber >= 0.1 && rateNumber <= 50);

  function toggle(id: TestClass) {
    const cur = value.checks ?? [];
    set({ checks: cur.includes(id) ? cur.filter((c) => c !== id) : [...cur, id] });
  }

  const portScan = value.options.port_scan === true;
  const rateField = (
    <Field
      id={`${idPrefix}-rate`}
      label={range ? "Connection attempts per second" : "Requests per second"}
      hint={range ? "For the whole range. Leave empty for the configured rate." : "Leave empty for the intensity's configured rate."}
      error={rateInvalid ? "Between 0.1 and 50" : undefined}
    >
      <Input
        id={`${idPrefix}-rate`}
        type="number"
        min={0.1}
        max={50}
        step={0.5}
        value={value.rate}
        aria-invalid={rateInvalid}
        onChange={(e) => set({ rate: e.target.value })}
        placeholder="default"
        className="w-28 font-mono text-xs"
      />
    </Field>
  );
  const profileField = (
    <div>
      <Label className="mb-1.5 block">Profile</Label>
      <div className="flex flex-wrap items-center gap-2">
        <Segmented<ScanProfile>
          label="Scan profile"
          value={value.profile}
          onChange={(profile) => set({ profile })}
          options={profiles.map((p) => ({ value: p, label: SCAN_PROFILE[p].label }))}
        />
        {profiles.includes("focus") && <EditionBadge feature="focus" />}
      </div>
      <p className="mt-1 text-xs text-fg-subtle">{SCAN_PROFILE[value.profile].hint}</p>
    </div>
  );

  if (range) {
    return (
      <div className="space-y-3">
        {profileField}
        <div className="flex items-center gap-1.5 text-xs text-fg-muted">
          Host discovery, then the network services of each host found.
          <InfoTip label="About scanning a range">
            Each run finds the hosts in the range, then asks each host found on these TCP ports and a short list of
            UDP services. A service that says nothing first is sent a short greeting to learn what it is. No login
            is tried. Quick leaves out the lists of hosts and open ports.
          </InfoTip>
        </div>
        <PortsField
          id={`${idPrefix}-ports`}
          value={draftPorts(value.options)}
          onChange={(ports) => set({ options: withPortScan(value.options, ports) })}
        />
        {rateField}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {profileField}
      <div>
        <Label className="mb-1.5 block">Intensity</Label>
        <Segmented<ScanIntensity>
          label="Scan intensity"
          value={value.intensity === "safe" ? "active" : value.intensity}
          onChange={(intensity) => set({ intensity })}
          options={(["passive", "active", "thorough"] as ScanIntensity[]).map((i) => ({
            value: i,
            label: SCAN_INTENSITY[i].label,
          }))}
        />
        <p className="mt-1 text-xs text-fg-subtle">{SCAN_INTENSITY[value.intensity].hint}</p>
      </div>

      <div className="rounded-[var(--radius-md)] border border-border p-3">
        <div className="flex items-center gap-2 text-sm text-fg">
          <Switch
            checked={custom}
            onCheckedChange={(on) =>
              set({ checks: on ? all.filter((c) => !off.has(c.id)).map((c) => c.id as TestClass) : null })
            }
            aria-label="Choose the checks"
          />
          <span>Choose the checks</span>
          <span className="ml-auto font-mono text-2xs text-fg-subtle">
            {custom ? `${value.checks?.length ?? 0} selected` : "the intensity's own"}
          </span>
        </div>
        {custom && (
          <div className="mt-2.5 grid grid-cols-2 gap-x-3 gap-y-1">
            {all.map((c) => {
              const disabled = off.has(c.id);
              return (
                <label
                  key={c.id}
                  title={disabled ? "Switched off in Scan configuration" : undefined}
                  className={cn(
                    "flex items-center gap-2 py-0.5 text-xs",
                    disabled ? "cursor-not-allowed text-fg-subtle line-through" : "cursor-pointer text-fg",
                  )}
                >
                  <Checkbox
                    checked={!disabled && (value.checks ?? []).includes(c.id as TestClass)}
                    disabled={disabled}
                    onCheckedChange={() => toggle(c.id as TestClass)}
                    aria-label={c.label}
                  />
                  {c.label}
                </label>
              );
            })}
          </div>
        )}
        {custom && (value.checks?.length ?? 0) === 0 && !value.useNuclei && value.options.zap !== true && !portScan && (
          <p className="mt-2 text-xs text-danger">Select at least one check.</p>
        )}
      </div>

      {rateField}

      <div className="flex items-center gap-2 text-sm text-fg">
        <Switch
          checked={value.useNuclei}
          onCheckedChange={(useNuclei) => set({ useNuclei })}
          aria-label="Include Nuclei templates"
        />
        <span>Include Nuclei templates</span>
        <span className="text-xs text-fg-subtle">when the engine is available</span>
        <EditionBadge feature="scan.nuclei" />
      </div>

      <div className="flex items-center gap-2 text-sm text-fg">
        <Switch
          checked={value.options.zap === true}
          onCheckedChange={(zap) => {
            // Stored as an option, like the crawl; absent means off.
            const rest = Object.fromEntries(Object.entries(value.options).filter(([k]) => k !== "zap"));
            set({ options: zap ? { ...rest, zap: true } : rest });
          }}
          aria-label="Include ZAP passive scan"
        />
        <span>Include ZAP passive scan</span>
        <span className="text-xs text-fg-subtle">when the engine is available</span>
        <EditionBadge feature="scan.zap" />
      </div>

      <div className="flex items-center gap-2 text-sm text-fg">
        <Switch
          checked={value.options.crawl === true}
          onCheckedChange={(crawl) => {
            // Stored as an option; absent means off.
            const rest = Object.fromEntries(Object.entries(value.options).filter(([k]) => k !== "crawl"));
            set({ options: crawl ? { ...rest, crawl: true } : rest });
          }}
          disabled={value.profile === "focus"}
          aria-label="Crawl the site first"
        />
        <span>Crawl the site first</span>
        <span className="text-xs text-fg-subtle">
          bounded, same-origin; the caps are set in Scan configuration
        </span>
      </div>

      <div className="flex items-center gap-2 text-sm text-fg">
        <Switch
          checked={value.options.render === true}
          onCheckedChange={(render) => {
            // Stored as an option, like the crawl it belongs to; absent means off.
            const rest = Object.fromEntries(Object.entries(value.options).filter(([k]) => k !== "render"));
            set({ options: render ? { ...rest, render: true } : rest });
          }}
          disabled={value.profile === "focus" || value.options.crawl !== true}
          aria-label="Render pages in a browser"
        />
        <span>Render pages in a browser</span>
        <span className="text-xs text-fg-subtle">
          with the crawl, for JavaScript applications; when a browser is installed
        </span>
      </div>

      <div className="space-y-2.5">
        <div className="flex items-center gap-2 text-sm text-fg">
          <Switch
            checked={portScan}
            // Stored as options, like the crawl; absent means off.
            onCheckedChange={(on) => set({ options: withPortScan(value.options, on ? DEFAULT_PORTS : null) })}
            aria-label="Include network services (port scan)"
          />
          <span>Include network services (port scan)</span>
          <span className="text-xs text-fg-subtle">when the project authorizes port scans</span>
        </div>
        {portScan && (
          <PortsField
            id={`${idPrefix}-ports`}
            value={draftPorts(value.options)}
            onChange={(ports) => set({ options: withPortScan(value.options, ports) })}
          />
        )}
      </div>
    </div>
  );
}
