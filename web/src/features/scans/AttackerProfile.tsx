import { useQuery } from "@tanstack/react-query";
import { Check, Minus } from "lucide-react";
import { useState } from "react";

import { InfoTip, Label, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import type { TargetIdentity } from "@/lib/types";
import type { ScanPreset } from "@/lib/types_scans";
import { ATTACKERS, type AttackerKey } from "./attackers";
import type { ScanForm } from "./useScanForm";

interface Need {
  says: string;
  /** null: not known here. */
  met: boolean | null;
}

/** "Attack as": picks who the scan is, fills the form, and shows in states and
 *  counts what will run and what the target still lacks for it. */
export function AttackerProfilePicker({ form: f }: { form: ScanForm }) {
  const { can } = useAuth();
  const [picked, setPicked] = useState<AttackerKey | "">("");
  const accounts = useQuery({
    queryKey: ["target", f.target.id, "identities"],
    queryFn: () => api.get<TargetIdentity[]>(`/targets/${f.target.id}/identities`),
    enabled: picked === "two_users" && can("targets:manage"),
  });
  const chosen = ATTACKERS.find((a) => a.key === picked);

  const pick = (key: AttackerKey) => {
    setPicked(key);
    const attacker = ATTACKERS.find((a) => a.key === key)!;
    const preset: ScanPreset = { id: `attacker:${key}`, name: attacker.label, description: attacker.aside, created_at: "", updated_at: "", ...attacker.recipe };
    f.applyPreset(preset);
  };

  const functions = f.catalog?.length ?? null;
  // The first account is the target's sign-in; the further ones are listed apart.
  const further = accounts.data ? accounts.data.length : null;
  const needs: Need[] =
    picked === "outsider"
      ? [{ says: f.signsIn ? "A target without a sign-in — this one signs in, so its scans run signed in" : "No account", met: !f.signsIn }]
      : picked === "signed_in"
        ? [{ says: "The target's sign-in", met: f.signsIn }]
        : picked === "two_users"
          ? [
              { says: "The target's sign-in", met: f.signsIn },
              {
                says: further === null ? "A second account on the target" : `A second account on the target · ${further.toLocaleString()} set`,
                met: further === null ? null : further >= 1,
              },
            ]
          : picked === "api"
            ? [
                {
                  says: functions === null ? "Approved functions in the catalog" : `Approved functions in the catalog · ${functions.toLocaleString()}`,
                  met: functions === null ? null : functions > 0,
                },
              ]
            : [];

  const runs = [
    `${f.selectedChecks.length.toLocaleString()} check${f.selectedChecks.length === 1 ? "" : "s"}`,
    f.profile === "focus" ? `${f.functionIds.length.toLocaleString()} function${f.functionIds.length === 1 ? "" : "s"}` : f.crawl ? "crawl" : "",
    f.profile !== "focus" && f.crawl && f.render && f.renderAvailable ? "browser" : "",
  ].filter(Boolean);

  return (
    <div>
      <div className="mb-2 flex items-center gap-1">
        <Label htmlFor="scan-attacker">Attack as</Label>
        <InfoTip label="About attacking as">
          <p>Who the scan is to the target. Picking one fills the form below; everything stays editable.</p>
          <p>
            None switches on state-changing tests: that stays your own choice, further down. A pentest that goes on by
            itself is started from the target&apos;s Pentest panel, with an engagement.
          </p>
        </InfoTip>
      </div>
      <Select value={picked} onValueChange={(v) => pick(v as AttackerKey)}>
        <SelectTrigger id="scan-attacker" aria-label="Attack as">
          <SelectValue placeholder="Choose who attacks…" />
        </SelectTrigger>
        <SelectContent>
          {ATTACKERS.map((a) => (
            <SelectItem key={a.key} value={a.key} hint={a.aside}>
              {a.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {chosen && (
        <div className="mt-1.5 space-y-1 text-xs">
          <p className="text-fg-subtle">
            Runs: {runs.join(" · ")}. State-changing tests: {f.destructive ? "on" : "off"}.
          </p>
          <ul aria-label="What it needs" className="space-y-0.5">
            {needs.map((need) => (
              <li key={need.says} className="flex items-start gap-1.5 text-fg">
                {need.met === true ? (
                  <Check aria-hidden className="mt-0.5 size-3.5 shrink-0 text-fg-muted" />
                ) : (
                  <Minus aria-hidden className="mt-0.5 size-3.5 shrink-0 text-fg-subtle" />
                )}
                <span>
                  {need.says}
                  {need.met === true ? <span className="text-fg-subtle"> · there</span> : need.met === false ? <span className="text-danger"> · missing</span> : null}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
