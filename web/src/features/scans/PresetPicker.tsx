import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { Label, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui";
import { api } from "@/lib/api";
import { SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import type { ScanPreset } from "@/lib/types_scans";
import { recipeSummary } from "./recipe";

/** "Start from a preset": picking one hands it to `onPick`, which fills the
 *  Run-scan form. Everything stays editable afterwards. Renders nothing when no
 *  presets are defined. */
export function PresetPicker({ onPick }: { onPick: (preset: ScanPreset) => void }) {
  const [pickedId, setPickedId] = useState("");
  const presets = useQuery({
    queryKey: ["scan-presets"],
    queryFn: () => api.get<ScanPreset[]>("/system/scan-presets"),
  });
  const list = presets.data ?? [];
  if (list.length === 0) return null;
  const picked = list.find((p) => p.id === pickedId);

  return (
    <div>
      <Label htmlFor="scan-preset" className="mb-2 block">
        Preset
      </Label>
      <Select
        value={pickedId}
        onValueChange={(id) => {
          setPickedId(id);
          const preset = list.find((p) => p.id === id);
          if (preset) onPick(preset);
        }}
      >
        <SelectTrigger id="scan-preset" aria-label="Start from a preset">
          <SelectValue placeholder="Start from a preset…" />
        </SelectTrigger>
        <SelectContent>
          {list.map((p) => (
            <SelectItem key={p.id} value={p.id}>
              {p.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <p className="mt-1.5 text-xs text-fg-subtle">
        {picked
          ? `${recipeSummary(picked, { profile: SCAN_PROFILE, intensity: SCAN_INTENSITY })}${
              picked.description ? ` — ${picked.description}` : ""
            }. Filled in below; change anything before building the plan.`
          : "Fills the form below; you can still change anything before building the plan."}
      </p>
    </div>
  );
}
