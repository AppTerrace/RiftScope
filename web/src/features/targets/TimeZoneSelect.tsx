import { useMemo } from "react";

import { inputClass } from "@/components/ui";
import { cn } from "@/lib/cn";
import { timeZones } from "@/lib/timezones";

/** The zone a schedule's time of day is in. The browser's own list, with the
 *  zone it is in and UTC at the top; a few hundred names, so the platform's
 *  own select, which a person can type into to find one. */
export function TimeZoneSelect({
  id,
  value,
  onChange,
  className,
}: {
  id: string;
  value: string;
  onChange: (zone: string) => void;
  className?: string;
}) {
  const zones = useMemo(() => timeZones(value), [value]);
  return (
    <select
      id={id}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className={cn(inputClass, "font-mono text-xs pointer-coarse:h-11", className)}
    >
      {zones.map((zone) => (
        <option key={zone} value={zone}>
          {zone}
        </option>
      ))}
    </select>
  );
}
