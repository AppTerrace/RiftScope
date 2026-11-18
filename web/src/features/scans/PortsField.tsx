import { Input, Label, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui";
import { CUSTOM_PORTS_PLACEHOLDER, isPortPreset, PORT_PRESET, type PortPreset } from "./ports";

/** Which TCP ports a port scan asks: a preset, or a list typed by hand.
 *  `value` is what the API takes — a preset's name or the list; "Custom" with
 *  nothing typed yet is "". */
export function PortsField({
  id,
  value,
  onChange,
  disabled,
}: {
  id: string;
  value: string;
  onChange: (ports: string) => void;
  disabled?: boolean;
}) {
  const choice = isPortPreset(value) ? value : "custom";
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>Ports</Label>
      <Select value={choice} onValueChange={(v) => onChange(v === "custom" ? "" : v)} disabled={disabled}>
        <SelectTrigger id={id} aria-label="Ports">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {(Object.keys(PORT_PRESET) as PortPreset[]).map((p) => (
            <SelectItem key={p} value={p}>
              {PORT_PRESET[p]}
            </SelectItem>
          ))}
          <SelectItem value="custom">Custom</SelectItem>
        </SelectContent>
      </Select>
      {choice === "custom" && (
        <>
          <Input
            id={`${id}-custom`}
            aria-label="Custom port list"
            aria-describedby={`${id}-custom-hint`}
            spellCheck={false}
            disabled={disabled}
            placeholder={CUSTOM_PORTS_PLACEHOLDER}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            className="font-mono text-xs"
          />
          <p id={`${id}-custom-hint`} className="text-xs text-fg-subtle">
            Ports and ranges, separated by commas. At most 2048 ports.
          </p>
        </>
      )}
    </div>
  );
}
