/* The ports of a port scan, as the API takes them: a preset's name, or a list
   of ports and ranges such as 22,80,8000-8100. The API checks a list itself
   and answers 422 with what is wrong with it. */

export const PORT_PRESET = {
  common: "Common ports",
  extended: "Extended (1–1024 and common)",
} as const;

export type PortPreset = keyof typeof PORT_PRESET;

/** What a port scan asks when nothing else is said. */
export const DEFAULT_PORTS: PortPreset = "common";

export const CUSTOM_PORTS_PLACEHOLDER = "22,80,8000-8100";

export const isPortPreset = (value: string): value is PortPreset => Object.hasOwn(PORT_PRESET, value);

/** The ports a form starts from: what was stored, or the common preset when
 *  nothing was. */
export function portsFrom(stored: unknown): string {
  const text = typeof stored === "string" ? stored.trim() : "";
  if (text === "") return DEFAULT_PORTS;
  return isPortPreset(text.toLowerCase()) ? text.toLowerCase() : text;
}

/** Why the ports cannot be sent ("" = they can): "Custom" with nothing listed
 *  would quietly become the common preset. */
export function portsProblem(ports: string): string {
  return ports.trim() === "" ? `List the ports, such as ${CUSTOM_PORTS_PLACEHOLDER}` : "";
}

/** A plan's port numbers as a list the API reads back, runs as ranges:
 *  [22, 80, 81, 82] is "22,80-82". */
export function portsSpec(ports: readonly number[]): string {
  const sorted = [...new Set(ports)].sort((a, b) => a - b);
  const runs: string[] = [];
  for (let i = 0; i < sorted.length; i++) {
    const first = sorted[i]!;
    let last = first;
    while (sorted[i + 1] === last + 1) last = sorted[++i]!;
    runs.push(last === first ? String(first) : `${first}-${last}`);
  }
  return runs.join(",");
}
