import type { AboutInfo } from "@/lib/types";
import { stamp } from "./when";

/** What a person quotes when asking for help: the version and build, the
 *  edition, and which engines can run here. Plain text, one fact a line;
 *  nothing about the person or their data. */
export function supportText(about: AboutInfo, edition: string | null, at = new Date()): string {
  return [
    `RiftScope ${about.version}`,
    `Build: ${about.build || "not recorded"}`,
    ...(edition ? [`Edition: ${edition}`] : []),
    `Engines: ${about.engines.map((e) => `${e.name} ${e.available ? "yes" : "no"}`).join("; ")}`,
    `Browser: ${navigator.userAgent}`,
    `Copied: ${stamp(at.toISOString())}`,
  ].join("\n");
}
