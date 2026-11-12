import { Badge } from "@/components/ui";
import type { DefinitionSource } from "@/lib/types_ext";

/** Where a part of the scan configuration comes from: a release of one of
 *  the vendor's definition packages (installed from a bundle under System →
 *  Licensing & Offline), or what is built into this RiftScope. */
export function SourceBadge({ source }: { source: DefinitionSource | null | undefined }) {
  if (!source) {
    return (
      <Badge tone="outline" mono title="No definition package is installed for this: it uses what is built into RiftScope">
        built-in
      </Badge>
    );
  }
  return (
    <Badge tone="outline" mono title={`From the vendor's ${source.package} package, released ${source.released_at}`}>
      vendor · {source.package} {source.version}
    </Badge>
  );
}
