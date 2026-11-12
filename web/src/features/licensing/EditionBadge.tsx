import { Lock } from "lucide-react";
import type { ReactNode } from "react";

import { EditionMarker } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { Feature } from "@/lib/types_ext";
import { featureReason, neededLabel } from "./editions";
import { useEntitlements } from "./useEntitlements";

/** "Standard": the edition that adds a feature this install lacks, with the
 *  reason in a tooltip. Renders nothing when the feature is included or the
 *  entitlements are unknown. */
export function EditionBadge({ feature, className }: { feature: Feature; className?: string }) {
  const ent = useEntitlements();
  const edition = ent.needs(feature);
  if (!edition || !ent.data) return null;
  return (
    <EditionMarker
      label={neededLabel(feature, edition)}
      reason={featureReason(feature, edition, ent.data)}
      className={className}
    />
  );
}

/** A line saying why a gated control is off, and what still works. Renders
 *  nothing when the feature is included or the entitlements are unknown. */
export function FeatureNote({
  feature,
  children,
  className,
}: {
  feature: Feature;
  children?: ReactNode;
  className?: string;
}) {
  const ent = useEntitlements();
  const edition = ent.needs(feature);
  if (!edition || !ent.data) return null;
  return (
    <p className={cn("flex items-start gap-1.5 text-xs text-fg-muted", className)}>
      <Lock className="mt-0.5 size-3 shrink-0 text-fg-subtle" aria-hidden />
      <span>
        {featureReason(feature, edition, ent.data)}
        {children && <> {children}</>}
      </span>
    </p>
  );
}
