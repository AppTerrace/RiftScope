import { Lock } from "lucide-react";
import { Link } from "react-router-dom";

import { FEATURES, neededLabel } from "@/features/licensing/editions";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { cn } from "@/lib/cn";
import type { Feature } from "@/lib/types_ext";

/** Where a person goes to change the edition. */
export const LICENSING_PATH = "/admin/licensing";

/** The one line a feature the edition in force lacks is given in place of
 *  its form: "Scheduled scans need Standard. Licensing". `name` (and
 *  `plural`) say it in the words of the panel it stands in for ("Flows need
 *  Standard."). Renders nothing when the feature is included or the
 *  entitlements are unknown. */
export function EditionLock({
  feature,
  name,
  plural,
  className,
}: {
  feature: Feature;
  name?: string;
  plural?: boolean;
  className?: string;
}) {
  const ent = useEntitlements();
  const edition = ent.needs(feature);
  if (!edition || !ent.data) return null;
  const known = FEATURES.find((f) => f.key === feature);
  const what = name ?? known?.label ?? feature;
  const many = name ? !!plural : !!known?.plural;
  return (
    <p className={cn("flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-fg-muted", className)}>
      <Lock aria-hidden className="size-3 shrink-0 text-fg-subtle" />
      <span>
        {what} {many ? "need" : "needs"} {neededLabel(feature, edition)}.
      </span>
      <Link to={LICENSING_PATH} className="font-medium text-fg underline-offset-2 hover:underline">
        Licensing
      </Link>
    </p>
  );
}
