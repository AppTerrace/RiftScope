import { Lock } from "lucide-react";
import { Link } from "react-router-dom";

import { FEATURES, neededLabel } from "@/features/licensing/editions";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { cn } from "@/lib/cn";
import type { Feature } from "@/lib/types_ext";

/** One line in place of a control the edition does not include: "Issue-tracker
 *  sync needs Professional. Licensing". Nothing when it is included, or while
 *  that is not known. */
export function EditionLock({ feature, className }: { feature: Feature; className?: string }) {
  const ent = useEntitlements();
  const edition = ent.needs(feature);
  if (!edition || !ent.data) return null;
  const f = FEATURES.find((x) => x.key === feature);
  return (
    <p className={cn("flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-fg-muted", className)}>
      <Lock className="size-3 shrink-0 text-fg-subtle" aria-hidden />
      <span>
        {f?.label ?? feature} {f?.plural ? "need" : "needs"} {neededLabel(feature, edition)}.
      </span>
      <Link to="/admin/licensing" className="text-fg underline underline-offset-2 hover:opacity-80">
        Licensing
      </Link>
    </p>
  );
}
