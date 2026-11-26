import { Lock } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { cn } from "@/lib/cn";
import type { Feature } from "@/lib/types_ext";
import { FEATURES, neededLabel } from "./editions";
import { useEntitlements } from "./useEntitlements";

/** Where an edition's features are compared and a license is installed. */
export const LICENSING_PATH = "/admin/licensing";

/** The one line a feature the edition in force lacks gets, in place of the
 *  form or option it would be: "Scheduled scans need Standard. Licensing".
 *  `name` (with `plural`) says it in the words of where it stands ("Flows
 *  need Standard."); without it, the feature's own name. Renders nothing when
 *  the feature is included, or while the entitlements are unknown (the server
 *  decides). `children` go after it: an ⓘ, say. */
export function EditionLock({
  feature,
  name,
  plural,
  className,
  children,
}: {
  feature: Feature;
  name?: string;
  /** "Destructive tests need", not "needs". */
  plural?: boolean;
  className?: string;
  children?: ReactNode;
}) {
  const ent = useEntitlements();
  if (!ent.data || ent.has(feature)) return null;
  const edition = ent.needs(feature);
  const known = FEATURES.find((f) => f.key === feature);
  const what = name ?? known?.label ?? feature;
  const many = name !== undefined ? !!plural : !!known?.plural;
  return (
    <p className={cn("flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-fg-muted", className)}>
      <Lock className="size-3 shrink-0 text-fg-subtle" aria-hidden />
      <span>
        {edition
          ? `${what} ${many ? "need" : "needs"} ${neededLabel(feature, edition)}.`
          : `${what} ${many ? "are" : "is"} not in this edition.`}
      </span>
      <Link to={LICENSING_PATH} className="font-medium text-fg underline-offset-2 hover:underline">
        Licensing
      </Link>
      {children}
    </p>
  );
}
