import { Lock } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { neededLabel } from "@/features/licensing/editions";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { cn } from "@/lib/cn";
import type { Feature } from "@/lib/types_ext";

/** Where an edition's features are compared and a license is installed. */
export const LICENSING_PATH = "/admin/licensing";

/** An option the edition in force does not include, in one line where the
 *  option would be: "Nuclei templates need Standard. Licensing". Renders
 *  nothing when the feature is included, or while the entitlements are
 *  unknown (the server decides). `children` go after it: an ⓘ, say. */
export function EditionLock({
  feature,
  name,
  plural = false,
  className,
  children,
}: {
  feature: Feature;
  /** The option by its name here: "Destructive tests". */
  name: string;
  /** "Destructive tests need", not "needs". */
  plural?: boolean;
  className?: string;
  children?: ReactNode;
}) {
  const ent = useEntitlements();
  if (ent.has(feature)) return null;
  const edition = ent.needs(feature);
  return (
    <p className={cn("flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-fg-muted", className)}>
      <Lock className="size-3 shrink-0 text-fg-subtle" aria-hidden />
      <span>
        {edition
          ? `${name} ${plural ? "need" : "needs"} ${neededLabel(feature, edition)}.`
          : `${name} ${plural ? "are" : "is"} not in this edition.`}
      </span>
      <Link to={LICENSING_PATH} className="text-fg underline underline-offset-2 hover:text-fg-muted">
        Licensing
      </Link>
      {children}
    </p>
  );
}

