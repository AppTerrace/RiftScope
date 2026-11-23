import { Braces, Globe, Network, Server, Smartphone, type LucideIcon } from "lucide-react";

import { cn } from "@/lib/cn";
import { TARGET_TYPE } from "@/lib/labels";
import type { TargetType } from "@/lib/types";

const ICON: Record<TargetType, LucideIcon> = {
  web_app: Globe,
  api: Braces,
  host: Server,
  mobile_app: Smartphone,
  network_range: Network,
};

/** What kind of target it is — web app, API, host, mobile app or network
 *  range — for a table's Type column. */
export function TargetTypeLabel({ type, className }: { type: TargetType; className?: string }) {
  const Icon = ICON[type];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs whitespace-nowrap text-fg-muted", className)}>
      <Icon aria-hidden className="size-3.5 shrink-0 text-fg-subtle" />
      {TARGET_TYPE[type]}
    </span>
  );
}

/** Under a target's address in a table: its label, and its type where the
 *  table is too narrow for its Type column. The tables hide that column below
 *  their container's xl size (`@max-xl:…:hidden`), which is where this shows it. */
export function TargetSubtitle({ label, type }: { label: string; type: TargetType }) {
  return (
    <div className="truncate text-xs text-fg-subtle">
      {label}
      <span className="@xl:hidden">
        {label ? " · " : ""}
        {TARGET_TYPE[type]}
      </span>
    </div>
  );
}
