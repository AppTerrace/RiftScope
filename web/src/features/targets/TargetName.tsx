import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { cn } from "@/lib/cn";
import type { Target } from "@/lib/types";
import { TargetAddress } from "./TargetAddress";

/** A target in a table: its name first — its label, or its address when it
 *  has none — as the link to its page, and its address under it, on one line
 *  however long (see TargetAddress). The cell must let it shrink
 *  (`TARGET_CELL`). `children` go under the address (what a narrow table
 *  folds in from its hidden columns). */
export function TargetName({
  target,
  to,
  children,
}: {
  target: Pick<Target, "label" | "base_url">;
  to: string;
  children?: ReactNode;
}) {
  return (
    <>
      {/* A real link, so a row is reached by keyboard and opens in a new tab. */}
      <Link
        to={to}
        onClick={(e) => e.stopPropagation()}
        className={cn(
          "block min-w-0 truncate text-fg hover:underline",
          target.label ? "text-sm font-medium" : "font-mono text-xs",
        )}
      >
        {target.label || <TargetAddress baseUrl={target.base_url} />}
      </Link>
      {target.label && (
        <div className="min-w-0 font-mono text-2xs text-fg-subtle">
          <TargetAddress baseUrl={target.base_url} />
        </div>
      )}
      {children}
    </>
  );
}
