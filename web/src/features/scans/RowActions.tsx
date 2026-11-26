import { ListChecks } from "lucide-react";
import { useState } from "react";

import { Button } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import type { Scan } from "@/lib/types";
import { ScanActions } from "./ScanActions";
import { ScanDetailDialog, type ScanDialogTarget } from "./ScanDetailDialog";

/** "Review plan" on a row: the plan opens as its review, its facts first and
 *  the decision at its foot. A list never approves or rejects by itself. */
export function ReviewPlanButton({ scan, target }: { scan: Scan; target?: ScanDialogTarget }) {
  const { can } = useAuth();
  const [open, setOpen] = useState(false);
  if (!can("scans:run") || scan.status !== "awaiting_approval") return null;
  return (
    <>
      <Button
        size="sm"
        onClick={(e) => {
          // The row opens the scan's page; this opens the review instead.
          e.stopPropagation();
          setOpen(true);
        }}
      >
        <ListChecks /> Review plan
      </Button>
      {open && <ScanDetailDialog scan={scan} open onOpenChange={(o) => !o && setOpen(false)} target={target} />}
    </>
  );
}

/** A row's action: Review plan for a plan that waits for approval, Stop for
 *  a run in flight, nothing otherwise (and nothing for those who may not run
 *  scans). */
export function RowActions({ scan, target }: { scan: Scan; target?: ScanDialogTarget }) {
  return scan.status === "awaiting_approval" ? (
    <ReviewPlanButton scan={scan} target={target} />
  ) : (
    <ScanActions scan={scan} />
  );
}
