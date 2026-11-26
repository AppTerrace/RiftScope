import { Play } from "lucide-react";

import { Button, Dialog, DialogClose, DialogContent } from "@/components/ui";
import type { PlanChange } from "@/features/scans/planFacts";

/** Shown at most, of what a plan changes; the plan says the rest. */
const SHOWN = 4;

/** Approving a plan that changes the target runs it at once, so it asks
 *  once more, restating what runs where, what it changes and what holds it
 *  in. Only "Run it now" approves it. */
export function RunConfirmDialog({
  open,
  onOpenChange,
  title,
  changes,
  where,
  limits,
  loading,
  onRun,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** "Run round 3 on Patient portal now?" */
  title: string;
  changes: readonly PlanChange[];
  /** "127.0.0.1:8101 · Patient Portal Assessment · window open until 29 Nov" */
  where: string;
  /** "Up to 5,000 requests" */
  limits: string;
  loading: boolean;
  onRun: () => void;
}) {
  const more = changes.length - SHOWN;
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={title}
        description="It starts as soon as you approve it."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" loading={loading} onClick={onRun}>
              <Play /> Run it now
            </Button>
          </>
        }
      >
        <ul className="list-disc space-y-1.5 pl-4 text-sm text-fg marker:text-fg-subtle">
          <li>
            <span className="font-medium text-danger">It changes the target:</span>
            <ul aria-label="What it changes" className="mt-0.5 space-y-0.5">
              {changes.slice(0, SHOWN).map((c) => (
                <li key={c.title} className="[overflow-wrap:anywhere]">
                  <span className="text-danger">{c.title}</span>
                  {c.detail && <span className="text-fg-muted"> — {c.detail}</span>}
                </li>
              ))}
              {more > 0 && <li className="text-fg-muted">and {more} more, in the plan</li>}
            </ul>
          </li>
          <li className="[overflow-wrap:anywhere]">{where}</li>
          <li>{limits}; stop it any time from its page or with the kill switch.</li>
        </ul>
      </DialogContent>
    </Dialog>
  );
}
