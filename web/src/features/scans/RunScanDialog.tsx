import { Radar } from "lucide-react";
import { useState } from "react";

import { Button, DialogTrigger } from "@/components/ui";
import type { Target } from "@/lib/types";
import { NewScanFlow } from "./NewScanFlow";

/** "New scan" for one target: the New scan flow, opened on that target's
 *  settings (its first step is already answered). Its plan is reviewed and
 *  sent for approval; nothing runs from here.
 *
 *  Opened by `trigger` (a DialogTrigger), by its own "New scan" button when
 *  there is none, or from outside with `open` and `onOpenChange`. */
export function RunScanDialog({
  target,
  trigger,
  attack = false,
  open: openProp,
  onOpenChange,
}: {
  target: Target;
  /** What opens it: a DialogTrigger. Left out, a "New scan" button. */
  trigger?: React.ReactNode;
  /** Opened from an app's analysis to attack its backend: the flow starts
   *  open, on a Focus scan of the approved functions with the destructive
   *  checks asked for. Nothing is planned until the tester says so, and the
   *  project's authorization and the reviewer's approval stand as ever. */
  attack?: boolean;
  /** Open from outside; with it, no button of its own is shown. */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  const [openState, setOpenState] = useState(attack);
  const controlled = openProp !== undefined;
  const open = controlled ? openProp : openState;
  const setOpen = (o: boolean) => {
    if (!controlled) setOpenState(o);
    onOpenChange?.(o);
  };
  return (
    <NewScanFlow
      open={open}
      onOpenChange={setOpen}
      target={target}
      start="settings"
      attack={attack}
      trigger={
        trigger ??
        (!controlled && (
          <DialogTrigger asChild>
            <Button variant="primary">
              <Radar /> New scan
            </Button>
          </DialogTrigger>
        ))
      }
    />
  );
}
