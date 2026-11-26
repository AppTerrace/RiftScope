import { Plus, Radar, Route } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";

import { Button, DialogTrigger } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import type { TargetRow } from "@/lib/types_ext";
import { NewScanFlow, type ScanKind } from "./NewScanFlow";

/** "New scan" on the Scans page: it opens the New scan flow through the
 *  page's address (?new=1), as Home and the command palette do. Offered to
 *  those who run scans. */
export function NewScanButton({ size }: { size?: "sm" | "md" }) {
  const { can } = useAuth();
  const [, setParams] = useSearchParams();
  if (!can("scans:run")) return null;
  return (
    <Button
      variant="primary"
      size={size}
      onClick={() =>
        setParams((prev) => {
          const next = new URLSearchParams(prev);
          next.set("new", "1");
          return next;
        })
      }
    >
      <Radar /> New scan
    </Button>
  );
}

/** The New scan flow as a page's address opens it: ?new=1 opens it,
 *  &target=<id> answers its first step (and &kind=pentest picks a pentest);
 *  closing it takes them out of the address again. */
export function NewScanFromAddress() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const open = params.get("new") === "1" && can("scans:run");
  const close = () =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const key of ["new", "target", "kind"]) next.delete(key);
        return next;
      },
      { replace: true },
    );
  return (
    <NewScanFlow
      open={open}
      onOpenChange={(o) => !o && close()}
      targetId={params.get("target")}
      kind={params.get("kind") === "pentest" ? "pentest" : "scan"}
    />
  );
}

/** The New scan flow from a target's page: its first step already answered
 *  with this target (the kind can still be changed there). `kind` "pentest"
 *  opens straight on starting a pentest — the Runs tab's "Start pentest…".
 *  `attack`: from an app's analysis, straight to a Focus scan's settings with
 *  the destructive checks asked for. */
export function NewScanForTarget({
  target,
  kind = "scan",
  attack = false,
}: {
  target: TargetRow;
  kind?: ScanKind;
  attack?: boolean;
}) {
  const [open, setOpen] = useState(attack);
  const pentest = kind === "pentest";
  return (
    <NewScanFlow
      open={open}
      onOpenChange={setOpen}
      target={target}
      kind={kind}
      start={pentest || attack ? "settings" : "what"}
      attack={attack}
      trigger={
        <DialogTrigger asChild>
          {pentest ? (
            <Button size="sm">
              <Route /> Start pentest…
            </Button>
          ) : (
            <Button variant="primary">
              <Plus /> New scan
            </Button>
          )}
        </DialogTrigger>
      }
    />
  );
}
