import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, Dialog, DialogClose, DialogContent, InfoTip, Switch } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { browserZone } from "@/lib/timezones";
import { toast } from "@/lib/toast";
import type { Watch } from "@/lib/types_scans";

/** Watch: one switch that makes a target's schedules from a recipe and
 *  removes exactly those when it is switched off. What it makes are ordinary
 *  schedules, listed under it: each needs a reviewer's standing approval, and
 *  each run goes through the queue and the gate. `licensed`: the edition has
 *  schedules — without it a watch can still be switched off, not on. Renders
 *  nothing for a target that cannot be watched, or while that is unknown. */
export function WatchRow({
  targetId,
  licensed,
  onChanged,
}: {
  targetId: string;
  licensed: boolean;
  /** The target's schedules changed: read them again. */
  onChanged: () => void;
}) {
  const { can } = useAuth();
  const canRun = can("scans:run");
  const qc = useQueryClient();
  const key = ["target", targetId, "watch"];
  const query = useQuery({ queryKey: key, queryFn: () => api.get<Watch>(`/targets/${targetId}/watch`) });
  const [confirming, setConfirming] = useState(false);
  const done = (w: Watch) => {
    qc.setQueryData(key, w);
    onChanged();
    // The lists mark a watched target.
    void qc.invalidateQueries({ queryKey: ["targets"] });
    void qc.invalidateQueries({ queryKey: ["project-targets"] });
  };
  const fail = (title: string) => (e: unknown) => toast(title, { tone: "error", description: (e as ApiError).message });
  const on = useMutation({
    // The weekly run is at 02:00 where the reader is, as a schedule made by hand.
    mutationFn: () => api.post<Watch>(`/targets/${targetId}/watch`, { timezone: browserZone() }),
    onSuccess: (w) => {
      done(w);
      toast("Watching this target", {
        tone: "success",
        description: w.state === "awaiting_approval" ? "Its schedules will not run until they are approved." : undefined,
      });
    },
    onError: fail("Couldn't switch Watch on"),
  });
  const off = useMutation({
    mutationFn: () => api.del<Watch>(`/targets/${targetId}/watch`),
    onSuccess: (w) => {
      done(w);
      toast("No longer watching this target");
    },
    onError: fail("Couldn't switch Watch off"),
  });

  const watch = query.data;
  if (!watch || watch.unavailable) return null;
  const watched = watch.state !== "off";
  // Nothing to offer: it is off and cannot be switched on here.
  if (!watched && !licensed) return null;
  const made = watch.schedules.length;

  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 border-b border-border px-3.5 py-2.5">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <Switch
          checked={watched}
          disabled={!canRun || on.isPending || off.isPending}
          onCheckedChange={(next) => (next ? on.mutate() : setConfirming(true))}
          aria-label="Watch"
        />
        <span className="text-sm font-medium text-fg">Watch</span>
        <InfoTip label="About Watch">
          Makes this target&apos;s schedules from a recipe: {watch.recipe_label}. They are read-only scans, each
          needs a reviewer&apos;s standing approval, and every run is checked at the gate like a schedule made by
          hand. Switching it off deletes the schedules Watch made, and no other.
        </InfoTip>
        {watch.state === "active" ? (
          <Badge tone="accent">watching</Badge>
        ) : watch.state === "awaiting_approval" ? (
          <Badge tone="danger">awaiting approval</Badge>
        ) : watch.state === "paused" ? (
          <Badge tone="outline" mono>
            paused
          </Badge>
        ) : null}
      </div>
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs text-fg-muted">
        <span className="font-mono">{watch.recipe_label}</span>
        {watched && !watch.notifies && (
          <span>
            No channel is told of new findings.{" "}
            {can("system:manage") && (
              <Link to="/admin/notifications" className="font-medium text-fg underline-offset-2 hover:underline">
                Notifications
              </Link>
            )}
          </span>
        )}
      </div>
      <Dialog open={confirming} onOpenChange={setConfirming}>
        <DialogContent
          title="Stop watching this target?"
          description={`${made === 1 ? "The schedule" : `The ${made} schedules`} Watch made ${
            made === 1 ? "is" : "are"
          } deleted. Schedules made by hand, the scans already run and their findings are kept.`}
          footer={
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <DialogClose asChild>
                <Button size="sm" variant="danger" onClick={() => off.mutate()}>
                  Stop watching
                </Button>
              </DialogClose>
            </>
          }
        />
      </Dialog>
    </div>
  );
}
