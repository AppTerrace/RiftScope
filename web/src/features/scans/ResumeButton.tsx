import { useMutation, useQueryClient } from "@tanstack/react-query";
import { StepForward } from "lucide-react";
import { useNavigate } from "react-router-dom";

import { Button, InfoTip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Scan } from "@/lib/types";

/** The ends a run can come to before its own. */
const EARLY = new Set(["failed", "killed", "cancelled"]);
/** A stage that came to one of these ran to its end. */
const FINISHED = new Set(["done", "partial"]);
const RUNS_A_CHECK = new Set(["check", "engine", "destructive"]);

/** The checks of a run that did not run to their end, by its timeline. */
function checksLeft(scan: Scan): string[] {
  if (!EARLY.has(scan.status)) return [];
  return (scan.timeline ?? [])
    .filter((s) => RUNS_A_CHECK.has(s.kind) && !FINISHED.has(s.state))
    .map((s) => s.key);
}

/** Plan what a run that ended early left: the checks whose stage did not run
 *  to its end. A new plan, which waits for approval like any other. */
export function ResumeButton({ scan }: { scan: Scan }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const { can } = useAuth();
  const left = checksLeft(scan);
  const resume = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/resume`),
    onSuccess: (planned) => {
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["target", scan.target_id] });
      toast("The rest of the scan is planned", {
        tone: "success",
        description: "It waits for approval before it runs.",
      });
      navigate(`/scans/${planned.id}`);
    },
    onError: (e) => toast("Couldn't resume the scan", { tone: "error", description: (e as ApiError).message }),
  });
  if (!can("scans:run") || left.length === 0) return null;
  return (
    <span className="inline-flex items-center gap-1">
      <Button size="sm" variant="secondary" loading={resume.isPending} onClick={() => resume.mutate()}>
        <StepForward /> Resume ({left.length} {left.length === 1 ? "check" : "checks"} left)
      </Button>
      <InfoTip label="About resuming a scan">
        A new plan with the checks this run did not finish. The checks that ran to their end are not
        run again, and what they found is kept. The sign-in and the crawl run again, because the
        checks left read what they find. The plan waits for approval like any other.
      </InfoTip>
    </span>
  );
}
