import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, Play, Trash2 } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";

import { Button, Panel, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Sample } from "@/lib/types";
import { SampleBadge } from "./SampleBadge";
import { useRemoveSample, useSample } from "./useSample";

const ABOUT =
  "A practice target comes with this install: a small application that is vulnerable on purpose, reachable only from inside the install. The sample project scans it and nothing else, with no Rules of Engagement and no ownership proof. It is marked Sample, no report is made from it, it is not counted against the license, and it is removed in one click.";

/** Home, on an install with a practice target: a first scan before any
 *  client's paperwork, offered while there is no project yet; and, once the
 *  sample project exists, the way to it and the way to remove it. Nothing is
 *  shown on an install without a practice target. */
export function SamplePanel({ hasProjects }: { hasProjects: boolean | undefined }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const sample = useSample(can("projects:read"));
  const mayMake = can("projects:manage") && can("targets:manage");
  const create = useMutation({
    mutationFn: () => api.post<Sample>("/sample"),
    onSuccess: (made) => {
      qc.setQueryData(["sample"], made);
      void qc.invalidateQueries();
      toast("Sample project created", { tone: "success", description: "Its practice target is ready to scan." });
      // Straight to the scan: the practice target is chosen.
      navigate(can("scans:run") && made.target_id ? `/scans?new=1&target=${made.target_id}` : `/projects/${made.project_id}`);
    },
  });
  const remove = useRemoveSample();
  const s = sample.data;
  if (!s) return null;

  if (s.project_id) {
    return (
      <Panel>
        <PanelHeader title="Sample project" info={ABOUT} actions={<SampleBadge />} />
        <div className="flex flex-wrap items-center gap-2 px-3.5 py-3">
          {can("scans:run") && s.target_id && s.available && (
            <Button asChild size="sm" variant="primary">
              <Link to={`/scans?new=1&target=${s.target_id}`}>
                <Play /> Scan the practice target
              </Link>
            </Button>
          )}
          <Button asChild size="sm">
            <Link to={`/projects/${s.project_id}`}>Open</Link>
          </Button>
          {mayMake && (
            <Button size="sm" className="ml-auto" loading={remove.isPending} onClick={() => remove.mutate()}>
              <Trash2 /> Remove the sample
            </Button>
          )}
        </div>
        {!s.available && (
          <p role="note" className="border-t border-border px-3.5 py-2.5 text-sm text-fg-muted">
            This install has no practice target now: nothing of the sample can be scanned.
          </p>
        )}
      </Panel>
    );
  }

  // Offered on a new install only: once there is a project, Home is about it.
  if (!s.available || !mayMake || hasProjects !== false) {
    return s.problem && !s.available ? (
      <p role="note" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
        The practice target is not used: {s.problem}.
      </p>
    ) : null;
  }
  return (
    <Panel>
      <PanelHeader title="Try a scan on the practice target" info={ABOUT} />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-3.5 py-3">
        <FlaskConical aria-hidden className="size-4 shrink-0 text-fg-subtle" />
        <p className="min-w-0 flex-1 text-sm text-fg-muted">First findings in a few minutes, before a client&rsquo;s paperwork.</p>
        <Button size="sm" variant="primary" loading={create.isPending} onClick={() => create.mutate()}>
          Create the sample project
        </Button>
      </div>
      {create.isError && (
        <p role="alert" className="border-t border-border px-3.5 py-2.5 text-sm text-danger">
          {(create.error as ApiError).message}
        </p>
      )}
    </Panel>
  );
}
