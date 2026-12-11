import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { Button, Checkbox, Panel, PanelBody, PanelHeader, Switch } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { ROLE_LABEL } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Project, ProjectAccess } from "@/lib/types";
import { invalidateProject } from "./queries";

interface Draft {
  restricted: boolean;
  members: Set<string>;
}

const same = (a: Set<string>, b: Set<string>) => a.size === b.size && [...a].every((x) => b.has(x));

/** Who can open the project: everyone the organization rule lets in, or only
 *  the people named here (and administrators). The list is the whole list:
 *  it is sent as it stands when Save is pressed. */
export function ProjectAccessPanel({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const { user } = useAuth();
  const key = ["project-access", e.id];
  const access = useQuery({ queryKey: key, queryFn: () => api.get<ProjectAccess>(`/projects/${e.id}/access`) });
  // What the person has changed and not saved; null while nothing is.
  const [draft, setDraft] = useState<Draft | null>(null);

  const save = useMutation({
    mutationFn: (d: Draft) =>
      api.putJson<ProjectAccess>(`/projects/${e.id}/access`, { restricted: d.restricted, member_ids: [...d.members] }),
    onSuccess: (saved) => {
      qc.setQueryData(key, saved);
      setDraft(null);
      invalidateProject(qc, e.id);
      toast(saved.restricted ? "Only its members can open this project now" : "The project is open to the team again", {
        tone: "success",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  const stored = access.data;
  if (!stored) return null;
  const storedMembers = new Set(stored.members.map((m) => m.id));
  const now: Draft = draft ?? { restricted: stored.restricted, members: storedMembers };
  // Whoever restricts a project stays on its list, unless an administrator:
  // the server refuses anything else, so the box is ticked and held.
  const held = now.restricted && user && user.role !== "Admin" ? user.id : null;
  const members = held ? new Set([...now.members, held]) : now.members;
  const changed = now.restricted !== stored.restricted || !same(members, storedMembers);
  const set = (next: Partial<Draft>) => setDraft({ ...now, members, ...next });

  return (
    <Panel aria-label="Who can open it">
      <PanelHeader
        eyebrow="Access"
        title="Who can open it"
        info={
          <>
            A restricted project is opened only by the people ticked here and by administrators. To anyone else it is
            not there: it is in no list, and its targets, findings, scans and reports answer as not found.
            Notifications about it still go to the channels an administrator set up. Someone pinned to another client
            cannot be named.
          </>
        }
      />
      <PanelBody className="space-y-3">
        <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2">
          <span className="text-sm text-fg">Restricted to its members</span>
          <Switch
            checked={now.restricted}
            onCheckedChange={(on) => set({ restricted: on })}
            disabled={save.isPending}
            aria-label="Restricted to its members"
          />
        </div>
        {now.restricted && (
          <ul aria-label="Members" className="max-h-64 divide-y divide-border overflow-y-auto rounded-[var(--radius-md)] border border-border">
            {stored.candidates.map((p) => {
              const id = `member-${p.id}`;
              return (
                <li key={p.id} className="flex items-center gap-2.5 px-3 py-2">
                  <Checkbox
                    id={id}
                    checked={members.has(p.id)}
                    disabled={save.isPending || p.id === held}
                    onCheckedChange={(on) => {
                      const next = new Set(members);
                      if (on === true) next.add(p.id);
                      else next.delete(p.id);
                      set({ members: next });
                    }}
                  />
                  <label htmlFor={id} className="min-w-0 flex-1 text-sm text-fg">
                    <span className="block truncate">
                      {p.name || p.email}
                      {p.id === user?.id && <span className="text-fg-subtle"> (you)</span>}
                    </span>
                    <span className="block truncate text-xs text-fg-subtle">
                      {ROLE_LABEL[p.role] ?? p.role}
                      {p.name ? ` · ${p.email}` : ""}
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
        )}
        <div className="flex items-center justify-between gap-3">
          <span className="text-xs text-fg-subtle">
            {now.restricted
              ? `${members.size} ${members.size === 1 ? "member" : "members"}, and administrators`
              : "Everyone on the team who can see this client"}
          </span>
          <Button size="sm" disabled={!changed || save.isPending} onClick={() => save.mutate({ ...now, members })}>
            Save
          </Button>
        </div>
      </PanelBody>
    </Panel>
  );
}
