import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link2, RefreshCw } from "lucide-react";
import { useState, type FormEvent } from "react";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  Segmented,
  Skeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { EditionLock } from "@/features/licensing/EditionLock";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { TrackerConnection, TrackerProvider, TrackerSyncResult } from "@/lib/types_platform";

const TRACKER_LABEL: Record<TrackerProvider, string> = { jira: "Jira", github: "GitHub Issues" };

/** The project's issue tracker: where findings are filed, and a way to pull
 *  the issues' states back in. Shown to people who manage the project or
 *  triage its findings. */
export function TrackerPanel({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("projects:manage");
  const canTriage = can("findings:triage");
  const [editing, setEditing] = useState(false);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  // Connecting and syncing need the edition; disconnecting never does.
  const ent = useEntitlements({ enabled: canManage || canTriage });
  const licensed = ent.has("trackers");
  const locked = !!ent.needs("trackers");

  const query = useQuery({
    queryKey: ["project-tracker", projectId],
    queryFn: () => api.get<TrackerConnection | null>(`/projects/${projectId}/tracker`),
    enabled: canManage || canTriage,
  });

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["project-tracker", projectId] });
    void qc.invalidateQueries({ queryKey: ["finding-issue"] });
  };

  const sync = useMutation({
    mutationFn: () => api.post<TrackerSyncResult>(`/projects/${projectId}/tracker/sync`),
    onSuccess: (r) => {
      refresh();
      void qc.invalidateQueries({ queryKey: ["findings"] });
      void qc.invalidateQueries({ queryKey: ["finding"] });
      toast(`Synced ${r.synced} of ${r.links} linked finding${r.links === 1 ? "" : "s"}`, {
        tone: r.errors ? "error" : "success",
        description:
          [
            r.moved_to_fix_claimed ? `${r.moved_to_fix_claimed} moved to fix claimed` : "",
            r.comments_posted ? `${r.comments_posted} close comment${r.comments_posted === 1 ? "" : "s"} posted` : "",
            r.errors ? `${r.errors} could not be read` : "",
          ]
            .filter(Boolean)
            .join(" · ") || undefined,
      });
    },
    onError: (e) => toast("Sync failed", { tone: "error", description: (e as ApiError).message }),
  });
  const disconnect = useMutation({
    mutationFn: () => api.del(`/projects/${projectId}/tracker`),
    onSuccess: () => {
      refresh();
      setConfirmDisconnect(false);
      toast("Tracker disconnected", { description: "Its token was removed. Existing issue links are kept." });
    },
    onError: (e) => toast("Not disconnected", { tone: "error", description: (e as ApiError).message }),
  });

  if (!canManage && !canTriage) return null;
  const conn = query.data ?? null;

  return (
    <Panel>
      <PanelHeader
        eyebrow="Integration"
        title="Issue tracker"
        info={
          <>
            <p>Connect Jira or GitHub Issues to file findings as issues and follow their state from here.</p>
            <p>
              Linked issues are checked hourly. An issue closed there moves a finding in remediation to “fix
              claimed” — a retest is still what closes it.
            </p>
          </>
        }
        actions={
          conn ? (
            <Badge tone="accent" mono>
              <Link2 /> {conn.provider}
            </Badge>
          ) : (
            <Badge tone="outline" mono>
              not connected
            </Badge>
          )
        }
      />
      <PanelBody className="space-y-3">
        {/* Without the edition: one line in place of the form, and what
            becomes of a tracker already connected. */}
        {locked && (
          <div className="space-y-1">
            <EditionLock feature="trackers" />
            {conn && <p className="text-xs text-fg-muted">Issue links are kept; they are not synced.</p>}
          </div>
        )}
        {query.isPending ? (
          <Skeleton className="h-10 w-full" />
        ) : query.isError ? (
          <p className="text-xs text-danger">{(query.error as Error).message}</p>
        ) : conn ? (
          <>
            <dl className="space-y-1.5 text-sm">
              {conn.provider === "jira" ? (
                <>
                  <Line label="Site" value={conn.config.base_url ?? ""} />
                  <Line label="Project" value={`${conn.config.project_key ?? ""} · ${conn.config.issue_type ?? "Bug"}`} />
                  <Line label="Account" value={conn.config.email || "Personal access token"} />
                </>
              ) : (
                <Line label="Repository" value={conn.config.repo ?? ""} />
              )}
              <Line label="Linked findings" value={String(conn.linked_findings)} />
            </dl>
            <div className="flex flex-wrap gap-2">
              {canTriage && !locked && (
                <Button size="sm" loading={sync.isPending} disabled={!licensed} onClick={() => sync.mutate()}>
                  <RefreshCw />
                  Sync now
                </Button>
              )}
              {canManage && (
                <>
                  {!locked && (
                    <Button size="sm" disabled={!licensed} onClick={() => setEditing(true)}>
                      Edit
                    </Button>
                  )}
                  <Button size="sm" variant="danger" onClick={() => setConfirmDisconnect(true)}>
                    Disconnect
                  </Button>
                </>
              )}
            </div>
          </>
        ) : locked ? null : canManage ? (
          <Button size="sm" onClick={() => setEditing(true)}>
            Connect a tracker
          </Button>
        ) : (
          <p className="text-xs text-fg-subtle">Only a project manager can connect one.</p>
        )}
      </PanelBody>

      {editing && (
        <TrackerDialog
          projectId={projectId}
          current={conn}
          onClose={() => setEditing(false)}
          onSaved={refresh}
        />
      )}

      <Dialog open={confirmDisconnect} onOpenChange={setConfirmDisconnect}>
        <DialogContent
          title="Disconnect the issue tracker?"
          description="The stored API token is deleted. Findings keep their issue links, but those are no longer synced and no new issues can be filed until a tracker is connected again."
          footer={
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button size="sm" variant="danger" loading={disconnect.isPending} onClick={() => disconnect.mutate()}>
                Disconnect
              </Button>
            </>
          }
        >
          <p className="font-mono text-xs text-fg-muted">
            {conn ? (conn.provider === "jira" ? conn.config.base_url : conn.config.repo) : ""}
          </p>
        </DialogContent>
      </Dialog>
    </Panel>
  );
}

function Line({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="text-xs text-fg-muted">{label}</dt>
      <dd className="min-w-0 truncate font-mono text-xs text-fg" title={value}>
        {value}
      </dd>
    </div>
  );
}

function TrackerDialog({
  projectId,
  current,
  onClose,
  onSaved,
}: {
  projectId: string;
  current: TrackerConnection | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [provider, setProvider] = useState<TrackerProvider>(current?.provider ?? "jira");
  const cfg = current?.config ?? {};
  const [baseUrl, setBaseUrl] = useState(cfg.base_url ?? "");
  const [projectKey, setProjectKey] = useState(cfg.project_key ?? "");
  const [email, setEmail] = useState(cfg.email ?? "");
  const [issueType, setIssueType] = useState(cfg.issue_type ?? "Bug");
  const [repo, setRepo] = useState(cfg.repo ?? "");
  const [token, setToken] = useState("");
  // The stored token belongs to the stored provider only.
  const keepsToken = !!current?.has_token && current.provider === provider;

  const save = useMutation({
    mutationFn: () =>
      api.putJson<TrackerConnection>(`/projects/${projectId}/tracker`, {
        provider,
        ...(provider === "jira"
          ? { base_url: baseUrl, project_key: projectKey, email, issue_type: issueType }
          : { repo }),
        token: token || null,
      }),
    onSuccess: (c) => {
      onSaved();
      onClose();
      toast(`Connected to ${TRACKER_LABEL[c.provider]}`, { tone: "success" });
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    save.mutate();
  }

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        className="max-w-[500px]"
        title={current ? "Edit issue tracker" : "Connect an issue tracker"}
        description="One tracker per project. The API token is stored encrypted and never shown again."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button type="submit" form="tracker-form" size="sm" variant="primary" loading={save.isPending}>
              {current ? "Save" : "Connect"}
            </Button>
          </>
        }
      >
        <form id="tracker-form" className="space-y-4" onSubmit={onSubmit}>
          <Segmented<TrackerProvider>
            label="Tracker"
            value={provider}
            onChange={setProvider}
            options={[
              { value: "jira", label: "Jira" },
              { value: "github", label: "GitHub Issues" },
            ]}
          />
          {provider === "jira" ? (
            <>
              <Field
                id="tracker-base-url"
                label="Jira base URL"
                hint="https only"
                tip="It must be reachable on a public address unless the server allows internal ones."
              >
                <Input
                  id="tracker-base-url"
                  type="url"
                  required
                  spellCheck={false}
                  placeholder="https://yourcompany.atlassian.net"
                  aria-describedby="tracker-base-url-hint"
                  className="font-mono text-xs"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field id="tracker-project-key" label="Project key">
                  <Input
                    id="tracker-project-key"
                    required
                    placeholder="SEC"
                    className="font-mono text-xs uppercase"
                    value={projectKey}
                    onChange={(e) => setProjectKey(e.target.value)}
                  />
                </Field>
                <Field id="tracker-issue-type" label="Issue type">
                  <Input id="tracker-issue-type" placeholder="Bug" value={issueType} onChange={(e) => setIssueType(e.target.value)} />
                </Field>
              </div>
              <Field
                id="tracker-email"
                label="Account email"
                hint="Jira Cloud only"
                tip="Jira Cloud: the account the API token belongs to. Leave blank for a Data Center personal access token."
              >
                <Input
                  id="tracker-email"
                  type="email"
                  placeholder="security-bot@yourcompany.com"
                  aria-describedby="tracker-email-hint"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </Field>
            </>
          ) : (
            <Field
              id="tracker-repo"
              label="Repository"
              hint="owner/name on github.com"
              tip="The token needs read and write access to Issues."
            >
              <Input
                id="tracker-repo"
                required
                spellCheck={false}
                placeholder="acme/shop"
                aria-describedby="tracker-repo-hint"
                className="font-mono text-xs"
                value={repo}
                onChange={(e) => setRepo(e.target.value)}
              />
            </Field>
          )}
          <Field
            id="tracker-token"
            label="API token"
            hint={keepsToken ? "A token is stored. Leave blank to keep it, or paste a new one." : "Stored encrypted; never shown again."}
          >
            <Input
              id="tracker-token"
              type="password"
              autoComplete="new-password"
              required={!keepsToken}
              aria-describedby="tracker-token-hint"
              placeholder={keepsToken ? "••••••••" : ""}
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </Field>
          {save.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(save.error as ApiError).message}
            </p>
          )}
        </form>
      </DialogContent>
    </Dialog>
  );
}
