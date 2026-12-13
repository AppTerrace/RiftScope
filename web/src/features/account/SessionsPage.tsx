import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MonitorSmartphone } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  ConfirmAction,
  EmptyState,
  ErrorState,
  Panel,
  PanelHeader,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { UserRow } from "@/lib/types";
import type { SessionRow } from "@/lib/types_platform";

const METHOD: Record<string, string> = {
  password: "Password",
  sso: "Single sign-on",
  saml: "Single sign-on (SAML)",
  confirmed: "Confirmed again",
};

/** A browser and a system, read from what the browser said of itself:
 *  "Firefox on Windows". What it said in full is the cell's title. */
export function browserLabel(agent: string): string {
  if (!agent.trim()) return "Unknown browser";
  const browser = /Edg\//.test(agent)
    ? "Edge"
    : /OPR\//.test(agent)
      ? "Opera"
      : /Firefox\//.test(agent)
        ? "Firefox"
        : /Chrome\//.test(agent)
          ? "Chrome"
          : /Safari\//.test(agent)
            ? "Safari"
            : null;
  const system = /Android/.test(agent)
    ? "Android"
    : /iPhone|iPad/.test(agent)
      ? "iOS"
      : /Windows/.test(agent)
        ? "Windows"
        : /Mac OS X/.test(agent)
          ? "macOS"
          : /Linux/.test(agent)
            ? "Linux"
            : null;
  if (!browser) return agent.length > 40 ? `${agent.slice(0, 40)}…` : agent;
  return system ? `${browser} on ${system}` : browser;
}

function ended(n: number): string {
  return n === 1 ? "1 session ended" : `${n} sessions ended`;
}

export function SessionsPage() {
  const { can, user } = useAuth();
  const isAdmin = can("users:manage");
  // Opened from Admin › Users for one person: their sessions.
  const [params] = useSearchParams();
  const asked = isAdmin ? params.get("user") : null;
  const theirs = asked && asked !== user?.id ? asked : null;
  const qc = useQueryClient();
  const key = theirs ? ["sessions", theirs] : ["sessions"];

  const list = useQuery({
    queryKey: key,
    queryFn: () => api.get<SessionRow[]>(theirs ? `/users/${theirs}/sessions` : "/auth/sessions"),
  });
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api.get<UserRow[]>("/users"),
    enabled: !!theirs,
  });
  const person = users.data?.find((u) => u.id === theirs);
  const who = person ? person.name || person.email : "this person";

  const failed = (e: unknown) =>
    toast("Nothing was ended", { tone: "error", description: (e as ApiError).message });
  const done = (r: { ended: number }, description: string) => {
    void qc.invalidateQueries({ queryKey: ["sessions"] });
    toast(ended(r.ended), { tone: "success", description });
  };
  const endOne = useMutation({
    mutationFn: (s: SessionRow) => api.post<{ ended: number }>(`/auth/sessions/${s.id}/end`),
    onSuccess: (r) => done(r, "That browser is signed out."),
    onError: failed,
  });
  const endOthers = useMutation({
    mutationFn: () => api.post<{ ended: number }>("/auth/sessions/end-others"),
    onSuccess: (r) => done(r, "Only this browser is signed in now."),
    onError: failed,
  });
  const endTheirs = useMutation({
    mutationFn: () => api.post<{ ended: number }>(`/users/${theirs}/sessions/end`),
    onSuccess: (r) => done(r, "They sign in again to continue."),
    onError: failed,
  });
  const endEveryone = useMutation({
    mutationFn: () => api.post<{ ended: number }>("/users/sessions/end-all"),
    onSuccess: (r) => done(r, "Everyone but you signs in again."),
    onError: failed,
  });

  const rows = list.data ?? [];
  const others = rows.filter((s) => !s.current).length;

  return (
    <div>
      <PageHeader
        title="Sessions"
        description={list.data ? `${rows.length} open` : undefined}
        info="Where an account is signed in. A session ends when you sign out, at the time shown under Ends, or when it goes unused for the time your administrator set. Ending one signs that browser out at once."
      />
      <PageBody className="space-y-4">
        <Panel className="overflow-hidden">
          <PanelHeader
            eyebrow={theirs ? "Admin" : "Yours"}
            title={theirs ? `Sessions of ${who}` : "Where you are signed in"}
            actions={
              theirs ? (
                <div className="flex items-center gap-3">
                  <Link to="/account/sessions" className="text-xs font-medium text-accent-text hover:underline">
                    Your sessions
                  </Link>
                  {rows.length > 0 && (
                    <ConfirmAction
                      title={`End the sessions of ${who}?`}
                      description="Every browser they are signed in from is signed out at once. Their work is kept; they sign in again to continue."
                      confirmLabel="End sessions"
                      onConfirm={() => endTheirs.mutate()}
                    >
                      <Button size="sm" variant="danger" disabled={endTheirs.isPending}>
                        End their sessions
                      </Button>
                    </ConfirmAction>
                  )}
                </div>
              ) : others > 0 ? (
                <ConfirmAction
                  title="End all your other sessions?"
                  description="Every other browser you are signed in from is signed out at once. This one stays."
                  confirmLabel="End other sessions"
                  onConfirm={() => endOthers.mutate()}
                >
                  <Button size="sm" disabled={endOthers.isPending}>
                    End all others
                  </Button>
                </ConfirmAction>
              ) : undefined
            }
          />
          {list.isPending ? (
            <TableSkeleton rows={2} cols={5} />
          ) : list.isError ? (
            <ErrorState message={(list.error as Error).message} onRetry={() => void list.refetch()} />
          ) : rows.length === 0 ? (
            <EmptyState icon={MonitorSmartphone} title="Not signed in anywhere" className="py-8" />
          ) : (
            <Table framed={false}>
              <Thead>
                <Tr>
                  <Th>Browser</Th>
                  <Th>Signed in</Th>
                  <Th>Last used</Th>
                  <Th>Ends</Th>
                  <Th className="w-28">
                    <span className="sr-only">Actions</span>
                  </Th>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((s) => (
                  <Tr key={s.id}>
                    <Td>
                      <div className="font-medium text-fg" title={s.user_agent || undefined}>
                        {browserLabel(s.user_agent)}
                      </div>
                      <div className="font-mono text-xs text-fg-subtle">{s.ip || "address not known"}</div>
                    </Td>
                    <Td>
                      <time dateTime={s.created_at} title={absoluteTime(s.created_at)} className="font-mono text-xs tabular-nums">
                        {stamp(s.created_at)}
                      </time>
                      <div className="text-xs text-fg-subtle">{METHOD[s.method] ?? s.method}</div>
                    </Td>
                    <Td>
                      <time dateTime={s.last_seen_at} title={absoluteTime(s.last_seen_at)} className="font-mono text-xs tabular-nums">
                        {stamp(s.last_seen_at)}
                      </time>
                    </Td>
                    <Td>
                      <time dateTime={s.expires_at} title={absoluteTime(s.expires_at)} className="font-mono text-xs tabular-nums">
                        {stamp(s.expires_at)}
                      </time>
                    </Td>
                    <Td className="text-right">
                      {s.current ? (
                        <Badge tone="outline">This browser</Badge>
                      ) : theirs ? null : (
                        <Button
                          size="sm"
                          aria-label={`End the session on ${browserLabel(s.user_agent)}`}
                          disabled={endOne.isPending && endOne.variables?.id === s.id}
                          onClick={() => endOne.mutate(s)}
                        >
                          End
                        </Button>
                      )}
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </Panel>

        {isAdmin && !theirs && (
          <Panel>
            <PanelHeader
              eyebrow="Admin"
              title="Everyone's sessions"
              info="For when a session may be in the wrong hands and there is no time to find out whose. Everyone but you signs in again; work is kept and API tokens keep working."
              actions={
                <ConfirmAction
                  title="End everyone's sessions?"
                  description="Every account is signed out at once, in every browser, except you in this one. Work is kept and API tokens keep working; everyone signs in again."
                  confirmLabel="End all sessions"
                  onConfirm={() => endEveryone.mutate()}
                >
                  <Button size="sm" variant="danger" disabled={endEveryone.isPending}>
                    End everyone&apos;s sessions
                  </Button>
                </ConfirmAction>
              }
            />
            <p className="px-3.5 py-3 text-sm text-fg-muted">
              One person&apos;s sessions are ended from{" "}
              <Link to="/admin/users" className="font-medium text-accent-text hover:underline">
                Users
              </Link>
              .
            </p>
          </Panel>
        )}
      </PageBody>
    </div>
  );
}
