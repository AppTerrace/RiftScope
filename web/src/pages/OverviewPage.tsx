import { useQuery } from "@tanstack/react-query";
import { ClipboardList, ShieldCheck, Target, Users } from "lucide-react";

import { PageHeader } from "@/components/layout/PageHeader";
import { Card, CardBody } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import type { RoleInfo } from "@/lib/types";

function Stat({ label, value, icon: Icon }: { label: string; value: string; icon: typeof Users }) {
  return (
    <Card>
      <CardBody className="flex items-center gap-3">
        <div className="grid size-9 place-items-center rounded-[var(--radius-md)] bg-surface-active text-fg-muted">
          <Icon className="size-4" />
        </div>
        <div>
          <div className="text-xl font-semibold text-fg tabular-nums">{value}</div>
          <div className="text-xs text-fg-subtle">{label}</div>
        </div>
      </CardBody>
    </Card>
  );
}

export function OverviewPage() {
  const { user, can } = useAuth();
  const roles = useQuery({
    queryKey: ["roles"],
    queryFn: () => api.get<RoleInfo[]>("/roles"),
    enabled: can("users:read"),
  });

  return (
    <div>
      <PageHeader
        title={`Welcome, ${user?.name || user?.email}`}
        description="RiftScope is a manual-first platform for authorized security assessment."
      />
      <div className="space-y-6 p-6">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Stat label="Engagements" value="0" icon={ClipboardList} />
          <Stat label="Verified targets" value="0" icon={Target} />
          <Stat label="Your role" value={user?.role ?? "—"} icon={ShieldCheck} />
          <Stat label="Permissions" value={String(user?.permissions.length ?? 0)} icon={Users} />
        </div>

        <Card>
          <CardBody>
            <h2 className="text-sm font-semibold text-fg">Operating principles</h2>
            <ul className="mt-3 space-y-2 text-sm text-fg-muted">
              <li className="flex gap-2">
                <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-accent" />
                Nothing is scanned until target ownership is verified and a signed Rules of
                Engagement is on file.
              </li>
              <li className="flex gap-2">
                <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-accent" />
                The AI proposes, a human approves, a deterministic engine acts. The AI never sends
                traffic to a target.
              </li>
              <li className="flex gap-2">
                <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-accent" />
                Non-destructive by default. Scope is enforced below the AI at an egress proxy.
              </li>
            </ul>
          </CardBody>
        </Card>

        {roles.data && (
          <Card>
            <CardBody>
              <h2 className="text-sm font-semibold text-fg">Role matrix</h2>
              <p className="mt-0.5 text-xs text-fg-muted">
                What each role can do. Permissions are enforced server-side.
              </p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {roles.data.map((r) => (
                  <div key={r.role} className="rounded-[var(--radius-md)] border border-border p-3">
                    <div className="text-sm font-medium text-fg">{r.role}</div>
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {r.permissions.map((p) => (
                        <code
                          key={p}
                          className="rounded-[var(--radius-sm)] bg-bg-subtle px-1.5 py-0.5 font-mono text-xs text-fg-muted"
                        >
                          {p}
                        </code>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </CardBody>
          </Card>
        )}
      </div>
    </div>
  );
}
