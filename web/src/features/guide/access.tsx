import { Check, Minus } from "lucide-react";

import { Badge, Panel, PanelHeader, Table, Tbody, Td, Th, Thead, Tr } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { Role, RoleInfo } from "@/lib/types";

function groupPermissions(perms: string[]): [string, string[]][] {
  const map = new Map<string, string[]>();
  for (const p of perms) {
    const [resource, verb] = p.split(":") as [string, string];
    map.set(resource, [...(map.get(resource) ?? []), verb]);
  }
  return [...map.entries()];
}

/** The signed-in person's own permissions, grouped by resource. */
export function YourAccess({ role, permissions, className }: { role: Role; permissions: string[]; className?: string }) {
  return (
    <Panel className={className}>
      <PanelHeader eyebrow="You" title="Your access" actions={<Badge tone="inverse" mono>{role}</Badge>} />
      <dl className="divide-y divide-border">
        {groupPermissions(permissions).map(([resource, verbs]) => (
          <div key={resource} className="flex items-center justify-between gap-3 px-3.5 py-2">
            <dt className="text-sm text-fg capitalize">{resource}</dt>
            <dd className="flex flex-wrap justify-end gap-1">
              {verbs.map((v) => (
                <Badge key={v} mono>
                  {v}
                </Badge>
              ))}
            </dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

const ROLE_ORDER: Role[] = ["Admin", "Lead", "Tester", "Developer", "ClientViewer"];
const ROLE_LABEL: Record<Role, string> = {
  Admin: "Admin",
  Lead: "Lead",
  Tester: "Tester",
  Developer: "Developer",
  ClientViewer: "Client viewer",
};

/** Every role against every permission; the viewer's own column is marked. */
export function RoleMatrix({ roles, current, className }: { roles: RoleInfo[]; current: Role; className?: string }) {
  const all = [...new Set(roles.flatMap((r) => r.permissions))].sort();
  const byRole = new Map(roles.map((r) => [r.role, new Set(r.permissions)]));
  return (
    <Panel className={className}>
      <PanelHeader eyebrow="RBAC" title="Role matrix" actions={<span className="text-xs text-fg-subtle">Enforced server-side</span>} />
      <Table
        framed={false}
        className="@max-lg:[&_td]:px-1.5 @max-lg:[&_th]:h-auto @max-lg:[&_th]:px-1.5 @max-lg:[&_th]:py-1.5 @max-lg:[&_th]:whitespace-normal"
      >
        <Thead>
          <Tr>
            <Th className="w-[34%]">Permission</Th>
            {ROLE_ORDER.map((r) => (
              <Th key={r} className={cn("text-center", r === current && "text-fg")}>
                {r === current ? (
                  <span className="border-b border-accent-line pb-px">{ROLE_LABEL[r]}</span>
                ) : (
                  ROLE_LABEL[r]
                )}
              </Th>
            ))}
          </Tr>
        </Thead>
        <Tbody>
          {all.map((p, i) => {
            const [resource, verb] = p.split(":") as [string, string];
            const first = i === 0 || all[i - 1]!.split(":")[0] !== resource;
            return (
              <Tr key={p} className={cn(first && "border-t border-t-border-strong/30")}>
                <Td className="h-8">
                  <span className="block text-sm text-fg capitalize @lg:inline-block @lg:w-32">
                    {first ? resource : <span className="sr-only">{resource}</span>}
                  </span>
                  <span className="font-mono text-xs text-fg-muted">{verb}</span>
                </Td>
                {ROLE_ORDER.map((r) => {
                  const has = byRole.get(r)?.has(p);
                  return (
                    <Td key={r} className={cn("h-8 text-center", r === current && "bg-accent-weak/60")}>
                      {has ? (
                        <Check className="mx-auto size-3.5 text-fg" aria-label="Allowed" />
                      ) : (
                        <Minus className="mx-auto size-3.5 text-border-strong" aria-label="Not allowed" />
                      )}
                    </Td>
                  );
                })}
              </Tr>
            );
          })}
        </Tbody>
      </Table>
    </Panel>
  );
}
