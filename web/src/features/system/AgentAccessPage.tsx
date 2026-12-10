import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  CopyField,
  ErrorState,
  InfoTip,
  Panel,
  PanelBody,
  PanelHeader,
  Skeleton,
  Switch,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tooltip,
  Tr,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { EditionBadge, FeatureNote } from "@/features/licensing/EditionBadge";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { AgentAccess } from "@/lib/types_platform";

/** The configuration most clients of the protocol read: one server, reached
 *  over HTTP, signed in with a personal API token the reader puts in. */
function clientConfiguration(address: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        riftscope: {
          type: "http",
          url: address,
          headers: { Authorization: "Bearer <your API token>" },
        },
      },
    },
    null,
    2,
  );
}

/** Admin → Agent access: the switch that lets an agent's client connect, the
 *  address it connects to, the configuration to paste into it, and the tools
 *  it is offered. The switch is an administrator's; it is off until one turns
 *  it on, and the server can hold it off whatever is saved here. */
export function AgentAccessPage() {
  const qc = useQueryClient();
  const access = useQuery({
    queryKey: ["agent-access"],
    queryFn: () => api.get<AgentAccess>("/system/agent-access"),
  });
  const save = useMutation({
    mutationFn: (enabled: boolean) => api.putJson<AgentAccess>("/system/agent-access", { enabled }),
    onSuccess: (saved) => {
      qc.setQueryData(["agent-access"], saved);
      toast(`Agent access turned ${saved.enabled ? "on" : "off"}`, { tone: "success" });
    },
    onError: (e) => toast("Change not saved", { tone: "error", description: (e as ApiError).message }),
  });

  const a = access.data;
  const address = a ? `${window.location.origin}${a.endpoint}` : "";
  // Off can always be saved; on only where the license and the server allow it.
  const canTurnOn = !!a && a.licensed && !a.held_off;
  // Without the edition and with nothing turned on from before, one line is the page.
  const bare = !!a && !a.licensed && !a.enabled;

  return (
    <div>
      <PageHeader
        title="Agent access"
        description={a ? standing(a) : undefined}
        info="An assistant a tester or a developer already works with connects here and reads what its owner may read: projects, targets, findings, scans and their coverage. It can also prepare work: a scan plan, a proposal, a draft of a finding. A person decides on each of those in RiftScope. No tool approves anything, verifies ownership or returns a stored credential."
        actions={<EditionBadge feature="agent_access" />}
      />
      <PageBody className="space-y-4">
        <FeatureNote feature="agent_access">The address refuses every request.</FeatureNote>
        {a?.held_off && (
          <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            {a.held_off}.
          </p>
        )}

        {access.isError ? (
          <Panel>
            <ErrorState message={(access.error as Error).message} onRetry={() => void access.refetch()} />
          </Panel>
        ) : bare ? null : (
          <>
            <Panel>
              <PanelHeader eyebrow="Switch" title="Let agents connect" />
              <PanelBody className="space-y-2.5">
                {!a ? (
                  <div role="status" aria-label="Loading" className="space-y-2.5">
                    <Skeleton className="h-5 w-24" />
                    <Skeleton className="h-4 w-80 max-w-full" />
                  </div>
                ) : (
                  <>
                    <div className="flex items-center gap-2.5">
                      <Switch
                        checked={a.enabled}
                        disabled={save.isPending || (!a.enabled && !canTurnOn)}
                        onCheckedChange={(enabled) => save.mutate(enabled)}
                        aria-label="Agent access"
                      />
                      <span className="text-sm font-medium text-fg">
                        {a.on ? "On" : a.enabled ? "Turned on, not answering" : "Off"}
                      </span>
                      <InfoTip label="About the switch">
                        <p>
                          Off, the address refuses every request. On, a staff member&apos;s personal API token
                          signs a client in; a client viewer&apos;s token is refused.
                        </p>
                        <p>Turning it on or off is written to the audit log, and so is every tool call.</p>
                      </InfoTip>
                    </div>
                    <p className="text-sm text-fg-muted">
                      What a tool returns goes to the model of whoever connects.
                    </p>
                    {a.updated_at && (
                      <p className="text-xs text-fg-subtle">
                        Changed {stamp(a.updated_at)}
                        {a.updated_by_name ? ` by ${a.updated_by_name}` : ""}
                      </p>
                    )}
                  </>
                )}
              </PanelBody>
            </Panel>

            <Panel>
              <PanelHeader
                eyebrow="Connect"
                title="Set up a client"
                info={
                  <>
                    <p>
                      A client signs in with a personal API token and acts as the token&apos;s owner, with that
                      person&apos;s role. A read-only token gets the tools that read and none that propose.
                    </p>
                    <p>Revoking the token, or deactivating its owner, ends the access at once.</p>
                  </>
                }
                actions={
                  <Link to="/account/tokens" className="text-xs font-medium text-accent-text hover:underline">
                    API tokens
                  </Link>
                }
              />
              <PanelBody className="space-y-3.5">
                {!a ? (
                  <div role="status" aria-label="Loading" className="space-y-2.5">
                    <Skeleton className="h-8 w-full" />
                    <Skeleton className="h-32 w-full" />
                  </div>
                ) : (
                  <>
                    <CopyField label="Address" value={address} />
                    <Snippet label="Client configuration" value={clientConfiguration(address)} />
                    <p className="text-xs text-fg-subtle">
                      Each token may make {a.calls_per_minute.toLocaleString("en")} requests a minute.
                    </p>
                  </>
                )}
              </PanelBody>
            </Panel>

            <Panel className="overflow-hidden">
              <PanelHeader
                eyebrow="Tools"
                title="What a client can do"
                info={
                  <>
                    <p>
                      Each tool needs the permission the page it stands for needs, held by the token&apos;s owner,
                      and shows only what that person may see.
                    </p>
                    <p>
                      A tool that proposes ends as something a person decides: a plan waiting for approval, a
                      proposal waiting under AI agents, a draft its owner confirms or discards under Findings.
                    </p>
                  </>
                }
              />
              {!a ? (
                <TableSkeleton rows={4} cols={3} />
              ) : (
                <Table framed={false}>
                  <Thead>
                    <Tr>
                      <Th>Tool</Th>
                      <Th className="w-32">Kind</Th>
                      <Th className="w-44">Needs</Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {a.tools.map((t) => (
                      <Tr key={t.name}>
                        <Td>
                          <span className="text-fg">{t.title}</span>
                          <span className="ml-2 font-mono text-xs text-fg-subtle">{t.name}</span>
                        </Td>
                        <Td>
                          <Badge tone={t.kind === "propose" ? "accent" : "outline"}>
                            {t.kind === "propose" ? "Proposes" : "Reads"}
                          </Badge>
                        </Td>
                        <Td className="font-mono text-xs">{t.permission}</Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
              )}
            </Panel>
          </>
        )}
      </PageBody>
    </div>
  );
}

/** How agent access stands, in the page's one line. */
function standing(a: AgentAccess): string {
  const reads = a.tools.filter((t) => t.kind === "read").length;
  const tools = `${reads} tools read, ${a.tools.length - reads} propose`;
  if (a.on) return `On · ${tools}`;
  if (a.enabled && a.held_off) return `Held off by this server · ${tools}`;
  if (a.enabled) return `Not answering · ${tools}`;
  return a.licensed ? `Off · ${tools}` : "Off";
}

/** A block of several lines to copy whole: a configuration file's contents. */
function Snippet({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <div className="label-mono mb-1">{label}</div>
      <div className="flex items-start gap-1.5">
        <pre className="min-w-0 flex-1 overflow-x-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle px-2.5 py-2 font-mono text-xs leading-5 text-fg">
          {value}
        </pre>
        <Tooltip content={copied ? "Copied" : "Copy"}>
          <Button
            variant="secondary"
            size="icon"
            aria-label={`Copy ${label}`}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(value);
                setCopied(true);
                setTimeout(() => setCopied(false), 1200);
              } catch {
                /* clipboard may be blocked */
              }
            }}
          >
            {copied ? <Check className="text-accent-text" /> : <Copy />}
          </Button>
        </Tooltip>
      </div>
    </div>
  );
}
