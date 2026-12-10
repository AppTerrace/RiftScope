import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Mail, Pencil, Plus, RefreshCw, Send, Trash2, Webhook } from "lucide-react";
import { useState, type FormEvent } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  InfoTip,
  Input,
  inputClass,
  Label,
  Panel,
  PanelHeader,
  Segmented,
  StatusDot,
  Switch,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { EditionBadge, FeatureNote } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type {
  NotificationChannel,
  NotificationChannelFormat,
  NotificationChannelKind,
  NotificationDelivery,
  NotificationDeliveryStatus,
  NotificationMeta,
} from "@/lib/types_platform";

const DELIVERY: Record<NotificationDeliveryStatus, { label: string; dot: "accent" | "pending" | "danger" }> = {
  delivered: { label: "Delivered", dot: "accent" },
  pending: { label: "Retrying", dot: "pending" },
  failed: { label: "Failed", dot: "danger" },
};

/** Each event by name, as a list says it: the meta's labels are sentences
 *  for the picker, and the ids (scan.finished) are the API's. */
const EVENT_NAME: Record<string, string> = {
  "scan.finished": "Scan finished",
  "scan.awaiting_approval": "Plan waiting for approval",
  "finding.reopened": "Finding reopened",
  "risk_acceptance.expiring": "Risk acceptance ending",
  "risk_acceptance.expired": "Risk acceptance ended",
  "cve_feed.matched": "CVE feed matched",
  "assets.appeared": "Something new appeared",
  test: "Test message",
};

/** A chat tool's format: its message is laid out for it, and it is not signed. */
const CHAT_FORMAT: Partial<Record<NotificationChannelFormat, string>> = { slack: "Slack", teams: "Teams" };

function eventName(id: string, meta?: NotificationMeta): string {
  return EVENT_NAME[id] ?? meta?.events.find((e) => e.id === id)?.label ?? id;
}

function webhookHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

export function NotificationsPage() {
  const qc = useQueryClient();
  // Without the edition, channels can still be read and deleted; nothing is sent.
  const licensed = useEntitlements().has("notifications");
  const [editing, setEditing] = useState<NotificationChannel | "new" | null>(null);
  const [deleting, setDeleting] = useState<NotificationChannel | null>(null);

  const meta = useQuery({ queryKey: ["notification-meta"], queryFn: () => api.get<NotificationMeta>("/notifications/meta") });
  const channels = useQuery({
    queryKey: ["notification-channels"],
    queryFn: () => api.get<NotificationChannel[]>("/notifications/channels"),
  });
  const deliveries = useQuery({
    queryKey: ["notification-deliveries"],
    queryFn: () => api.get<NotificationDelivery[]>("/notifications/deliveries?limit=50"),
    // Follow retries while any delivery is still pending.
    refetchInterval: (q) => ((q.state.data ?? []).some((d) => d.status === "pending") ? 5000 : false),
  });

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["notification-channels"] });
    void qc.invalidateQueries({ queryKey: ["notification-deliveries"] });
  };

  const toggle = useMutation({
    mutationFn: (v: { channel: NotificationChannel; enabled: boolean }) =>
      api.patch<NotificationChannel>(`/notifications/channels/${v.channel.id}`, { enabled: v.enabled }),
    onSuccess: (c) => {
      refresh();
      toast(`${c.name} ${c.enabled ? "enabled" : "disabled"}`, { tone: "success" });
    },
    onError: (e) => toast("Change not saved", { tone: "error", description: (e as ApiError).message }),
  });
  const test = useMutation({
    mutationFn: (c: NotificationChannel) => api.post<NotificationDelivery>(`/notifications/channels/${c.id}/test`),
    onSuccess: (d, c) => {
      refresh();
      if (d.status === "delivered") {
        toast(`Test message sent to ${c.name}`, { tone: "success" });
      } else {
        toast(`Test message to ${c.name} failed`, { tone: "error", description: d.last_error });
      }
    },
    onError: (e) => toast("Test not sent", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: (c: NotificationChannel) => api.del(`/notifications/channels/${c.id}`),
    onSuccess: (_, c) => {
      refresh();
      setDeleting(null);
      toast(`${c.name} deleted`, { tone: "success" });
    },
    onError: (e) => toast("Not deleted", { tone: "error", description: (e as ApiError).message }),
  });

  const eventLabel = (id: string) => meta.data?.events.find((e) => e.id === id)?.label ?? id;
  const rows = channels.data ?? [];
  const log = deliveries.data ?? [];
  const cannot = rows.filter((c) => c.enabled && !c.configured).length;

  return (
    <div>
      <PageHeader
        title="Notifications"
        description={
          channels.data
            ? [`${rows.length} ${rows.length === 1 ? "channel" : "channels"}`, cannot ? `${cannot} can't send` : ""]
                .filter(Boolean)
                .join(" · ")
            : undefined
        }
        info="Tell people when a scan finishes or waits for approval, when a fixed finding comes back, and when a risk acceptance is about to run out. Messages carry ids, titles, counts and links — never evidence or credentials."
        actions={
          <>
            <EditionBadge feature="notifications" />
            {licensed && (
              <Button variant="primary" onClick={() => setEditing("new")}>
                <Plus />
                Add channel
              </Button>
            )}
          </>
        }
      />
      <PageBody className="space-y-4">
        <FeatureNote feature="notifications">Channels are kept; nothing is sent.</FeatureNote>
        {meta.data && !meta.data.smtp_configured && rows.some((c) => c.kind === "email") && (
          <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            Email can&apos;t send: this server has no mail settings. Set{" "}
            <code className="font-mono text-xs">RS_SMTP_HOST</code> (and the other{" "}
            <code className="font-mono text-xs">RS_SMTP_*</code> settings) and restart the API.
          </p>
        )}

        {/* Without the feature and with nothing kept from before, the line above is the page. */}
        {(licensed || channels.isPending || rows.length > 0) && (
          <>
            <Panel className="overflow-hidden">
              <PanelHeader
                eyebrow="Channels"
                title="Where notifications go"
                info="A webhook — your own endpoint, or a chat tool's incoming webhook — or an email list. Each channel receives the events you choose for it."
              />
              {channels.isPending ? (
                <TableSkeleton rows={2} cols={5} />
              ) : channels.isError ? (
                <ErrorState message={(channels.error as Error).message} onRetry={() => void channels.refetch()} />
              ) : rows.length === 0 ? (
                <EmptyState
                  icon={Bell}
                  title="No notification channels"
                  description="Add a webhook or an email list, and choose which events it receives."
                  action={
                    licensed ? (
                      <Button size="sm" onClick={() => setEditing("new")}>
                        <Plus /> Add channel
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <Table framed={false}>
                  <Thead>
                    <Tr>
                      <Th>Channel</Th>
                      <Th>Sends to</Th>
                      <Th>Events</Th>
                      <Th className="w-40">Sending</Th>
                      <Th className="w-56">
                        <span className="sr-only">Actions</span>
                      </Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {rows.map((c) => (
                      <Tr key={c.id} className={cn("align-top", !c.enabled && "[&>td]:text-fg-subtle")}>
                        <Td>
                          <div className="flex items-center gap-2">
                            {c.kind === "webhook" ? (
                              <Webhook className="size-3.5 text-fg-subtle" aria-hidden />
                            ) : (
                              <Mail className="size-3.5 text-fg-subtle" aria-hidden />
                            )}
                            <span className="font-medium text-fg">{c.name}</span>
                          </div>
                          <div className="mt-1 flex flex-wrap gap-1">
                            <Badge tone="outline" mono>
                              {c.kind}
                            </Badge>
                            {/* A chat tool checks no signature: its format is said in its place. */}
                            {c.kind === "webhook" && (
                              <Badge tone="outline" mono>
                                {CHAT_FORMAT[c.format]?.toLowerCase() ?? (c.has_secret ? "signed" : "unsigned")}
                              </Badge>
                            )}
                          </div>
                        </Td>
                        <Td className="font-mono text-xs break-all">
                          {c.kind === "webhook" ? (
                            <span title={c.url}>{webhookHost(c.url)}</span>
                          ) : (
                            c.recipients.join(", ")
                          )}
                        </Td>
                        <Td>
                          <ul className="space-y-0.5">
                            {c.events.map((e) => (
                              <li key={e} className="text-xs" title={eventLabel(e)}>
                                {eventName(e, meta.data)}
                              </li>
                            ))}
                          </ul>
                        </Td>
                        <Td>
                          {/* The switch pauses a channel; what it says beside it is whether it sends. */}
                          <div className="flex items-center gap-2">
                            <Switch
                              checked={c.enabled}
                              disabled={!licensed || (toggle.isPending && toggle.variables?.channel.id === c.id)}
                              onCheckedChange={(enabled) => toggle.mutate({ channel: c, enabled })}
                              aria-label={`Send to ${c.name}`}
                            />
                            {!c.enabled ? (
                              <span className="text-xs text-fg-subtle">Paused</span>
                            ) : !c.configured ? (
                              <StatusDot tone="danger" label="Can't send" />
                            ) : !licensed ? (
                              <span className="text-xs text-fg-subtle">Not sending</span>
                            ) : (
                              <span className="text-xs text-fg-muted">On</span>
                            )}
                          </div>
                        </Td>
                        <Td>
                          <div className="flex justify-end gap-1.5">
                            <Button
                              size="sm"
                              loading={test.isPending && test.variables?.id === c.id}
                              disabled={!licensed}
                              onClick={() => test.mutate(c)}
                              aria-label={`Send a test message to ${c.name}`}
                            >
                              <Send />
                              Test
                            </Button>
                            <Button size="sm" disabled={!licensed} onClick={() => setEditing(c)} aria-label={`Edit ${c.name}`}>
                              <Pencil />
                              Edit
                            </Button>
                            <Button size="icon-sm" variant="danger" onClick={() => setDeleting(c)} aria-label={`Delete ${c.name}`}>
                              <Trash2 />
                            </Button>
                          </div>
                        </Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
              )}
            </Panel>

            <Panel className="overflow-hidden">
              <PanelHeader
                eyebrow="Log"
                title="Recent deliveries"
                info="A failed attempt is retried up to five times, with longer pauses in between."
                actions={
                  <Button size="sm" variant="ghost" onClick={() => void deliveries.refetch()} loading={deliveries.isFetching}>
                    <RefreshCw />
                    Refresh
                  </Button>
                }
              />
              {deliveries.isPending ? (
                <TableSkeleton rows={3} cols={5} />
              ) : deliveries.isError ? (
                <ErrorState message={(deliveries.error as Error).message} onRetry={() => void deliveries.refetch()} />
              ) : log.length === 0 ? (
                <EmptyState
                  icon={Send}
                  title="Nothing sent yet"
                  description="Each notification appears here with its outcome."
                  className="py-10"
                />
              ) : (
                <Table framed={false}>
                  <Thead>
                    <Tr>
                      <Th className="w-32">When</Th>
                      <Th>Channel</Th>
                      <Th>Event</Th>
                      <Th>Status</Th>
                      <Th className="w-24">Attempts</Th>
                      <Th>Last error</Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {log.map((d) => (
                      <Tr key={d.id} className="align-top">
                        <Td>
                          <time dateTime={d.created_at} title={absoluteTime(d.created_at)} className="font-mono text-xs tabular-nums">
                            {stamp(d.created_at)}
                          </time>
                        </Td>
                        <Td className="text-sm text-fg">{d.channel_name}</Td>
                        <Td className="text-xs" title={d.event}>
                          {eventName(d.event, meta.data)}
                        </Td>
                        <Td>
                          <StatusDot tone={DELIVERY[d.status].dot} label={DELIVERY[d.status].label} />
                          {d.status === "pending" && d.next_attempt_at && (
                            <div className="font-mono text-2xs text-fg-subtle">next try {stamp(d.next_attempt_at)}</div>
                          )}
                        </Td>
                        <Td className="font-mono text-xs tabular-nums">
                          {d.attempts} / {d.max_attempts}
                        </Td>
                        <Td className="font-mono text-xs break-words text-fg-muted">{d.last_error || "—"}</Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
              )}
            </Panel>
          </>
        )}
      </PageBody>

      {editing && meta.data && (
        <ChannelDialog
          key={editing === "new" ? "new" : editing.id}
          channel={editing === "new" ? null : editing}
          meta={meta.data}
          onClose={() => setEditing(null)}
          onSaved={refresh}
        />
      )}

      <Dialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)}>
        {deleting && (
          <DialogContent
            title={`Delete “${deleting.name}”?`}
            description="It stops receiving notifications and its delivery log is removed. To pause it instead, switch it off."
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button size="sm" variant="danger" loading={remove.isPending} onClick={() => remove.mutate(deleting)}>
                  Delete channel
                </Button>
              </>
            }
          >
            <p className="font-mono text-xs text-fg-muted">
              {deleting.kind === "webhook" ? webhookHost(deleting.url) : deleting.recipients.join(", ")}
            </p>
          </DialogContent>
        )}
      </Dialog>
    </div>
  );
}

/* ── Add / edit a channel ─────────────────────────────────────────────── */

/** The formats, should the server's list not say (an API older than the page). */
const FORMATS: NotificationMeta["formats"] = [
  { id: "plain", label: "Plain JSON" },
  { id: "slack", label: "Slack" },
  { id: "teams", label: "Microsoft Teams" },
];

function ChannelDialog({
  channel,
  meta,
  onClose,
  onSaved,
}: {
  channel: NotificationChannel | null;
  meta: NotificationMeta;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(channel?.name ?? "");
  const [kind, setKind] = useState<NotificationChannelKind>(channel?.kind ?? "webhook");
  const [format, setFormat] = useState<NotificationChannelFormat>(channel?.format ?? "plain");
  const [url, setUrl] = useState(channel?.url ?? "");
  const [secret, setSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [recipients, setRecipients] = useState((channel?.recipients ?? []).join("\n"));
  const [events, setEvents] = useState<string[]>(channel?.events ?? meta.events.map((e) => e.id));

  const recipientList = recipients
    .split(/[\n,;]+/)
    .map((r) => r.trim())
    .filter(Boolean);

  // Slack and Teams check no signature, so such a channel has no secret.
  const chat = kind === "webhook" && format !== "plain";
  const formats = meta.formats?.length ? meta.formats : FORMATS;

  const save = useMutation({
    mutationFn: () => {
      if (!channel) {
        return api.post<NotificationChannel>("/notifications/channels", {
          name,
          kind,
          ...(kind === "webhook" ? { format } : {}),
          url: kind === "webhook" ? url : "",
          recipients: kind === "email" ? recipientList : [],
          secret: kind === "webhook" && !chat && secret ? secret : null,
          events,
        });
      }
      const body: Record<string, unknown> = { name, events };
      if (channel.kind === "webhook") {
        body.url = url;
        if (format !== channel.format) body.format = format;
        if (chat) {
          // The secret a plain channel had goes with the change of format.
          if (channel.has_secret) body.secret = "";
        }
        // Blank keeps the stored secret; only an explicit choice removes it.
        else if (secret) body.secret = secret;
        else if (clearSecret) body.secret = "";
      } else {
        body.recipients = recipientList;
      }
      return api.patch<NotificationChannel>(`/notifications/channels/${channel.id}`, body);
    },
    onSuccess: (c) => {
      onSaved();
      onClose();
      toast(channel ? `${c.name} saved` : `${c.name} added`, {
        tone: "success",
        description: channel ? undefined : "Send a test message to check it arrives.",
      });
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (events.length === 0) return;
    save.mutate();
  }

  const toggleEvent = (id: string, on: boolean) =>
    setEvents((prev) => (on ? [...prev.filter((e) => e !== id), id] : prev.filter((e) => e !== id)));

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        className="max-w-[520px]"
        title={channel ? `Edit ${channel.name}` : "Add notification channel"}
        description={
          kind === "webhook"
            ? "RiftScope POSTs a JSON document to the URL."
            : "Plain-text email through the server's SMTP relay."
        }
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button type="submit" form="channel-form" size="sm" variant="primary" loading={save.isPending}>
              {channel ? "Save" : "Add channel"}
            </Button>
          </>
        }
      >
        <form id="channel-form" className="space-y-4" onSubmit={onSubmit}>
          {!channel && (
            <Segmented<NotificationChannelKind>
              label="Channel type"
              value={kind}
              onChange={setKind}
              options={[
                { value: "webhook", label: "Webhook" },
                { value: "email", label: "Email" },
              ]}
            />
          )}
          <Field id="channel-name" label="Name">
            <Input id="channel-name" required maxLength={120} placeholder="Ops chat" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>

          {kind === "webhook" ? (
            <>
              <Field
                id="channel-url"
                label="Webhook URL"
                hint={
                  meta.allow_http && meta.allow_private
                    ? "This server allows http and internal addresses."
                    : `Must be ${meta.allow_http ? "http or https" : "https"}${meta.allow_private ? "" : " and resolve to a public address"}. Redirects are not followed.`
                }
              >
                <Input
                  id="channel-url"
                  type="url"
                  required
                  spellCheck={false}
                  placeholder="https://hooks.example.com/services/…"
                  aria-describedby="channel-url-hint"
                  className="font-mono text-xs"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                />
              </Field>
              <div className="space-y-1.5">
                <div className="flex items-center gap-1">
                  <Label>Format</Label>
                  <InfoTip label="About formats">
                    Plain JSON is RiftScope&apos;s own document, for an endpoint of yours, signed when the channel has a
                    secret. Slack and Microsoft Teams get the message laid out for their incoming webhooks, with links to
                    the findings and to the scan. Those services check no signature, so such a channel has no signing
                    secret.
                  </InfoTip>
                </div>
                <Segmented<NotificationChannelFormat>
                  label="Format"
                  value={format}
                  onChange={setFormat}
                  options={formats.map((f) => ({ value: f.id, label: f.label }))}
                />
                {chat && (
                  <p className="text-xs text-fg-muted">
                    {channel?.has_secret ? "Not signed: the signing secret is removed." : "Not signed."}
                  </p>
                )}
              </div>
              {!chat && (
                <Field
                  id="channel-secret"
                  label="Signing secret"
                  aside={<span className="text-xs text-fg-subtle">Optional</span>}
                  tip={
                    <>
                      With a signing secret, each request carries{" "}
                      <code className="font-mono text-xs">X-RiftScope-Signature: sha256=&lt;HMAC of the body&gt;</code>.
                    </>
                  }
                  hint={
                    channel?.has_secret
                      ? "A secret is set. It is never shown; leave blank to keep it, or type a new one."
                      : "Stored encrypted and never shown again."
                  }
                >
                  <Input
                    id="channel-secret"
                    type="password"
                    autoComplete="new-password"
                    maxLength={200}
                    aria-describedby="channel-secret-hint"
                    placeholder={channel?.has_secret ? "••••••••" : ""}
                    value={secret}
                    disabled={clearSecret}
                    onChange={(e) => setSecret(e.target.value)}
                  />
                </Field>
              )}
              {!chat && channel?.has_secret && (
                <div className="flex items-center gap-2.5">
                  <Checkbox id="channel-clear-secret" checked={clearSecret} onCheckedChange={(v) => setClearSecret(v === true)} />
                  <Label htmlFor="channel-clear-secret" className="text-sm text-fg">
                    Remove the signing secret
                  </Label>
                </div>
              )}
            </>
          ) : (
            <>
              <Field id="channel-recipients" label="Recipients" hint="One address per line (up to 20).">
                <textarea
                  id="channel-recipients"
                  required
                  rows={3}
                  spellCheck={false}
                  aria-describedby="channel-recipients-hint"
                  placeholder={"lead@example.com\nsecurity@example.com"}
                  className={cn(inputClass, "h-auto resize-y py-2 font-mono text-xs leading-5")}
                  value={recipients}
                  onChange={(e) => setRecipients(e.target.value)}
                />
              </Field>
              {!meta.smtp_configured && (
                <p className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
                  Email is not configured on this server (RS_SMTP_HOST). You can save the channel, but nothing will be
                  delivered until it is.
                </p>
              )}
            </>
          )}

          <fieldset>
            <legend className="mb-1.5 text-xs font-medium text-fg-muted">Events</legend>
            <div className="space-y-2">
              {meta.events.map((e) => (
                <div key={e.id} className="flex items-start gap-2.5">
                  <Checkbox
                    id={`event-${e.id}`}
                    checked={events.includes(e.id)}
                    onCheckedChange={(v) => toggleEvent(e.id, v === true)}
                    className="mt-0.5"
                  />
                  <Label htmlFor={`event-${e.id}`} className="text-sm leading-5 font-normal text-fg">
                    {e.label}
                    <span className="ml-1.5 font-mono text-2xs text-fg-subtle">{e.id}</span>
                  </Label>
                </div>
              ))}
            </div>
            {events.length === 0 && <p className="mt-1.5 text-xs text-danger">Choose at least one event.</p>}
          </fieldset>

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
