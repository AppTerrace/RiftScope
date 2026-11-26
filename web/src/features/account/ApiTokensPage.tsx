import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, KeyRound, Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";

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
  Label,
  Panel,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  StatusDot,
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
import { EditionBadge, FeatureNote } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { ApiToken, ApiTokenCreated, ApiTokenStatus } from "@/lib/types_platform";

const EXPIRY_OPTIONS = [
  { days: "30", label: "30 days" },
  { days: "90", label: "90 days" },
  { days: "180", label: "180 days" },
  { days: "365", label: "1 year (the maximum)" },
];

const STATUS: Record<ApiTokenStatus, { label: string; dot: "accent" | "pending" | "danger" }> = {
  active: { label: "Active", dot: "accent" },
  expired: { label: "Expired", dot: "pending" },
  revoked: { label: "Revoked", dot: "danger" },
};

export function ApiTokensPage() {
  const { can, user } = useAuth();
  const isAdmin = can("users:manage");
  // Opened from Admin › Users for one person: their tokens only.
  const [params] = useSearchParams();
  const only = isAdmin ? params.get("user") : null;
  const [confirm, setConfirm] = useState<ApiToken | null>(null);
  const qc = useQueryClient();

  const mine = useQuery({ queryKey: ["api-tokens"], queryFn: () => api.get<ApiToken[]>("/tokens") });
  const everyone = useQuery({
    queryKey: ["api-tokens", "all"],
    queryFn: () => api.get<ApiToken[]>("/tokens/all"),
    enabled: isAdmin,
  });

  const revoke = useMutation({
    mutationFn: (t: ApiToken) => api.del<ApiToken>(`/tokens/${t.id}`),
    onSuccess: (t) => {
      qc.invalidateQueries({ queryKey: ["api-tokens"] });
      toast(`Token “${t.name}” revoked`, { tone: "success", description: "It stopped working immediately." });
    },
    onError: (e) => toast("Token not revoked", { tone: "error", description: (e as ApiError).message }),
  });

  const others = (everyone.data ?? []).filter((t) => t.user_id !== user?.id && (!only || t.user_id === only));
  const ownerName = only ? (others[0]?.user_name || others[0]?.user_email) : undefined;
  const active = (mine.data ?? []).filter((t) => t.status === "active").length;
  // Without the feature and with no token from before, the one-line note is the page.
  const licensed = useEntitlements().has("api_tokens");
  const showPanels = licensed || mine.isPending || (mine.data?.length ?? 0) > 0 || others.length > 0;

  return (
    <div>
      <PageHeader
        title="API tokens"
        description={mine.data ? `${active} active ${active === 1 ? "token" : "tokens"} of yours` : undefined}
        info="Personal tokens for CI and scripts. A token acts as you, with your role's permissions — it can plan scans and read results, but approvals and grants always need a signed-in person."
        actions={<CreateTokenDialog />}
      />
      <PageBody className="space-y-4">
        <FeatureNote feature="api_tokens">Tokens already created keep working.</FeatureNote>
        {showPanels && (
          <>
            <Panel className="overflow-hidden">
              <PanelHeader eyebrow="Yours" title="Your tokens" />
              {mine.isPending ? (
                <TableSkeleton rows={2} cols={5} />
              ) : mine.isError ? (
                <ErrorState message={(mine.error as Error).message} onRetry={() => void mine.refetch()} />
              ) : mine.data.length === 0 ? (
                <EmptyState
                  icon={KeyRound}
                  title="No API tokens yet"
                  description={
                    <>
                      Create one, then send it as <code className="font-mono text-xs">Authorization: Bearer rs_…</code>{" "}
                      from your pipeline.
                    </>
                  }
                />
              ) : (
                <TokenTable tokens={mine.data} onRevoke={setConfirm} busyId={revoke.isPending ? revoke.variables?.id : undefined} />
              )}
            </Panel>

            {isAdmin && (
              <Panel className="overflow-hidden">
                <PanelHeader
                  eyebrow="Admin"
                  title={only ? `Tokens of ${ownerName ?? "this person"}` : "Other users' tokens"}
                  actions={
                    only ? (
                      <Link to="/account/tokens" className="text-xs font-medium text-accent-text hover:underline">
                        Everyone&apos;s tokens
                      </Link>
                    ) : (
                      <Link to="/admin/users" className="text-xs text-fg-muted hover:text-fg hover:underline">
                        Users
                      </Link>
                    )
                  }
                />
                {everyone.isPending ? (
                  <TableSkeleton rows={2} cols={6} />
                ) : everyone.isError ? (
                  <ErrorState message={(everyone.error as Error).message} onRetry={() => void everyone.refetch()} />
                ) : others.length === 0 ? (
                  <EmptyState
                    icon={KeyRound}
                    title={only ? "No tokens" : "Nobody else has a token"}
                    className="py-8"
                  />
                ) : (
                  <TokenTable
                    tokens={others}
                    showOwner
                    onRevoke={setConfirm}
                    busyId={revoke.isPending ? revoke.variables?.id : undefined}
                  />
                )}
              </Panel>
            )}
          </>
        )}
      </PageBody>

      <Dialog open={!!confirm} onOpenChange={(o) => !o && setConfirm(null)}>
        {confirm && (
          <DialogContent
            title={`Revoke “${confirm.name}”?`}
            description="Anything still using this token is refused from now on. This cannot be undone — create a new token instead."
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button
                  size="sm"
                  variant="danger"
                  onClick={() => {
                    revoke.mutate(confirm);
                    setConfirm(null);
                  }}
                >
                  Revoke token
                </Button>
              </>
            }
          >
            <p className="font-mono text-xs text-fg-muted">
              {confirm.prefix}… · {confirm.user_email}
            </p>
          </DialogContent>
        )}
      </Dialog>
    </div>
  );
}

function TokenTable({
  tokens,
  showOwner,
  onRevoke,
  busyId,
}: {
  tokens: ApiToken[];
  showOwner?: boolean;
  onRevoke: (t: ApiToken) => void;
  busyId?: string;
}) {
  return (
    <Table framed={false}>
      <Thead>
        <Tr>
          <Th>Token</Th>
          {showOwner && <Th>Owner</Th>}
          <Th>Access</Th>
          <Th>Status</Th>
          <Th>Expires</Th>
          <Th>Last used</Th>
          <Th className="w-24">
            <span className="sr-only">Actions</span>
          </Th>
        </Tr>
      </Thead>
      <Tbody>
        {tokens.map((t) => (
          <Tr key={t.id} className={t.status === "active" ? undefined : "[&>td]:text-fg-subtle"}>
            <Td>
              <div className="font-medium text-fg">{t.name}</div>
              <div className="font-mono text-xs text-fg-subtle">{t.prefix}…</div>
            </Td>
            {showOwner && (
              <Td>
                <div className="text-sm text-fg">{t.user_name || t.user_email.split("@")[0]}</div>
                <div className="font-mono text-xs text-fg-subtle">{t.user_email}</div>
              </Td>
            )}
            <Td>
              <Badge tone="outline" mono>
                {t.read_only ? "read-only" : "read + write"}
              </Badge>
            </Td>
            <Td>
              <StatusDot tone={STATUS[t.status].dot} label={STATUS[t.status].label} />
            </Td>
            <Td>
              <time dateTime={t.expires_at} title={absoluteTime(t.expires_at)} className="font-mono text-xs tabular-nums">
                {stamp(t.expires_at)}
              </time>
            </Td>
            <Td>
              <time
                dateTime={t.last_used_at ?? undefined}
                title={t.last_used_at ? absoluteTime(t.last_used_at) : "Never used"}
                className="font-mono text-xs tabular-nums"
              >
                {stamp(t.last_used_at)}
              </time>
            </Td>
            <Td className="text-right">
              {t.status === "active" && (
                <Button size="sm" variant="danger" loading={busyId === t.id} onClick={() => onRevoke(t)}>
                  Revoke
                </Button>
              )}
            </Td>
          </Tr>
        ))}
      </Tbody>
    </Table>
  );
}

/* ── Create: the token is shown once, then never again ───────────────── */

function CreateTokenDialog() {
  const qc = useQueryClient();
  const licensed = useEntitlements().has("api_tokens");
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [days, setDays] = useState("90");
  const [readOnly, setReadOnly] = useState(false);
  const [created, setCreated] = useState<ApiTokenCreated | null>(null);
  const [copied, setCopied] = useState(false);

  const create = useMutation({
    mutationFn: () =>
      api.post<ApiTokenCreated>("/tokens", { name, expires_in_days: Number(days), read_only: readOnly }),
    onSuccess: (t) => {
      qc.invalidateQueries({ queryKey: ["api-tokens"] });
      setCreated(t);
    },
  });

  function reset() {
    setName("");
    setDays("90");
    setReadOnly(false);
    setCreated(null);
    setCopied(false);
    create.reset();
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (name.trim()) create.mutate();
  }

  async function copy() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.token);
      setCopied(true);
      toast("Token copied to the clipboard", { tone: "success" });
    } catch {
      toast("Could not copy", { tone: "error", description: "Select the token and copy it by hand." });
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) reset();
      }}
    >
      <EditionBadge feature="api_tokens" />
      {licensed && (
        <Button variant="primary" onClick={() => setOpen(true)}>
          <Plus />
          Create token
        </Button>
      )}
      {created ? (
        <DialogContent
          title="Copy your token now"
          description="This is the only time it is shown. RiftScope keeps a hash of it, not the token — if you lose it, revoke it and create another."
          footer={
            <DialogClose asChild>
              <Button size="sm" variant={copied ? "primary" : "secondary"}>
                {copied ? "Done" : "I have copied it"}
              </Button>
            </DialogClose>
          }
        >
          <div className="space-y-3">
            <div className="flex items-stretch gap-2">
              <code
                data-testid="new-token"
                className="min-w-0 flex-1 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-2.5 py-2 font-mono text-xs break-all text-fg select-all"
              >
                {created.token}
              </code>
              <Button onClick={() => void copy()} aria-label="Copy token">
                {copied ? <Check /> : <Copy />}
                {copied ? "Copied" : "Copy"}
              </Button>
            </div>
            <p className="text-xs text-fg-muted">
              “{created.name}” · {created.read_only ? "read-only" : "read + write"} · expires{" "}
              {new Date(created.expires_at).toLocaleDateString(undefined, { dateStyle: "medium" })}
            </p>
            <pre className="overflow-x-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 font-mono text-2xs text-fg-muted">
              {`curl -H "Authorization: Bearer $RIFTSCOPE_TOKEN" \\\n  ${window.location.origin}/api/projects`}
            </pre>
          </div>
        </DialogContent>
      ) : (
        <DialogContent
          title="Create API token"
          description="The token acts as you. It cannot approve scans or letters, accept risk, grant destructive testing, manage users or create tokens."
          footer={
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button type="submit" form="create-token" size="sm" variant="primary" loading={create.isPending}>
                Create token
              </Button>
            </>
          }
        >
          <form id="create-token" className="space-y-4" onSubmit={onSubmit}>
            <Field id="token-name" label="Name" hint="Where it will be used, e.g. “GitLab pipeline”.">
              <Input
                id="token-name"
                required
                maxLength={120}
                placeholder="CI pipeline"
                aria-describedby="token-name-hint"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <Field id="token-expiry" label="Expires after">
              <Select value={days} onValueChange={setDays}>
                <SelectTrigger id="token-expiry">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {EXPIRY_OPTIONS.map((o) => (
                    <SelectItem key={o.days} value={o.days}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <div className="flex items-center gap-2.5">
              <Checkbox id="token-read-only" checked={readOnly} onCheckedChange={(v) => setReadOnly(v === true)} />
              <span className="inline-flex items-center gap-1.5">
                <Label htmlFor="token-read-only" className="text-sm text-fg">
                  Read-only
                </Label>
                <InfoTip label="About Read-only">
                  Can only make GET requests: read results, never plan a scan or change anything.
                </InfoTip>
              </span>
            </div>
            {create.isError && (
              <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                {(create.error as ApiError).message}
              </p>
            )}
          </form>
        </DialogContent>
      )}
    </Dialog>
  );
}
