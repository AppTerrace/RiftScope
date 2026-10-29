import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Radar, RotateCcw, ShieldAlert, Trash2, Upload } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  ErrorState,
  Field,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  Switch,
  TableSkeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { toast } from "@/lib/toast";
import type { HeaderRule, HeaderRules, WordlistCategory, Wordlists } from "@/lib/types_ext";

interface NucleiStatus {
  binary: boolean;
  templates: boolean;
  available: boolean;
  source: string | null;
  count: number;
  uploaded: { filename: string; uploaded_at: string; count: number } | null;
}

const PLACEHOLDER: Record<string, string> = {
  dir: "/private/",
  sensitive_file: "/config.bak",
  redirect_param: "returnUrl",
  reflection_param: "comment",
};

/** Admin-only page to configure what every scan does: the external engine
 *  templates, the editable security-header rules, and the probe lists. Changes
 *  apply to the next scan. */
export function ScanConfigurationPage() {
  const { can } = useAuth();
  const canManage = can("system:manage");
  const query = useQuery({
    queryKey: ["scan-wordlists"],
    queryFn: () => api.get<Wordlists>("/system/scan-wordlists"),
  });

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Scan configuration"
        description="What every scan does: the external engine templates, the security-header rules (editable like Nuclei templates — tune a severity, CWE or CVSS, disable a check, or add your own), and the directory/file/parameter probe lists. Changes apply to the next scan."
      />
      <PageBody className="space-y-3">
        <NucleiTemplatesPanel canManage={canManage} />
        <SecurityHeaderRulesPanel canManage={canManage} />
        {query.isPending ? (
          <TableSkeleton rows={4} cols={3} />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          query.data.categories.map((cat) => (
            <CategoryPanel key={cat.category} cat={cat} canManage={canManage} />
          ))
        )}
      </PageBody>
    </div>
  );
}

const SOURCE_LABEL: Record<string, string> = {
  uploaded: "Uploaded",
  mounted: "Mounted directory",
  bundle: "Content bundle",
};

/** Upload the Nuclei template library so the CVE engine can run — the easy
 *  alternative to a signed bundle or a mounted directory. */
function NucleiTemplatesPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const status = useQuery({
    queryKey: ["scan-engines"],
    queryFn: () => api.get<{ nuclei: NucleiStatus }>("/system/scan-engines"),
  });
  const n = status.data?.nuclei;

  const upload = useMutation({
    mutationFn: (file: File) => api.postFile<NucleiStatus>("/system/nuclei-templates", file),
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: ["scan-engines"] });
      toast(`Templates uploaded — ${s.count} template${s.count === 1 ? "" : "s"}`, { tone: "success" });
    },
    onError: (e) => toast("Upload failed", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: () => api.del("/system/nuclei-templates"),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan-engines"] });
      toast("Uploaded templates removed");
    },
    onError: (e) => toast("Couldn't remove", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Engine"
        title="Nuclei templates"
        actions={
          n?.available ? (
            <Badge tone="accent" mono>engine ready</Badge>
          ) : n?.templates ? (
            <Badge tone="outline" mono>templates only</Badge>
          ) : (
            <Badge tone="outline" mono>not configured</Badge>
          )
        }
      />
      <PanelBody className="space-y-3">
        <p className="flex items-center gap-1.5 text-sm text-fg-muted">
          <Radar className="size-3.5 shrink-0 text-fg-subtle" />
          Upload the Nuclei template library (a .zip or .tar.gz) to run thousands of non-destructive
          CVE and misconfiguration checks. All traffic stays scope-enforced.
        </p>

        {n && (
          <div className="rounded-[var(--radius-md)] border border-border px-3 py-2 text-xs">
            {n.templates ? (
              <div className="flex items-center justify-between gap-2">
                <span className="text-fg">
                  <span className="font-mono tabular-nums">{n.count.toLocaleString()}</span> templates ·{" "}
                  {SOURCE_LABEL[n.source ?? ""] ?? n.source}
                  {n.uploaded && n.source === "uploaded" && (
                    <span className="text-fg-subtle"> · {n.uploaded.filename}</span>
                  )}
                </span>
                {canManage && n.source === "uploaded" && (
                  <Button size="sm" variant="ghost" loading={remove.isPending} onClick={() => remove.mutate()}>
                    <Trash2 /> Remove
                  </Button>
                )}
              </div>
            ) : (
              <span className="text-fg-subtle">No templates yet.</span>
            )}
            {!n.binary && (
              <p className="mt-1.5 text-fg-subtle">
                The Nuclei binary isn't installed in this image, so the engine can't run yet even with
                templates. Rebuild the API image (it bakes the binary in) to enable it.
              </p>
            )}
          </div>
        )}

        {canManage && (
          <div className="flex items-center gap-2">
            <input
              ref={fileRef}
              type="file"
              accept=".zip,.tar.gz,.tgz,.tar"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) upload.mutate(f);
                e.target.value = "";
              }}
            />
            <Button size="sm" variant="primary" loading={upload.isPending} onClick={() => fileRef.current?.click()}>
              <Upload /> {n?.templates ? "Replace templates" : "Upload templates"}
            </Button>
            <a
              href="https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip"
              className="text-xs text-fg-muted underline hover:text-fg"
              target="_blank"
              rel="noreferrer"
            >
              Get the template library
            </a>
          </div>
        )}
      </PanelBody>
    </Panel>
  );
}

const ORIGIN_BADGE: Record<string, { label: string; tone: "accent" | "outline" } | null> = {
  builtin: null,
  overridden: { label: "edited", tone: "accent" },
  disabled: { label: "disabled", tone: "outline" },
  custom: { label: "custom", tone: "accent" },
};

/** The security-header checks, editable like Nuclei templates: tune a rule's
 *  severity / CWE / OWASP / CVSS / description, turn one off, reset an edited
 *  built-in, or add a new header rule. Drives the "Missing security header"
 *  findings on every target. */
function SecurityHeaderRulesPanel({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const query = useQuery({
    queryKey: ["scan-header-rules"],
    queryFn: () => api.get<HeaderRules>("/system/scan-header-rules"),
  });
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["scan-header-rules"] });
  };

  const toggle = useMutation({
    mutationFn: (rule: HeaderRule) =>
      api.putJson(`/system/scan-header-rules/${rule.header}`, {
        ...ruleBody(rule),
        enabled: !rule.enabled,
      }),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });
  const reset = useMutation({
    mutationFn: (header: string) => api.del(`/system/scan-header-rules/${header}`),
    onSuccess: () => {
      invalidate();
      toast("Reset to default", { tone: "success" });
    },
    onError: (e) => toast("Couldn't reset", { tone: "error", description: (e as ApiError).message }),
  });

  const active = query.data?.rules.filter((r) => r.enabled).length ?? 0;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Checks"
        title="Security header rules"
        actions={
          <div className="flex items-center gap-2">
            <Badge tone="outline" mono>
              {active} active
            </Badge>
            {canManage && <HeaderRuleDialog onSaved={invalidate} trigger={<Button size="sm" variant="primary"><Plus /> Add rule</Button>} />}
          </div>
        }
      />
      <PanelBody className="space-y-3">
        <p className="flex items-start gap-1.5 text-sm text-fg-muted">
          <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-fg-subtle" />
          Each rule reports a missing response header with the severity, CWE, OWASP category and CVSS
          you set here — the data behind the “Missing security header” findings. Edit a built-in, turn
          one off, or add your own; changes apply to the next scan.
        </p>

        {query.isPending ? (
          <TableSkeleton rows={4} cols={3} />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
            {query.data.rules.map((rule) => {
              const badge = ORIGIN_BADGE[rule.origin];
              return (
                <div
                  key={rule.header}
                  className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 px-3 py-2"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className={cn("font-mono text-xs text-fg", !rule.enabled && "line-through opacity-50")}>
                        {rule.header}
                      </code>
                      <SeverityBadge severity={rule.severity} />
                      {rule.cwe && <Badge tone="outline" mono>{rule.cwe}</Badge>}
                      {rule.requires_https && <Badge tone="outline">HTTPS only</Badge>}
                      {badge && <Badge tone={badge.tone}>{badge.label}</Badge>}
                    </div>
                    <p className="mt-0.5 truncate text-xs text-fg-subtle">{rule.description || rule.title}</p>
                  </div>
                  {canManage && (
                    <span className="flex items-center gap-1.5">
                      <Switch
                        checked={rule.enabled}
                        onCheckedChange={() => toggle.mutate(rule)}
                        aria-label={`${rule.enabled ? "Disable" : "Enable"} ${rule.header}`}
                      />
                      <HeaderRuleDialog
                        rule={rule}
                        onSaved={invalidate}
                        trigger={
                          <Button size="sm" variant="ghost">
                            Edit
                          </Button>
                        }
                      />
                      {(rule.origin === "overridden" || rule.origin === "disabled") && (
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Reset ${rule.header}`}
                          onClick={() => reset.mutate(rule.header)}
                        >
                          <RotateCcw />
                        </Button>
                      )}
                      {rule.origin === "custom" && (
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Delete ${rule.header}`}
                          onClick={() => reset.mutate(rule.header)}
                        >
                          <Trash2 />
                        </Button>
                      )}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </PanelBody>
    </Panel>
  );
}

/** The fields the API's PUT body wants (everything but origin/default). */
function ruleBody(rule: HeaderRule) {
  return {
    title: rule.title,
    severity: rule.severity,
    cwe: rule.cwe,
    owasp: rule.owasp,
    cvss: rule.cvss,
    description: rule.description,
    requires_https: rule.requires_https,
  };
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

/** Add a new header rule, or edit an existing one. ``rule`` undefined = add. */
function HeaderRuleDialog({
  rule,
  trigger,
  onSaved,
}: {
  rule?: HeaderRule;
  trigger: ReactNode;
  onSaved: () => void;
}) {
  const [open, setOpen] = useState(false);
  const editing = rule !== undefined;
  const [header, setHeader] = useState(rule?.header ?? "");
  const [severity, setSeverity] = useState<HeaderRule["severity"]>(rule?.severity ?? "low");
  const [cwe, setCwe] = useState(rule?.cwe ?? "");
  const [owasp, setOwasp] = useState(rule?.owasp ?? "");
  const [cvss, setCvss] = useState(rule?.cvss ?? "");
  const [description, setDescription] = useState(rule?.description ?? "");
  const [requiresHttps, setRequiresHttps] = useState(rule?.requires_https ?? false);

  const save = useMutation({
    mutationFn: () =>
      api.putJson(`/system/scan-header-rules/${header.trim().toLowerCase()}`, {
        severity,
        cwe: cwe.trim(),
        owasp: owasp.trim(),
        cvss: cvss.trim(),
        description: description.trim(),
        requires_https: requiresHttps,
        enabled: rule?.enabled ?? true,
      }),
    onSuccess: () => {
      setOpen(false);
      onSaved();
      toast(editing ? "Rule updated" : "Rule added", { tone: "success" });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent
        title={editing ? `Edit ${rule.header}` : "Add header rule"}
        description={
          editing
            ? "Tune how a missing header is reported. Reset from the list to return to the built-in default."
            : "Report a missing response header with your own severity and classification."
        }
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              loading={save.isPending}
              disabled={!header.trim()}
              onClick={() => save.mutate()}
            >
              {editing ? "Save" : "Add rule"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="hr-header" label="Response header" hint="Lowercase, e.g. x-frame-options">
            <Input
              id="hr-header"
              value={header}
              disabled={editing}
              onChange={(e) => setHeader(e.target.value)}
              placeholder="x-frame-options"
              className="font-mono text-xs"
            />
          </Field>
          <Field id="hr-severity" label="Severity">
            <Select value={severity} onValueChange={(v) => setSeverity(v as HeaderRule["severity"])}>
              <SelectTrigger id="hr-severity">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SEVERITIES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {s.charAt(0).toUpperCase() + s.slice(1)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <div className="grid grid-cols-2 gap-2">
            <Field id="hr-cwe" label="CWE" hint="e.g. CWE-1021">
              <Input id="hr-cwe" value={cwe} onChange={(e) => setCwe(e.target.value)} placeholder="CWE-1021" className="font-mono text-xs" />
            </Field>
            <Field id="hr-owasp" label="OWASP" hint="e.g. A05:2021">
              <Input id="hr-owasp" value={owasp} onChange={(e) => setOwasp(e.target.value)} placeholder="A05:2021" className="font-mono text-xs" />
            </Field>
          </div>
          <Field id="hr-cvss" label="CVSS vector" hint="Optional; must start with CVSS:">
            <Input id="hr-cvss" value={cvss} onChange={(e) => setCvss(e.target.value)} placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N" className="font-mono text-2xs" />
          </Field>
          <Field id="hr-desc" label="Description" hint="Why the missing header matters">
            <Input id="hr-desc" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="No X-Frame-Options, so the page can be framed (clickjacking)." />
          </Field>
          <div className="flex items-center gap-2 text-sm text-fg">
            <Switch
              checked={requiresHttps}
              onCheckedChange={setRequiresHttps}
              aria-label="Only report on HTTPS origins"
            />
            <span>Only report on HTTPS origins</span>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function CategoryPanel({ cat, canManage }: { cat: WordlistCategory; canManage: boolean }) {
  const qc = useQueryClient();
  const [value, setValue] = useState("");
  const [signature, setSignature] = useState("");
  const invalidate = () => qc.invalidateQueries({ queryKey: ["scan-wordlists"] });

  const add = useMutation({
    mutationFn: () =>
      api.post("/system/scan-wordlists", {
        category: cat.category,
        value: value.trim(),
        signature: cat.category === "sensitive_file" && signature.trim() ? signature.trim() : null,
      }),
    onSuccess: () => {
      setValue("");
      setSignature("");
      invalidate();
      toast("Added to the list", { tone: "success" });
    },
    onError: (e) => toast("Couldn't add", { tone: "error", description: (e as ApiError).message }),
  });
  const toggle = useMutation({
    mutationFn: (v: { id: string; enabled: boolean }) =>
      api.patch(`/system/scan-wordlists/${v.id}`, { enabled: v.enabled }),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/system/scan-wordlists/${id}`),
    onSuccess: invalidate,
    onError: (e) => toast("Couldn't remove", { tone: "error", description: (e as ApiError).message }),
  });

  const customValues = new Set(cat.entries.map((e) => e.value));
  const defaultsShown = cat.defaults;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Probe list"
        title={cat.label}
        actions={
          <Badge tone="outline" mono>
            {cat.effective.length} active
          </Badge>
        }
      />
      <PanelBody className="space-y-3">
        {canManage && (
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (value.trim()) add.mutate();
            }}
          >
            <Input
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={PLACEHOLDER[cat.category] ?? "value"}
              className="w-56 font-mono text-xs"
            />
            {cat.category === "sensitive_file" && (
              <Input
                value={signature}
                onChange={(e) => setSignature(e.target.value)}
                placeholder="body signature (optional)"
                className="w-56 text-xs"
              />
            )}
            <Button type="submit" size="sm" variant="primary" loading={add.isPending} disabled={!value.trim()}>
              <Plus /> Add
            </Button>
          </form>
        )}

        {/* Operator-added entries (toggle / delete). */}
        {cat.entries.length > 0 && (
          <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
            {cat.entries.map((e) => (
              <div key={e.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
                <span className="flex items-center gap-2 font-mono text-xs text-fg">
                  {e.value}
                  {e.signature && <Badge tone="outline" mono>sig: {e.signature}</Badge>}
                  {!e.enabled && <Badge tone="outline">disabled</Badge>}
                </span>
                {canManage && (
                  <span className="flex items-center gap-2">
                    <Switch
                      checked={e.enabled}
                      onCheckedChange={(enabled) => toggle.mutate({ id: e.id, enabled })}
                    />
                    <Button size="sm" variant="ghost" onClick={() => remove.mutate(e.id)} aria-label="Remove">
                      <Trash2 />
                    </Button>
                  </span>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Built-in defaults, shown compactly; disable one by adding it above as disabled. */}
        <div>
          <div className="label-mono mb-1.5">Built-in ({defaultsShown.length})</div>
          <div className="flex flex-wrap gap-1">
            {defaultsShown.map((d) => {
              const overridden = customValues.has(d);
              const active = cat.effective.includes(d);
              return (
                <Badge
                  key={d}
                  tone="outline"
                  mono
                  className={!active ? "line-through opacity-50" : overridden ? "opacity-70" : ""}
                >
                  {d}
                </Badge>
              );
            })}
          </div>
        </div>
      </PanelBody>
    </Panel>
  );
}
