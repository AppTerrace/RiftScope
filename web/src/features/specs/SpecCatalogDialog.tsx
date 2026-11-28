import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, FileUp, ListChecks, Plus, Upload } from "lucide-react";
import { useRef, useState } from "react";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogContent,
  EmptyState,
  InfoTip,
  Input,
  Label,
  LoadingState,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { FeatureNote } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { CATALOG_STATUS, DATA_SENSITIVITY, SPEC_FORMAT } from "@/lib/labels";
import { toast } from "@/lib/toast";
import { uploadInPieces } from "@/lib/upload";
import type {
  CatalogFunction,
  DataSensitivity,
  SpecDocument,
  SpecDocumentDetail,
  Target,
} from "@/lib/types";

const PLACEHOLDER = `# Orders API

## Orders
GET /api/orders - list a customer's orders
POST /api/orders - place an order (authenticated)

## Payments
| Method | Path | Description | Role |
| POST | /api/payments/charge | charge a saved card | admin |

Paste Markdown, an OpenAPI document, or a Postman collection.`;

function SensitivityMeter({ level }: { level: DataSensitivity }) {
  const { label, dots } = DATA_SENSITIVITY[level];
  return (
    <span className="inline-flex items-center gap-1.5" title={DATA_SENSITIVITY[level].hint}>
      <span aria-hidden className="flex items-center gap-0.5">
        {[1, 2, 3, 4].map((n) => (
          <span
            key={n}
            className={`h-2.5 w-1 rounded-[1px] ${n <= dots ? "bg-fg-muted" : "bg-border-strong/50"}`}
          />
        ))}
      </span>
      <span className="text-xs text-fg-muted">{label}</span>
    </span>
  );
}

export function SpecCatalogDialog({
  target,
  open,
  onOpenChange,
}: {
  target: Target;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { can } = useAuth();
  const canRun = can("scans:run");
  // Building and approving a catalog need the edition; reading one never does.
  const licensed = useEntitlements().has("focus");
  const qc = useQueryClient();

  // specId / ingestOverride hold the user's explicit choices; the active values
  // fall back to the newest spec and auto-open ingest when there are none.
  const [specId, setSpecId] = useState<string | null>(null);
  const [ingestOverride, setIngestOverride] = useState<boolean | null>(null);

  const specs = useQuery({
    queryKey: ["specs", target.id],
    queryFn: () => api.get<SpecDocument[]>(`/targets/${target.id}/specs`),
    enabled: open,
  });

  const activeSpecId = specId ?? specs.data?.[0]?.id ?? null;
  const ingesting = ingestOverride ?? (specs.data ? specs.data.length === 0 : false);

  const detail = useQuery({
    queryKey: ["spec", activeSpecId],
    queryFn: () => api.get<SpecDocumentDetail>(`/specs/${activeSpecId}`),
    enabled: open && !!activeSpecId && !ingesting,
  });

  function invalidate() {
    qc.invalidateQueries({ queryKey: ["specs", target.id] });
    qc.invalidateQueries({ queryKey: ["target-catalog", target.id] });
  }

  function onIngested(spec: SpecDocumentDetail) {
    invalidate();
    setSpecId(spec.id);
    setIngestOverride(false);
    toast(`Catalog built — ${spec.function_count} functions`, {
      tone: "success",
      description: `Parsed as ${SPEC_FORMAT[spec.source_format]}. Review and approve.`,
    });
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        style={{ maxWidth: "56rem" }}
        title="Function catalog"
        description={
          <span className="font-mono text-xs">{target.hostname} · Focus scan scope</span>
        }
      >
        <div className="space-y-4">
          <FeatureNote feature="focus">Catalogs already built stay readable.</FeatureNote>
          {/* Spec selector + new */}
          {specs.data && specs.data.length > 0 && (
            <div className="flex items-center gap-2">
              <Select value={activeSpecId ?? ""} onValueChange={(v) => { setSpecId(v); setIngestOverride(false); }}>
                <SelectTrigger aria-label="Spec document" className="flex-1">
                  <SelectValue placeholder="Select a spec" />
                </SelectTrigger>
                <SelectContent>
                  {specs.data.map((s) => (
                    <SelectItem key={s.id} value={s.id}>
                      {s.filename} · {SPEC_FORMAT[s.source_format]} · {s.function_count} fn
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {canRun && (
                <Button
                  size="sm"
                  variant={ingesting ? "primary" : "secondary"}
                  disabled={!licensed}
                  onClick={() => setIngestOverride(true)}
                >
                  <Plus /> New spec
                </Button>
              )}
            </div>
          )}

          {ingesting ? (
            <IngestForm
              target={target}
              onIngested={onIngested}
              canCancel={!!specs.data?.length}
              onCancel={() => setIngestOverride(false)}
              licensed={licensed}
            />
          ) : detail.isPending && activeSpecId ? (
            <LoadingState label="Loading catalog" />
          ) : detail.data ? (
            <Catalog key={detail.data.id} spec={detail.data} canRun={canRun} licensed={licensed} onApproved={invalidate} />
          ) : !specs.isPending && (specs.data?.length ?? 0) === 0 ? (
            <EmptyState
              icon={ListChecks}
              title="No spec ingested yet"
              description="Ingest a spec to build a Function Catalog and scope a Focus scan to it."
            />
          ) : null}
        </div>
      </DialogContent>
    </Dialog>
  );
}

function IngestForm({
  target,
  onIngested,
  canCancel,
  onCancel,
  licensed,
}: {
  target: Target;
  onIngested: (s: SpecDocumentDetail) => void;
  canCancel: boolean;
  onCancel: () => void;
  licensed: boolean;
}) {
  const [tab, setTab] = useState<"paste" | "upload">("paste");
  const [filename, setFilename] = useState("spec.md");
  const [content, setContent] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);

  const ingestText = useMutation({
    mutationFn: () =>
      api.post<SpecDocumentDetail>(`/targets/${target.id}/specs/text`, { filename, content }),
    onSuccess: onIngested,
    onError: (e) => toast("Couldn't parse spec", { tone: "error", description: (e as ApiError).message }),
  });
  const ingestFile = useMutation({
    // A browser's recording is large: it goes in pieces, and is not kept.
    mutationFn: (f: File) =>
      f.name.toLowerCase().endsWith(".har")
        ? uploadInPieces<SpecDocumentDetail>("har", `/targets/${target.id}/specs`, f)
        : api.postFile<SpecDocumentDetail>(`/targets/${target.id}/specs`, f),
    onSuccess: onIngested,
    onError: (e) => toast("Couldn't parse spec", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <div className="space-y-3 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
      <Segmented<"paste" | "upload">
        label="Ingest method"
        value={tab}
        onChange={setTab}
        options={[
          { value: "paste", label: "Paste text" },
          { value: "upload", label: "Upload file" },
        ]}
      />

      {tab === "paste" ? (
        <>
          <div>
            <Label htmlFor="spec-name" className="mb-1.5 block">File name</Label>
            <Input id="spec-name" value={filename} onChange={(e) => setFilename(e.target.value)} className="font-mono" />
          </div>
          <div>
            <Label htmlFor="spec-body" className="mb-1.5 block">Specification</Label>
            <textarea
              id="spec-body"
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder={PLACEHOLDER}
              rows={9}
              className="w-full rounded-[var(--radius-md)] border border-border bg-surface px-3 py-2 font-mono text-xs text-fg placeholder:text-fg-subtle focus-visible:outline-2 focus-visible:outline-[var(--ring)]"
            />
          </div>
          <div className="flex items-center justify-end gap-2">
            {canCancel && <Button size="sm" onClick={onCancel}>Cancel</Button>}
            <Button
              size="sm"
              variant="primary"
              loading={ingestText.isPending}
              disabled={!licensed || !content.trim() || !filename.trim()}
              onClick={() => ingestText.mutate()}
            >
              <FileUp /> Build catalog
            </Button>
          </div>
        </>
      ) : (
        <>
          <input
            ref={fileRef}
            type="file"
            accept=".md,.markdown,.txt,.json,.yaml,.yml,.docx,.pdf,.har"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) ingestFile.mutate(f);
              // Cleared so choosing the same file again (after a failed upload) still fires.
              e.target.value = "";
            }}
          />
          <div className="flex flex-col items-center gap-2 py-4 text-center">
            <p className="text-sm text-fg-muted">
              Markdown, OpenAPI (JSON/YAML), Postman, DOCX or PDF — or a browser&apos;s recording of the target
              (HAR).{" "}
              <InfoTip label="About a recording (HAR)">
                Only its requests to this target are read, for their shape; no value in it is kept, and neither is
                the file.
              </InfoTip>
            </p>
            <div className="flex items-center gap-2">
              {canCancel && <Button size="sm" onClick={onCancel}>Cancel</Button>}
              <Button
                size="sm"
                variant="primary"
                loading={ingestFile.isPending}
                disabled={!licensed}
                onClick={() => fileRef.current?.click()}
              >
                <Upload /> Choose file
              </Button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function Catalog({
  spec,
  canRun,
  licensed,
  onApproved,
}: {
  spec: SpecDocumentDetail;
  canRun: boolean;
  licensed: boolean;
  onApproved: () => void;
}) {
  const qc = useQueryClient();
  // Pre-check the already-approved set, or everything on a fresh (never-approved) spec.
  const initial = spec.approved_at
    ? spec.functions.filter((f) => f.status === "approved").map((f) => f.id)
    : spec.functions.map((f) => f.id);
  const [checked, setChecked] = useState<Set<string>>(new Set(initial));

  const approve = useMutation({
    mutationFn: () =>
      api.post<SpecDocumentDetail>(`/specs/${spec.id}/approve`, {
        approved_function_ids: [...checked],
      }),
    onSuccess: (updated) => {
      qc.setQueryData(["spec", spec.id], updated);
      onApproved();
      toast(
        updated.approved_count === 0
          ? "Every function excluded — nothing is in scope for a Focus scan"
          : `Catalog approved — ${updated.approved_count} functions in scope`,
        { tone: "success" },
      );
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: (e as ApiError).message }),
  });
  // A person's word that a function sent by POST only reads: one at a time.
  const mark = useMutation({
    mutationFn: (fn: CatalogFunction) =>
      api.patch<CatalogFunction>(`/functions/${fn.id}`, { reads_only: !fn.reads_only }),
    onSuccess: (updated) => {
      void qc.invalidateQueries({ queryKey: ["spec", spec.id] });
      toast(
        updated.reads_only
          ? `${updated.path} is marked as only reading`
          : `${updated.path} is no longer marked as only reading`,
        { tone: "success" },
      );
    },
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });
  // …and that a function hands what it is sent to a language model.
  const markPrompt = useMutation({
    mutationFn: (fn: CatalogFunction) =>
      api.patch<CatalogFunction>(`/functions/${fn.id}`, { takes_prompt: !fn.takes_prompt }),
    onSuccess: (updated) => {
      void qc.invalidateQueries({ queryKey: ["spec", spec.id] });
      toast(
        updated.takes_prompt
          ? `${updated.path} is marked as taking a prompt`
          : `${updated.path} is no longer marked as taking a prompt`,
        { tone: "success" },
      );
    },
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });

  const all = spec.functions.length;
  const headState = checked.size === 0 ? false : checked.size === all ? true : "indeterminate";
  function toggleAll() {
    setChecked((c) => (c.size === all ? new Set() : new Set(spec.functions.map((f) => f.id))));
  }
  function toggle(id: string) {
    setChecked((c) => {
      const n = new Set(c);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs text-fg-muted">
          <Badge tone="outline" mono>{SPEC_FORMAT[spec.source_format]}</Badge>
          <span className="font-mono">{all} functions</span>
          {spec.approved_at ? (
            <span>· approved {dateTime(spec.approved_at)}</span>
          ) : (
            <span>· awaiting approval</span>
          )}
        </div>
        {canRun && (
          <span className="font-mono text-2xs text-fg-subtle">{checked.size} selected</span>
        )}
      </div>

      <Table className="@max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(3)]:hidden">
        <Thead>
          <Tr>
            <Th className="w-9">
              {canRun ? (
                <Checkbox checked={headState} onCheckedChange={toggleAll} aria-label="Select all" />
              ) : null}
            </Th>
            <Th>
              <span className="inline-flex items-center gap-1.5">
                Function
                {canRun && spec.functions.some((f) => f.method === "POST") && (
                  <InfoTip label="About functions that only read">
                    A scan that may not change anything sends GET and nothing else, so a search or a filter an
                    API takes by POST is not asked about. Mark such a function <em>Only reads</em> and the
                    read-only checks may send it a body, without the project&apos;s destructive authorization.
                    It is your word that sending it changes nothing: mark only what you know.
                  </InfoTip>
                )}
                {canRun && spec.functions.some((f) => PROMPT_METHODS.has(f.method)) && (
                  <InfoTip label="About functions that take a prompt">
                    Mark a function <em>Takes a prompt</em> when it hands what it is sent to a language
                    model: a chat, an assistant, a summary. A scan with both keys then sends it a plain
                    question and three fixed instructions that ask for two made-up words joined into one,
                    and nothing else. The joined word in an answer means the instruction was followed.
                    Each request is a call of the feature, and may cost what a call costs.
                  </InfoTip>
                )}
              </span>
            </Th>
            <Th>Role</Th>
            <Th>Data</Th>
            <Th className="text-right">Status</Th>
          </Tr>
        </Thead>
        <Tbody>
          {spec.functions.map((fn) => (
            <FunctionRow
              key={fn.id}
              fn={fn}
              canRun={canRun}
              checked={checked.has(fn.id)}
              onToggle={() => toggle(fn.id)}
              onMark={() => mark.mutate(fn)}
              onMarkPrompt={() => markPrompt.mutate(fn)}
              marking={mark.isPending || markPrompt.isPending}
            />
          ))}
        </Tbody>
      </Table>

      {canRun && (
        <div className="flex items-center justify-end gap-2 border-t border-border pt-3">
          <InfoTip label="About approving functions">
            Approved functions become the scope a Focus scan can target. Unchecked functions are excluded.
          </InfoTip>
          <Button
            size="sm"
            variant="primary"
            loading={approve.isPending}
            disabled={!licensed}
            onClick={() => approve.mutate()}
          >
            <Check /> {checked.size === 0 ? `Exclude all ${all}` : `Approve ${checked.size} of ${all}`}
          </Button>
        </div>
      )}
    </div>
  );
}

// The methods a function that takes a prompt may be sent by: the ones a scan
// sends an instruction with. (A DELETE is never sent.)
const PROMPT_METHODS = new Set(["GET", "POST", "PUT", "PATCH"]);
const MARK_ON =
  "rounded-[var(--radius-sm)] border border-accent-line px-1.5 py-px text-2xs text-accent-text";
const MARK_OFF =
  "rounded-[var(--radius-sm)] border border-border px-1.5 py-px text-2xs text-fg-subtle hover:text-fg";

function FunctionRow({
  fn,
  canRun,
  checked,
  onToggle,
  onMark,
  onMarkPrompt,
  marking,
}: {
  fn: CatalogFunction;
  canRun: boolean;
  checked: boolean;
  onToggle: () => void;
  onMark: () => void;
  onMarkPrompt: () => void;
  marking: boolean;
}) {
  const st = CATALOG_STATUS[fn.status];
  return (
    <Tr className={checked ? undefined : "opacity-55"}>
      <Td className="w-9">
        {canRun && <Checkbox checked={checked} onCheckedChange={onToggle} aria-label={`Include ${fn.path}`} />}
      </Td>
      <Td>
        <div className="flex items-center gap-1.5">
          <Badge tone="outline" mono>{fn.method}</Badge>
          <span className="font-mono text-xs text-fg">{fn.path}</span>
          {fn.method === "POST" &&
            (canRun ? (
              <button
                type="button"
                aria-pressed={!!fn.reads_only}
                disabled={marking}
                onClick={onMark}
                className={fn.reads_only ? MARK_ON : MARK_OFF}
              >
                Only reads
              </button>
            ) : (
              fn.reads_only && <Badge tone="outline">Only reads</Badge>
            ))}
          {PROMPT_METHODS.has(fn.method) &&
            (canRun ? (
              <button
                type="button"
                aria-pressed={!!fn.takes_prompt}
                disabled={marking}
                onClick={onMarkPrompt}
                className={fn.takes_prompt ? MARK_ON : MARK_OFF}
              >
                Takes a prompt
              </button>
            ) : (
              fn.takes_prompt && <Badge tone="outline">Takes a prompt</Badge>
            ))}
        </div>
        <div className="mt-0.5 max-w-[24rem] truncate text-xs text-fg-subtle" title={`${fn.source_section} — ${fn.business_rules}`}>
          {fn.source_section && <span className="text-fg-muted">{fn.source_section}</span>}
          {fn.source_section && fn.business_rules && " · "}
          {fn.business_rules}
        </div>
      </Td>
      <Td className="text-xs text-fg-muted whitespace-nowrap">{fn.role_required || "—"}</Td>
      <Td><SensitivityMeter level={fn.data_sensitivity} /></Td>
      <Td className="text-right">
        <Badge tone={st.tone === "accent" ? "accent" : st.tone === "pending" ? "outline" : "neutral"}>
          {st.label}
        </Badge>
      </Td>
    </Tr>
  );
}
