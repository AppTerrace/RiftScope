/* What a person added to a finding, as its page shows it: the text they
   wrote, the files they attached, and a CVSS 3.1 rating of their own. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Paperclip, Trash2 } from "lucide-react";
import { useRef, useState, type ReactNode } from "react";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  ErrorState,
  Field,
  InfoTip,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  Skeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, type ApiError } from "@/lib/api";
import { absoluteTime, dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import { useDebounced } from "@/lib/useDebounced";
import { Cvss31Builder } from "./Cvss31Builder";
import { scoreRating } from "./lifecycle";
import { invalidateFindings } from "./useFindingActions";
import {
  ATTACHMENT_ACCEPT,
  ATTACHMENT_MAX_MB,
  ATTACHMENTS_PER_FINDING,
  attachmentPath,
  canBeMasked,
  CVSS31_START,
  fileSize,
  isPicture,
  type Cvss31Score,
  type FindingAttachment,
} from "./work";

function Part({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <h3 className="text-xs font-medium text-fg-muted">{label}</h3>
      <div className="mt-1 text-sm text-fg">{children}</div>
    </div>
  );
}

/** What a person wrote on the finding: the engine's own title where they
 *  gave another, the impact, the steps to reproduce, the testing-guide case
 *  and their references. Nothing until someone has written something. */
export function WrittenPanel({ finding: f }: { finding: Finding }) {
  const refs = f.tester_references ?? [];
  if (!f.title_override && !f.impact && !f.steps_to_reproduce && !f.test_case_id && refs.length === 0) return null;
  return (
    <Panel aria-label="Written by a tester">
      <PanelHeader title="Written by a tester" />
      <PanelBody className="space-y-3">
        {f.title_override && (
          <Part label="Engine's title">
            <p className="[overflow-wrap:anywhere]">{f.title}</p>
          </Part>
        )}
        {f.impact && (
          <Part label="Impact">
            <p className="break-words whitespace-pre-line">{f.impact}</p>
          </Part>
        )}
        {f.steps_to_reproduce && (
          <Part label="Steps to reproduce">
            <p className="break-words whitespace-pre-line">{f.steps_to_reproduce}</p>
          </Part>
        )}
        {f.test_case_id && (
          <Part label="Testing-guide case">
            <span className="font-mono text-xs">{f.test_case_id}</span>
          </Part>
        )}
        {refs.length > 0 && (
          <Part label="References">
            <ul className="space-y-1">
              {refs.map((r) => (
                <li key={r.url} className="[overflow-wrap:anywhere]">
                  {r.title && <span>{r.title} · </span>}
                  <a
                    href={r.url}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="font-mono text-xs text-accent-text underline-offset-2 hover:underline"
                  >
                    {r.url}
                  </a>
                </li>
              ))}
            </ul>
          </Part>
        )}
      </PanelBody>
    </Panel>
  );
}

/** The files attached to the finding: attach one with a caption, open or
 *  download each, remove one. A reader sees the list; attaching and removing
 *  take the right to write findings. */
export function AttachmentsPanel({ finding: f }: { finding: Finding }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const write = can("findings:write");
  const file = useRef<HTMLInputElement>(null);
  const [caption, setCaption] = useState("");
  // Asked for per file, and off until asked: evidence is kept as it was made.
  const [mask, setMask] = useState(false);
  // The client's signed acceptance of the risk: on file, not evidence.
  const [acceptance, setAcceptance] = useState(false);
  const [removing, setRemoving] = useState<FindingAttachment | null>(null);
  const key = ["finding", f.id, "attachments"];
  const query = useQuery({
    queryKey: key,
    queryFn: () => api.get<FindingAttachment[]>(`/findings/${f.id}/attachments`),
  });
  const files = query.data ?? [];
  const full = files.length >= ATTACHMENTS_PER_FINDING;
  const changed = () => {
    void qc.invalidateQueries({ queryKey: key });
    void qc.invalidateQueries({ queryKey: ["finding-history", f.id] });
  };
  const attach = useMutation({
    mutationFn: (picked: File) =>
      api.postFile<FindingAttachment>(`/findings/${f.id}/attachments`, picked, {
        caption: caption.trim(),
        // A picture or a PDF cannot be masked by the server and is sent as it is.
        ...(mask && canBeMasked(picked.name) ? { mask: "true" } : {}),
        ...(acceptance ? { kind: "acceptance" } : {}),
      }),
    onSuccess: (a) => {
      changed();
      setCaption("");
      setAcceptance(false);
      const masked =
        a.masked != null
          ? ` · ${a.masked.toLocaleString("en")} ${a.masked === 1 ? "value" : "values"} masked`
          : mask
            ? " · stored as it was sent: a picture or a PDF cannot be masked here"
            : "";
      toast("File attached", { tone: "success", description: `${a.filename}${masked}` });
    },
    onError: (e) => toast("Couldn't attach", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: (a: FindingAttachment) => api.del<void>(`/findings/${f.id}/attachments/${a.id}`),
    onSuccess: (_d, a) => {
      changed();
      setRemoving(null);
      toast("Attachment removed", { tone: "success", description: a.filename });
    },
    onError: (e) => toast("Couldn't remove", { tone: "error", description: (e as ApiError).message }),
  });

  // Nothing attached and nothing this person could attach: no empty panel,
  // and none that appears only to go away while the list is asked for.
  if (!write && files.length === 0) return null;

  return (
    <Panel aria-label="Attachments" className="overflow-hidden">
      <PanelHeader
        title="Attachments"
        info={
          <>
            <p>
              Files a tester attached as evidence: PNG or JPEG pictures, PDF, plain text, or a HAR recording, up to{" "}
              {ATTACHMENT_MAX_MB} MB each and {ATTACHMENTS_PER_FINDING} a finding.
            </p>
            <p>
              The technical report prints a picture under the finding as an evidence figure with its caption, and
              lists every other file by name and SHA-256.
            </p>
          </>
        }
        actions={
          files.length > 0 ? <span className="text-xs text-fg-muted tabular-nums">{files.length}</span> : undefined
        }
      />
      {query.isPending ? (
        <div className="space-y-2 px-3.5 py-3" role="status" aria-label="Loading attachments">
          <Skeleton className="w-full" />
          <Skeleton className="w-2/3" />
        </div>
      ) : query.isError ? (
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : (
        files.length > 0 && (
          <ul className="divide-y divide-border">
            {files.map((a) => (
              <li key={a.id} className="flex items-start gap-3 px-3.5 py-2.5">
                {isPicture(a) ? (
                  <a href={attachmentPath(a)} target="_blank" rel="noreferrer" className="shrink-0">
                    <img
                      src={attachmentPath(a)}
                      alt={a.caption || a.filename}
                      loading="lazy"
                      className="size-14 rounded-[var(--radius-sm)] border border-border object-cover"
                    />
                  </a>
                ) : (
                  <span className="flex size-14 shrink-0 items-center justify-center rounded-[var(--radius-sm)] border border-border bg-bg-subtle text-fg-subtle">
                    <Paperclip className="size-4" aria-hidden />
                  </span>
                )}
                <div className="min-w-0 flex-1">
                  {a.retest_id && (
                    <Badge tone="outline" className="mb-0.5">
                      Retest evidence
                    </Badge>
                  )}
                  {a.kind === "acceptance" && (
                    <Badge tone="outline" className="mb-0.5">
                      Signed acceptance · not evidence
                    </Badge>
                  )}
                  {a.caption && <p className="text-sm break-words text-fg">{a.caption}</p>}
                  <a
                    href={attachmentPath(a)}
                    download={a.filename}
                    className="font-mono text-xs [overflow-wrap:anywhere] text-accent-text underline-offset-2 hover:underline"
                  >
                    {a.filename}
                  </a>
                  <p className="text-xs text-fg-muted" title={absoluteTime(a.created_at)}>
                    {fileSize(a.size)}
                    {a.uploaded_by_name && ` · ${a.uploaded_by_name}`} · {dateTime(a.created_at)}
                  </p>
                  <p className="font-mono text-2xs break-all text-fg-subtle" title="SHA-256">
                    {a.sha256}
                  </p>
                </div>
                {write && (
                  <Button size="icon-sm" variant="ghost" aria-label={`Remove ${a.filename}`} onClick={() => setRemoving(a)}>
                    <Trash2 />
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )
      )}
      {write && (
        <div className="flex flex-wrap items-end gap-2 border-t border-border px-3.5 py-3 first:border-t-0">
          <div className="min-w-40 flex-1">
            <Field id="attachment-caption" label="Caption" hint="Optional · printed under a picture in the report">
              <Input
                id="attachment-caption"
                maxLength={300}
                value={caption}
                onChange={(e) => setCaption(e.target.value)}
              />
            </Field>
          </div>
          <input
            ref={file}
            type="file"
            accept={ATTACHMENT_ACCEPT}
            aria-label="File to attach"
            className="sr-only"
            onChange={(e) => {
              const picked = e.target.files?.[0];
              if (picked) attach.mutate(picked);
              e.target.value = "";
            }}
          />
          <Button
            size="sm"
            variant="secondary"
            disabled={full}
            title={full ? `A finding takes ${ATTACHMENTS_PER_FINDING} attachments` : undefined}
            loading={attach.isPending}
            onClick={() => file.current?.click()}
          >
            <Paperclip /> Attach a file
          </Button>
          <div className="flex basis-full items-center gap-2">
            <Checkbox
              id="attachment-mask"
              checked={mask}
              onCheckedChange={(checked) => setMask(checked === true)}
            />
            <label htmlFor="attachment-mask" className="text-sm text-fg">
              Mask secrets and personal data before storing
            </label>
            <InfoTip label="About masking a file">
              <p>
                For a text file (.txt, .log, .md) or a HAR recording: tokens, passwords, cookie values and
                e-mail addresses are replaced before the file is stored. The file that is kept, and its
                SHA-256, are the masked one.
              </p>
              <p>
                A picture or a PDF cannot be masked here and is stored as it was sent: mask it before
                attaching. In a HAR, a body recorded encoded (base64) is not read.
              </p>
            </InfoTip>
          </div>
          <div className="flex basis-full items-center gap-2">
            <Checkbox
              id="attachment-acceptance"
              checked={acceptance}
              onCheckedChange={(checked) => setAcceptance(checked === true)}
            />
            <label htmlFor="attachment-acceptance" className="text-sm text-fg">
              This is the client&rsquo;s signed acceptance of the risk
            </label>
            <InfoTip label="About a signed acceptance">
              <p>
                A PDF, or a picture of the document, in which the client accepts this finding&rsquo;s risk.
                It is kept on file and named with the acceptance in reports, by its SHA-256.
              </p>
              <p>
                It is not evidence that the finding exists: it does not count toward the finding&rsquo;s
                evidence and is not printed among it. Whose signature it carries is not verified here.
              </p>
            </InfoTip>
          </div>
          {/* What leaks stays on the screen: a file is not evidence text. */}
          {!mask && (
            <p className="basis-full text-xs text-fg-muted">
              A file is kept as it is: sessions and passwords inside it are not masked.
            </p>
          )}
        </div>
      )}
      {removing && (
        <Dialog open onOpenChange={(o) => !o && setRemoving(null)}>
          <DialogContent
            title="Remove this attachment?"
            description={removing.filename}
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button size="sm" variant="danger" loading={remove.isPending} onClick={() => remove.mutate(removing)}>
                  Remove
                </Button>
              </>
            }
          >
            <p className="text-sm text-fg">The finding's history keeps its name and hash.</p>
          </DialogContent>
        </Dialog>
      )}
    </Panel>
  );
}

/** Rate the finding with CVSS 3.1: the eight base metrics, the score the
 *  server computes for them as they change, and the way to take a rating back. */
export function Cvss31Dialog({ finding: f, onClose }: { finding: Finding; onClose: () => void }) {
  const qc = useQueryClient();
  const current = f.person_cvss3_vector ?? "";
  // Start from the person's own rating, else the engine's where it is a 3.1 one.
  const [vector, setVector] = useState(
    current || (f.cvss_vector.startsWith("CVSS:3.1/") ? f.cvss_vector : CVSS31_START),
  );
  const asked = useDebounced(vector, 200);
  const score = useQuery({
    queryKey: ["cvss31", asked],
    queryFn: () => api.get<Cvss31Score>(`/cvss31/score?${new URLSearchParams({ vector: asked })}`),
    staleTime: Infinity,
    retry: false,
  });
  const save = useMutation({
    mutationFn: (v: string) => api.putJson<Finding>(`/findings/${f.id}/cvss31`, { vector: v }),
    onSuccess: (_d, v) => {
      invalidateFindings(qc, f.id);
      toast(v ? "CVSS 3.1 rating saved" : "CVSS 3.1 rating removed", { tone: "success" });
      onClose();
    },
    onError: (e) => toast("Couldn't save the rating", { tone: "error", description: (e as ApiError).message }),
  });
  const shown = score.data && score.data.vector === vector ? score.data : null;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        style={{ maxWidth: "40rem" }}
        title="Rate with CVSS 3.1"
        description={f.title_override || f.title}
        footer={
          <>
            {current && (
              <Button size="sm" variant="ghost" className="mr-auto" disabled={save.isPending} onClick={() => save.mutate("")}>
                Remove rating
              </Button>
            )}
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={vector === current}
              loading={save.isPending}
              onClick={() => save.mutate(vector)}
            >
              Save rating
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Cvss31Builder vector={vector} onChange={setVector} />
          <p className="font-mono text-2xs break-all text-fg-subtle">{vector}</p>
          <p role="status" className="text-sm text-fg">
            Base score{" "}
            <span className="font-medium tabular-nums">
              {shown ? `${shown.score.toFixed(1)} ${scoreRating(shown.score)}` : "…"}
            </span>
          </p>
          <p className="text-xs text-fg-muted">
            Kept beside the CVSS 4.0 rating, which stays the finding's severity.
          </p>
        </div>
      </DialogContent>
    </Dialog>
  );
}
