import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, FileCheck2, FileText, Upload } from "lucide-react";
import { useState, type FormEvent } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, Panel } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { displayAddress } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Project, Target } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

/** A target as a list gives it, with what its reader may do about its letter. */
type LetterTarget = Target & Partial<Pick<TargetRow, "can_approve_letter" | "letter_uploaded_by_name">>;

/** The four-eyes rule of a signed letter, as its reader is told it. */
export const LETTER_REVIEWER =
  "A second Lead or Admin approves it: not whoever uploaded the letter or registered its targets.";

function useInvalidateTargets(projectId: string) {
  const qc = useQueryClient();
  return () => {
    qc.invalidateQueries({ queryKey: ["project-targets", projectId] });
    qc.invalidateQueries({ queryKey: ["targets"] });
    qc.invalidateQueries({ queryKey: ["target"] });
    qc.invalidateQueries({ queryKey: ["audit", "target"] });
  };
}

/** Upload one signed authorization letter for several targets at once. Each goes
 *  to pending review; a second reviewer then approves the letter once for all. */
export function VerifyWithLetterDialog({
  project,
  targets,
  open,
  onOpenChange,
  onDone,
}: {
  project: Project;
  targets: Pick<Target, "id" | "base_url" | "label">[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDone: () => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const invalidate = useInvalidateTargets(project.id);
  const upload = useMutation({
    mutationFn: (f: File) =>
      api.put<Target[]>(`/projects/${project.id}/verify/letter`, f, { target_ids: targets.map((t) => t.id) }),
    onSuccess: (covered) => {
      invalidate();
      toast("Letter uploaded", {
        tone: "success",
        description: `${covered.length} target${covered.length === 1 ? "" : "s"} awaiting a second reviewer.`,
      });
      setFile(null);
      onDone();
    },
  });

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (file) upload.mutate(file);
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) {
          setFile(null);
          upload.reset();
        }
      }}
    >
      <DialogContent
        title="Verify with one letter"
        description="Upload the signed authorization letter that covers these targets."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              type="submit"
              form="shared-letter"
              size="sm"
              variant="primary"
              disabled={!file}
              loading={upload.isPending}
            >
              <Upload /> Upload for {targets.length} target{targets.length === 1 ? "" : "s"}
            </Button>
          </>
        }
      >
        <form id="shared-letter" className="space-y-4" onSubmit={onSubmit}>
          <div>
            <div className="label-mono mb-1.5">Covers</div>
            <ul className="max-h-40 divide-y divide-border overflow-y-auto rounded-[var(--radius-md)] border border-border">
              {targets.map((t) => (
                <li key={t.id} className="flex items-baseline justify-between gap-3 px-3 py-1.5 text-xs">
                  <span className="truncate font-mono text-fg">{displayAddress(t.base_url)}</span>
                  {t.label && <span className="truncate text-fg-subtle">{t.label}</span>}
                </li>
              ))}
            </ul>
          </div>
          <Field
            id="sl-file"
            label="Signed letter"
            hint="PDF, PNG, JPEG or plain text."
            tip="A reviewer who neither uploaded it nor registered the targets must approve it."
          >
            <input
              id="sl-file"
              type="file"
              required
              accept=".pdf,.png,.jpg,.jpeg,.txt"
              className="block w-full text-xs text-fg-muted file:mr-3 file:rounded-[var(--radius-md)] file:border file:border-border file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-fg hover:file:bg-surface-hover"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </Field>
          {upload.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(upload.error as ApiError).message}
            </p>
          )}
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Letters awaiting review in this project, one row per letter with every target
 *  it covers, so a reviewer approves each letter once. */
export function PendingLetters({ project, targets }: { project: Project; targets: LetterTarget[] }) {
  const byLetter = new Map<string, LetterTarget[]>();
  for (const t of targets) {
    if (t.verification_status === "pending_review" && t.letter_document_id) {
      byLetter.set(t.letter_document_id, [...(byLetter.get(t.letter_document_id) ?? []), t]);
    }
  }
  if (byLetter.size === 0) return null;
  return (
    <Panel className="divide-y divide-border">
      {[...byLetter].map(([docId, covered]) => (
        <PendingLetterRow key={docId} project={project} documentId={docId} targets={covered} />
      ))}
    </Panel>
  );
}

function PendingLetterRow({
  project,
  documentId,
  targets,
}: {
  project: Project;
  documentId: string;
  targets: LetterTarget[];
}) {
  const { can } = useAuth();
  // The API answers for each target; the letter is approved for all at once.
  const may = targets.every((t) => t.can_approve_letter !== false);
  const uploader = targets.find((t) => t.letter_uploaded_by_name)?.letter_uploaded_by_name;
  const invalidate = useInvalidateTargets(project.id);
  const approve = useMutation({
    mutationFn: () => api.post<Target[]>(`/projects/${project.id}/verify/letter/${documentId}/approve`),
    onSuccess: (verified) => {
      invalidate();
      toast("Letter approved", {
        tone: "success",
        description: `${verified.length} target${verified.length === 1 ? "" : "s"} verified.`,
      });
    },
    onError: (e) => toast("Can't approve", { tone: "error", description: (e as ApiError).message }),
  });
  const shown = targets.slice(0, 4).map((t) => displayAddress(t.base_url));
  const more = targets.length - shown.length;
  return (
    <div className="flex flex-wrap items-center gap-3 px-3.5 py-3">
      <FileCheck2 className="size-4 shrink-0 text-fg-muted" aria-hidden />
      {/* At least 12rem for the words: on a phone the buttons go to the next line instead of squeezing them. */}
      <div className="min-w-0 flex-[1_1_12rem]">
        <div className="text-sm text-fg">
          Letter in review · covers {targets.length} target{targets.length === 1 ? "" : "s"}
          {uploader && <span className="text-fg-muted"> · uploaded by {uploader}</span>}
        </div>
        <div className="truncate font-mono text-2xs text-fg-subtle">
          {shown.join(", ")}
          {more > 0 && ` and ${more} more`}
        </div>
        {can("targets:verify") && !may && <div className="mt-0.5 text-xs text-fg-muted">{LETTER_REVIEWER}</div>}
      </div>
      <Button asChild size="sm" variant="ghost">
        <a href={`/api/documents/${documentId}`} target="_blank" rel="noreferrer">
          <FileText /> View letter
        </a>
      </Button>
      {can("targets:verify") && (
        <Button
          size="sm"
          variant="primary"
          disabled={!may}
          loading={approve.isPending}
          onClick={() => approve.mutate()}
        >
          <Check /> Approve for all
        </Button>
      )}
    </div>
  );
}
