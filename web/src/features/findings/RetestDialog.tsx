import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Paperclip, X } from "lucide-react";
import { useRef, useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, Segmented } from "@/components/ui";
import { api, type ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import { TextArea } from "./fields";
import { statusName } from "./lifecycle";
import {
  OUTCOME,
  outcomeEffect,
  RETEST_FILES,
  RETEST_NOTE_MAX,
  RETEST_NOTE_MIN,
  useRetestOptions,
  type RetestOutcome,
  type RetestRecord,
} from "./retests";
import { invalidateFindings } from "./useFindingActions";
import { ATTACHMENT_ACCEPT, ATTACHMENT_MAX_MB, fileSize, shownTitle } from "./work";

const OUTCOMES = (Object.keys(OUTCOME) as RetestOutcome[]).map((value) => ({ value, label: OUTCOME[value].label }));

/** Record a retest a person did by hand: what it came to, what was done, and
 *  files as its evidence. Its outcome moves the finding as an engine's retest
 *  does, where a person may move it so. `roundId` names the retest round it
 *  answers. */
export function RetestDialog({
  finding: f,
  roundId,
  onClose,
}: {
  finding: Pick<Finding, "id" | "title" | "title_override" | "status">;
  roundId?: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const options = useRetestOptions(f.id);
  const [outcome, setOutcome] = useState<RetestOutcome>("fixed");
  const [note, setNote] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const picker = useRef<HTMLInputElement>(null);
  const effect = outcomeEffect(f.status, outcome, options.data);
  const words = note.trim();

  const record = useMutation({
    mutationFn: () =>
      api.postFiles<RetestRecord>(
        `/findings/${f.id}/retests`,
        { outcome, note: words, ...(roundId ? { round_id: roundId } : {}) },
        files,
      ),
    onSuccess: (r) => {
      invalidateFindings(qc, f.id);
      void qc.invalidateQueries({ queryKey: ["finding", f.id, "attachments"] });
      void qc.invalidateQueries({ queryKey: ["retest-round"] });
      const moved = r.status_after && r.status_after !== r.status_before;
      toast("Retest recorded", {
        tone: "success",
        description: moved ? `Now ${statusName(r.status_after as Finding["status"])}` : undefined,
      });
      onClose();
    },
    onError: (e) => toast("Couldn't record the retest", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title="Record a retest"
        description={shownTitle(f)}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={words.length < RETEST_NOTE_MIN || effect.refused}
              loading={record.isPending}
              onClick={() => record.mutate()}
            >
              Record retest
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Segmented label="Outcome" value={outcome} onChange={setOutcome} options={OUTCOMES} />
            {effect.hint && (
              <p className={effect.refused ? "text-xs text-danger" : "text-xs text-fg-muted"}>{effect.hint}</p>
            )}
          </div>
          <Field
            id="retest-note"
            label="What was done"
            hint="Required · kept on record with your name"
            tip="Say how the retest was done and what was answered: the request, the account, what came back."
          >
            <TextArea
              id="retest-note"
              rows={4}
              maxLength={RETEST_NOTE_MAX}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
          <Field
            id="retest-files"
            label="Evidence"
            hint={`Optional · up to ${RETEST_FILES} files, ${ATTACHMENT_MAX_MB} MB each`}
            tip="The files are attached to the finding, marked as this retest's: PNG or JPEG pictures, PDF, plain text, or a HAR recording."
          >
            <div className="space-y-1.5">
              <input
                ref={picker}
                id="retest-files"
                type="file"
                multiple
                accept={ATTACHMENT_ACCEPT}
                className="sr-only"
                onChange={(e) => {
                  const picked = Array.from(e.target.files ?? []);
                  setFiles((had) => [...had, ...picked].slice(0, RETEST_FILES));
                  e.target.value = "";
                }}
              />
              {files.length > 0 && (
                <ul className="space-y-1">
                  {files.map((file, i) => (
                    <li key={`${file.name}-${i}`} className="flex items-center justify-between gap-2 text-xs">
                      <span className="min-w-0 truncate font-mono text-fg">{file.name}</span>
                      <span className="flex shrink-0 items-center gap-1 text-fg-muted">
                        {fileSize(file.size)}
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          aria-label={`Remove ${file.name}`}
                          onClick={() => setFiles((had) => had.filter((_f, j) => j !== i))}
                        >
                          <X />
                        </Button>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
              <Button
                size="sm"
                variant="secondary"
                disabled={files.length >= RETEST_FILES}
                onClick={() => picker.current?.click()}
              >
                <Paperclip /> Add a file
              </Button>
              {/* What leaks stays on the screen: a file is not evidence text. */}
              <p className="text-xs text-fg-muted">
                A file is kept as it is: sessions and passwords inside it are not masked.
              </p>
            </div>
          </Field>
        </div>
      </DialogContent>
    </Dialog>
  );
}
