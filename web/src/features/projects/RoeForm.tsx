import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FileText, Upload } from "lucide-react";
import { useRef, useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, Input } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { toast } from "@/lib/toast";
import type { Project } from "@/lib/types";
import { invalidateProject } from "./queries";

function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

/** The signed Rules of Engagement as one form: the document, who signed it
 *  and the date, saved together with one Save. A document already on file is
 *  replaced only once confirmed: the destructive grant was given against it.
 *  `row`: on one line (a draft's To activate); `stack`: one under the other
 *  (Settings), with the document's size and fingerprint. */
export function RoeForm({ project: e, layout }: { project: Project; layout: "row" | "stack" }) {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [signer, setSigner] = useState(e.roe_signed_by);
  const [signedOn, setSignedOn] = useState(e.roe_signed_on ?? "");
  const [replacing, setReplacing] = useState(false);
  const id = `roe-${layout}`;

  const signerChanged = signer.trim() !== e.roe_signed_by || signedOn !== (e.roe_signed_on ?? "");
  const changed = !!file || signerChanged;

  const save = useMutation({
    mutationFn: async () => {
      if (file) {
        await api.put(`/projects/${e.id}/roe`, file);
        setFile(null);
      }
      if (signerChanged) {
        await api.patch<Project>(`/projects/${e.id}`, { roe_signed_by: signer.trim(), roe_signed_on: signedOn || null });
      }
    },
    onSuccess: () => {
      setReplacing(false);
      toast("Rules of Engagement saved", { tone: "success" });
    },
    onError: (err) => toast("Couldn't save the RoE", { tone: "error", description: (err as ApiError).message }),
    // What was saved before a failure is shown as it now stands.
    onSettled: () => invalidateProject(qc, e.id),
  });

  const onSave = () => {
    if (file && e.roe_document) setReplacing(true);
    else save.mutate();
  };

  const picker = (
    <input
      ref={fileRef}
      type="file"
      accept=".pdf,.png,.jpg,.jpeg,.txt"
      className="hidden"
      aria-label="The signed Rules of Engagement"
      onChange={(ev) => {
        const f = ev.target.files?.[0];
        if (f) setFile(f);
        // Cleared so choosing the same file again still fires.
        ev.target.value = "";
      }}
    />
  );
  const pick = () => fileRef.current?.click();

  const document = file ? (
    <div className="flex min-w-0 items-center gap-2 text-sm">
      <FileText className="size-3.5 shrink-0 text-fg-muted" aria-hidden />
      <span className="min-w-0 truncate text-fg" title={file.name}>
        {file.name}
      </span>
      <Button size="sm" variant="ghost" onClick={pick} aria-label="Choose another file">
        Change
      </Button>
    </div>
  ) : e.roe_document ? (
    layout === "stack" ? (
      <div className="space-y-2">
        <a
          href={`/api/documents/${e.roe_document.id}`}
          className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 hover:border-border-strong"
        >
          <FileText className="size-4 shrink-0 text-fg-muted" />
          <div className="min-w-0 flex-1">
            <div className="truncate text-sm text-fg">{e.roe_document.filename}</div>
            <div className="font-mono text-2xs text-fg-subtle">
              {fmtBytes(e.roe_document.size)} · sha256 {e.roe_document.sha256.slice(0, 12)}…
            </div>
          </div>
        </a>
        <Button variant="secondary" size="sm" className="w-full" onClick={pick}>
          <Upload /> Replace document…
        </Button>
      </div>
    ) : (
      <div className="flex min-w-0 items-center gap-1">
        <a
          href={`/api/documents/${e.roe_document.id}`}
          className="flex min-w-0 items-center gap-1.5 text-sm text-fg underline-offset-2 hover:underline"
        >
          <FileText className="size-3.5 shrink-0 text-fg-muted" />
          <span className="truncate">{e.roe_document.filename}</span>
        </a>
        <Button size="sm" variant="ghost" onClick={pick}>
          Replace…
        </Button>
      </div>
    )
  ) : (
    <Button variant="secondary" size="sm" className={cn(layout === "stack" && "w-full")} onClick={pick}>
      <Upload /> Upload the signed RoE
    </Button>
  );

  return (
    <div
      className={cn(
        layout === "row"
          ? "grid gap-3 rounded-[var(--radius-md)] border border-dashed border-border-strong p-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_10rem_auto] sm:items-end"
          : "space-y-3",
      )}
    >
      {picker}
      <div className={cn("min-w-0", layout === "row" && "sm:self-end sm:pb-0.5")}>{document}</div>
      <div className={cn(layout === "stack" && "space-y-2 border-t border-border pt-3")}>
        <Field id={`${id}-signer`} label="Signed by">
          <Input
            id={`${id}-signer`}
            placeholder="Name, title"
            maxLength={200}
            value={signer}
            onChange={(ev) => setSigner(ev.target.value)}
          />
        </Field>
        {layout === "stack" && (
          <Field id={`${id}-date`} label="Signed on">
            <Input id={`${id}-date`} type="date" value={signedOn} onChange={(ev) => setSignedOn(ev.target.value)} />
          </Field>
        )}
      </div>
      {layout === "row" && (
        <Field id={`${id}-date`} label="Signed on">
          <Input id={`${id}-date`} type="date" value={signedOn} onChange={(ev) => setSignedOn(ev.target.value)} />
        </Field>
      )}
      <Button
        size="sm"
        variant={layout === "row" ? "primary" : "secondary"}
        className={cn(layout === "stack" && "w-full")}
        disabled={!changed}
        loading={save.isPending && !replacing}
        onClick={onSave}
      >
        Save
      </Button>

      <Dialog open={replacing} onOpenChange={(o) => !save.isPending && setReplacing(o)}>
        <DialogContent
          title="Replace the Rules of Engagement?"
          description={
            e.roe_document && file ? (
              <>
                {file.name} replaces {e.roe_document.filename}.
              </>
            ) : undefined
          }
          footer={
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button size="sm" variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
                Replace the RoE
              </Button>
            </>
          }
        >
          {e.allow_destructive ? (
            <p role="note" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              Destructive testing is switched off: it was granted against the document on file. Grant it again if
              the new RoE authorizes it.
            </p>
          ) : (
            <p className="text-sm text-fg-muted">The audit log records the replacement.</p>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
