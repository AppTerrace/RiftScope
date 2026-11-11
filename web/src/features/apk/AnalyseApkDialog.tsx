import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileUp } from "lucide-react";
import { useRef, useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Spinner,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { ApkAnalysisDetail } from "@/lib/types_apk";
import type { TargetRow } from "@/lib/types_ext";

/** Pick the target an app belongs to and the APK to analyse. The analysis is
 *  filed with that target, where its findings are triaged. */
export function AnalyseApkDialog({
  open,
  onOpenChange,
  onAnalysed,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onAnalysed: (analysis: ApkAnalysisDetail) => void;
}) {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [targetId, setTargetId] = useState("");
  const [file, setFile] = useState<File | null>(null);

  const targets = useQuery({
    queryKey: ["targets"],
    queryFn: () => api.get<TargetRow[]>("/targets"),
    enabled: open,
  });

  const analyse = useMutation({
    mutationFn: () => api.postFile<ApkAnalysisDetail>(`/targets/${targetId}/apk`, file!),
    onSuccess: (a) => {
      qc.invalidateQueries({ queryKey: ["apk"] });
      // What it found belongs with its target's findings straight away.
      qc.invalidateQueries({ queryKey: ["target", a.target_id, "findings"] });
      qc.invalidateQueries({ queryKey: ["audit", "target", a.target_id] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.setQueryData(["apk", a.id], a);
      setFile(null);
      const n = a.findings_total;
      toast(`Analysed ${a.app_label || a.package}`, {
        tone: a.partial_reason ? "default" : "success",
        description:
          `${n} finding${n === 1 ? "" : "s"}, ${a.findings_new} new` +
          (a.findings_reopened ? `, ${a.findings_reopened} reopened` : "") +
          (a.partial_reason ? " — some checks could not look at everything" : ""),
      });
      onAnalysed(a);
    },
    onError: (e) => toast("Couldn't analyse this file", { tone: "error", description: (e as ApiError).message }),
  });

  const none = targets.data?.length === 0;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        // An upload in flight is not abandoned by a stray click outside.
        if (!o && analyse.isPending) return;
        onOpenChange(o);
      }}
    >
      <DialogContent
        style={{ maxWidth: "32rem" }}
        title="Analyse an APK"
        description="The file is read here and not kept. Nothing is installed, run or sent to the target."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm" disabled={analyse.isPending}>
                Cancel
              </Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={!targetId || !file}
              loading={analyse.isPending}
              onClick={() => analyse.mutate()}
            >
              Analyse
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field
            id="apk-target"
            label="Target"
            hint={
              none
                ? "There is no target yet: an app is analysed for a target, so add one in a project first."
                : "The backend this app talks to. The app's findings are filed with it."
            }
          >
            <Select value={targetId} onValueChange={setTargetId} disabled={none || analyse.isPending}>
              <SelectTrigger id="apk-target">
                <SelectValue placeholder={targets.isPending ? "Loading targets…" : "Select a target"} />
              </SelectTrigger>
              <SelectContent>
                {(targets.data ?? []).map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    {t.hostname}
                    {t.label ? ` (${t.label})` : ""} · {t.project_name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          <Field id="apk-file" label="APK file">
            <input
              ref={fileRef}
              id="apk-file"
              type="file"
              accept=".apk,application/vnd.android.package-archive"
              className="sr-only"
              disabled={analyse.isPending}
              onChange={(e) => {
                setFile(e.target.files?.[0] ?? null);
                e.target.value = ""; // the same file can be picked again
              }}
            />
            <div className="flex items-center gap-2">
              <Button size="sm" variant="secondary" disabled={analyse.isPending} onClick={() => fileRef.current?.click()}>
                <FileUp /> {file ? "Choose another" : "Choose file"}
              </Button>
              <span className="min-w-0 truncate font-mono text-xs text-fg-muted">
                {file ? `${file.name} · ${(file.size / 1048576).toFixed(1)} MB` : "No file chosen"}
              </span>
            </div>
          </Field>

          {analyse.isPending && (
            <div role="status" className="flex items-center gap-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 text-xs text-fg-muted">
              <Spinner />
              <span>Uploading and analysing — a large app can take a minute.</span>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
