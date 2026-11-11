import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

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
  UploadStatus,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Project } from "@/lib/types";
import type { ApkAnalysisDetail, ApkEngines } from "@/lib/types_apk";
import { uploadInPieces, type UploadProgress } from "@/lib/upload";
import { apkAnalysed } from "./analysed";
import { ApkFileField } from "./ApkFileField";

/** Pick the project an app belongs to and the APK to analyse. The app becomes
 *  a mobile app target of that project — or, if the project already has it,
 *  this is its next build. */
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
  const [projectId, setProjectId] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);

  // What the deep analysis can run here decides what is said about the file.
  const engines = useQuery({
    queryKey: ["apk-engines"],
    queryFn: () => api.get<ApkEngines>("/system/apk-engines"),
    enabled: open,
    staleTime: 60_000,
  });
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: open,
  });
  // Targets of a closed project are frozen.
  const choices = (projects.data ?? []).filter((p) => p.status !== "closed");

  const analyse = useMutation({
    mutationFn: () => uploadInPieces<ApkAnalysisDetail>("apk", `/projects/${projectId}/apk`, file!, setProgress),
    onSettled: () => setProgress(null),
    onSuccess: (a) => {
      apkAnalysed(qc, a);
      setFile(null);
      onAnalysed(a);
    },
    onError: (e) => toast("Couldn't analyse this file", { tone: "error", description: (e as ApiError).message }),
  });

  const none = projects.isSuccess && choices.length === 0;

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
        description={
          "The app is never installed or run. The file is kept only while it is analysed" +
          (engines.data?.mobsf.configured ? ", and is sent to this installation's MobSF for that." : ".")
        }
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
              disabled={!projectId || !file}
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
            id="apk-project"
            label="Project"
            hint={
              none
                ? "There is no open project yet: an app is a target of a project, so create one first."
                : "The app becomes a mobile app target of this project. If the project already has the app, this is its next build."
            }
          >
            <Select value={projectId} onValueChange={setProjectId} disabled={none || analyse.isPending}>
              <SelectTrigger id="apk-project">
                <SelectValue placeholder={projects.isPending ? "Loading projects…" : "Select a project"} />
              </SelectTrigger>
              <SelectContent>
                {choices.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name} · {p.organization_name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          <ApkFileField id="apk-file" file={file} onChange={setFile} disabled={analyse.isPending} />

          {analyse.isPending && (
            <UploadStatus
              progress={progress}
              after="Analysing — a large app can take a minute."
              className="rounded-[var(--radius-md)] border border-border"
            />
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
