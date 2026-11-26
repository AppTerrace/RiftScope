import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Plus } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  inputClass,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Spinner,
  UploadStatus,
} from "@/components/ui";
import { apkAnalysed } from "@/features/apk/analysed";
import { ApkFileField } from "@/features/apk/ApkFileField";
import { licenseName, neededLabel } from "@/features/licensing/editions";
import { ENTITLEMENTS_KEY, useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { TARGET_TYPE } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import { toast } from "@/lib/toast";
import type { Project, TargetBulkOutcome, TargetBulkResult, TargetType } from "@/lib/types";
import type { ApkAnalysisDetail } from "@/lib/types_apk";
import { uploadInPieces, type UploadProgress } from "@/lib/upload";

/** Matches the API's per-paste limit. */
const MAX_LINES = 256;
const PREVIEW_DEBOUNCE_MS = 400;

const OUTCOME: Record<TargetBulkOutcome, { label: string; tone: "accent" | "outline" | "danger" }> = {
  ok: { label: "Ready to add", tone: "accent" },
  created: { label: "Added", tone: "accent" },
  duplicate: { label: "Repeated", tone: "outline" },
  exists: { label: "Already here", tone: "outline" },
  invalid: { label: "Invalid", tone: "danger" },
};

type Scheme = "https" | "http";

function entryLines(text: string): string[] {
  return text.split(/\r?\n/);
}

/** Add targets to a project, by type.
 *
 *  Web apps, APIs and hosts are pasted, many at once: IPs, IP:port, hostnames
 *  or URLs, one per line, each optionally followed by a label. The API checks
 *  every line first (a dry run) so the preview shows exactly what will be added
 *  and what will be skipped.
 *
 *  A network range is pasted the same way, as a CIDR per line; it has no
 *  scheme, so none is asked.
 *
 *  A mobile app has no address: it is added by uploading its APK, which is
 *  analysed on the spot and becomes a target named after the app's package. */
export function AddTargetsDialog({
  project,
  open: openProp,
  onOpenChange,
  trigger,
  showProject = false,
}: {
  project: Project;
  /** Opened from elsewhere (the Targets page's project menu) instead of by its own button. */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** The button that opens it; null for none. */
  trigger?: ReactNode | null;
  /** Name the project in the dialog: it was chosen outside the project's page. */
  showProject?: boolean;
}) {
  const qc = useQueryClient();
  const [openState, setOpenState] = useState(false);
  const open = openProp ?? openState;
  const setOpen = (o: boolean) => {
    if (openProp === undefined) setOpenState(o);
    onOpenChange?.(o);
  };
  const [type, setType] = useState<TargetType>("web_app");
  const [scheme, setScheme] = useState<Scheme>("https");
  const [text, setText] = useState("");
  const [apk, setApk] = useState<File | null>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const navigate = useNavigate();
  const timer = useRef<number | undefined>(undefined);
  const mobile = type === "mobile_app";
  const range = type === "network_range";
  const ent = useEntitlements();
  // A mobile app is analysed only with Enterprise or the Mobile add-on.
  const mobileNeeds = ent.needs("mobile");
  const targetLimit = ent.limit("active_targets");

  const lines = useMemo(() => entryLines(text), [text]);
  const entries = lines.filter((l) => l.trim() && !l.trim().startsWith("#")).length;
  const tooMany = entries > MAX_LINES;

  const body = (dryRun: boolean) => ({ type, default_scheme: scheme, lines, dry_run: dryRun });
  const preview = useMutation({
    mutationFn: () => api.post<TargetBulkResult>(`/projects/${project.id}/targets/bulk`, body(true)),
  });
  const create = useMutation({
    mutationFn: () => api.post<TargetBulkResult>(`/projects/${project.id}/targets/bulk`, body(false)),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["project-targets", project.id] });
      qc.invalidateQueries({ queryKey: ["targets"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // active targets in use
      const skipped = r.rows.length - r.created;
      toast(`Added ${r.created} target${r.created === 1 ? "" : "s"}`, {
        tone: "success",
        description: skipped
          ? `${skipped} line${skipped === 1 ? "" : "s"} skipped. Verify ownership before marking targets ready.`
          : "Verify ownership before marking them ready.",
      });
      close();
    },
  });

  const addApp = useMutation({
    mutationFn: () => uploadInPieces<ApkAnalysisDetail>("apk", `/projects/${project.id}/apk`, apk!, setProgress),
    onSettled: () => setProgress(null),
    onSuccess: (a) => {
      apkAnalysed(qc, a);
      close();
      // Straight to the app's page, where the build and its findings are.
      navigate(targetPath(a.project_id, a.target_id));
    },
  });

  // Re-check the paste shortly after typing stops, so the preview tracks the text.
  const { mutate: runPreview, reset: resetPreview } = preview;
  useEffect(() => {
    window.clearTimeout(timer.current);
    if (!open || mobile || entries === 0 || tooMany) {
      resetPreview();
      return;
    }
    timer.current = window.setTimeout(() => runPreview(), PREVIEW_DEBOUNCE_MS);
    return () => window.clearTimeout(timer.current);
  }, [open, mobile, text, type, scheme, entries, tooMany, runPreview, resetPreview]);

  function close() {
    setOpen(false);
    setText("");
    setApk(null);
    preview.reset();
    create.reset();
    addApp.reset();
  }

  const rows = preview.data?.rows ?? [];
  const addable = rows.filter((r) => r.outcome === "ok").length;
  // The preview does not count against the limit; adding does, all or nothing.
  const room = targetLimit ? Math.max(0, targetLimit.max - targetLimit.used) : null;
  const overLimit = !mobile && room !== null && addable > room;
  // The preview is stale while a re-check is pending; don't let a submit act on it.
  const ready = !preview.isPending && preview.isSuccess && addable > 0;

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (mobile) {
      if (apk && !addApp.isPending) addApp.mutate();
    } else if (ready) create.mutate();
  }

  return (
    // An upload in flight is not abandoned by a stray click outside.
    <Dialog open={open} onOpenChange={(o) => (o ? setOpen(true) : addApp.isPending ? undefined : close())}>
      {trigger === undefined ? (
        <Button variant="primary" size="sm" onClick={() => setOpen(true)}>
          <Plus /> Add targets
        </Button>
      ) : (
        trigger
      )}
      <DialogContent
        className="max-w-2xl"
        title="Add targets"
        description={
          mobile
            ? "Upload the app's APK (Android) or IPA (iOS). It is analysed here — never installed or run — and becomes a target named after its package or bundle identifier."
            : range
              ? "Paste one range per line. Each starts unverified: nothing can act on it until a signed authorization letter that names it is approved."
              : "Paste one target per line. Each starts unverified: nothing can act on it until ownership is proven."
        }
        footer={
          <>
            <span className="mr-auto text-xs text-fg-subtle tabular-nums">
              {mobile
                ? null
                : tooMany
                ? `${entries} lines; the limit is ${MAX_LINES} per paste`
                : entries > 0
                  ? `${entries} line${entries === 1 ? "" : "s"}`
                  : null}
            </span>
            <DialogClose asChild>
              <Button size="sm" disabled={addApp.isPending}>
                Cancel
              </Button>
            </DialogClose>
            {mobile ? (
              <Button type="submit" form="add-targets" size="sm" variant="primary" disabled={!apk} loading={addApp.isPending}>
                Add mobile app
              </Button>
            ) : (
              <Button type="submit" form="add-targets" size="sm" variant="primary" disabled={!ready} loading={create.isPending}>
                {addable > 0 ? `Add ${addable} target${addable === 1 ? "" : "s"}` : "Add targets"}
              </Button>
            )}
          </>
        }
      >
        <form id="add-targets" className="space-y-4" onSubmit={onSubmit}>
          {showProject && (
            <p className="text-sm text-fg-muted">
              To <span className="font-medium text-fg">{project.name}</span>
              {project.organization_name && ` · ${project.organization_name}`}
            </p>
          )}
          <div className="flex flex-wrap items-end gap-4">
            <Field id="bt-type" label="Type">
              <div className="w-40">
                {/* Not while an APK is on its way: the upload would go on out of sight. */}
                <Select value={type} onValueChange={(v) => setType(v as TargetType)} disabled={addApp.isPending}>
                  <SelectTrigger id="bt-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(Object.keys(TARGET_TYPE) as TargetType[]).map((t) =>
                      t === "mobile_app" && mobileNeeds ? (
                        <SelectItem key={t} value={t} disabled hint={`Needs ${neededLabel("mobile", mobileNeeds)}`}>
                          {TARGET_TYPE[t]}
                        </SelectItem>
                      ) : (
                        <SelectItem key={t} value={t}>
                          {TARGET_TYPE[t]}
                        </SelectItem>
                      ),
                    )}
                  </SelectContent>
                </Select>
              </div>
            </Field>
            {!mobile && !range && (
            <div className="space-y-1.5">
              <div className="text-sm font-medium text-fg">Scheme for bare IPs and hosts</div>
              <Segmented<Scheme>
                label="Scheme for bare IPs and hosts"
                value={scheme}
                onChange={setScheme}
                options={[
                  { value: "https", label: "https://" },
                  { value: "http", label: "http://" },
                ]}
              />
            </div>
            )}
          </div>
          {mobile && (
            <>
              <ApkFileField
                id="bt-apk"
                file={apk}
                onChange={setApk}
                disabled={addApp.isPending}
                hint="An Android APK or an iOS IPA"
                tip="If this project already has the app, the upload is analysed as its next build."
              />
              {addApp.isPending && (
                <UploadStatus
                  progress={progress}
                  after="Analysing — a large app can take a minute."
                  className="rounded-[var(--radius-md)] border border-border"
                />
              )}
              {addApp.isError && (
                <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                  {(addApp.error as ApiError).message}
                </p>
              )}
            </>
          )}
          {!mobile && (
          <>
          <Field
            id="bt-lines"
            label={range ? "Ranges" : "Targets"}
            hint={
              range
                ? "One IPv4 range in CIDR form per line, optionally followed by a label"
                : "An IP, IP:port, hostname or full URL per line, optionally followed by a label"
            }
            tip={
              range
                ? "Each range is the network's own address, /22 or longer (at most 1024 addresses). Lines starting with # are ignored."
                : "Lines starting with # are ignored."
            }
          >
            <textarea
              id="bt-lines"
              rows={8}
              spellCheck={false}
              className={cn(inputClass, "h-auto min-h-40 resize-y py-2 font-mono text-xs leading-5")}
              placeholder={
                range
                  ? "10.0.0.0/24  Office LAN\n192.168.10.0/26"
                  : "10.0.0.5  db-server\n10.0.0.6:8443\n203.0.113.9  Edge proxy\nhttps://api.example.com"
              }
              value={text}
              onChange={(ev) => setText(ev.target.value)}
            />
          </Field>

          {(rows.length > 0 || preview.isPending || preview.isError) && (
            <div className="rounded-[var(--radius-md)] border border-border">
              <div className="flex items-center justify-between border-b border-border px-3 py-2">
                <span className="label-mono">Preview</span>
                {preview.isPending ? (
                  <Spinner />
                ) : (
                  <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                    {addable} to add · {rows.length - addable} skipped
                  </span>
                )}
              </div>
              {preview.isError ? (
                <p role="alert" className="px-3 py-2 text-sm text-danger">
                  {(preview.error as ApiError).message}
                </p>
              ) : (
                <ul
                  className={cn("max-h-64 divide-y divide-border overflow-y-auto", preview.isPending && "opacity-60")}
                >
                  {rows.map((r) => {
                    const o = OUTCOME[r.outcome];
                    return (
                      <li key={r.line} className="flex items-start gap-3 px-3 py-1.5 text-xs">
                        <span className="w-6 shrink-0 pt-0.5 text-right font-mono text-2xs text-fg-subtle tabular-nums">
                          {r.line}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="truncate font-mono text-fg">{r.base_url ?? r.input}</div>
                          {r.label && <div className="truncate text-fg-subtle">{r.label}</div>}
                          {r.message && <div className="text-fg-muted">{r.message}</div>}
                          {r.warning && (
                            <div className="flex items-start gap-1 text-fg-muted">
                              <AlertTriangle className="mt-0.5 size-3 shrink-0 text-danger" />
                              {r.warning}
                            </div>
                          )}
                        </div>
                        <Badge tone={o.tone} className="shrink-0">
                          {o.label}
                        </Badge>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}

          {overLimit && targetLimit && (
            <p role="status" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
              {ent.data ? licenseName(ent.data) : "This edition"} allows {targetLimit.max} active targets and{" "}
              {targetLimit.used} are in use:{" "}
              {room === 0 ? "no more can be added" : `${room} more can be added`}. Closing a project frees its targets.
            </p>
          )}
          {create.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(create.error as ApiError).message}
            </p>
          )}
          </>
          )}
        </form>
      </DialogContent>
    </Dialog>
  );
}
