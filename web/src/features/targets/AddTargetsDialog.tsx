import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, FileCheck2, Plus } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";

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
import { useAuth } from "@/features/auth/useAuth";
import { licenseName, neededLabel } from "@/features/licensing/editions";
import { ENTITLEMENTS_KEY, useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { displayAddress } from "@/lib/format";
import { TARGET_TYPE } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import type { Project, TargetBulkOutcome, TargetBulkResult, TargetBulkRow, TargetType } from "@/lib/types";
import type { ApkAnalysisDetail } from "@/lib/types_apk";
import { uploadInPieces, type UploadProgress } from "@/lib/upload";
import { VerifyWithLetterDialog } from "./SharedLetter";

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
 *  analysed on the spot and becomes a target named after the app's package.
 *
 *  Opened from a project's page it adds to that `project`; from the Targets
 *  page the project is its first field, chosen from `projects`. Once targets
 *  are added it ends on how to verify them: one letter for them all, or one by
 *  one — none can be scanned until then. */
export function AddTargetsDialog({
  project: fixed,
  projects = [],
  projectsPending = false,
  open: openProp,
  onOpenChange,
  trigger,
  showProject = false,
}: {
  /** The project they go to; without it, they go to one of `projects`. */
  project?: Project;
  /** The projects to choose from, when no `project` is given. */
  projects?: Project[];
  projectsPending?: boolean;
  /** Opened from elsewhere (the Targets page) instead of by its own button. */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** The button that opens it; null for none. */
  trigger?: ReactNode | null;
  /** Name the project in the dialog: it was chosen outside the project's page. */
  showProject?: boolean;
}) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [openState, setOpenState] = useState(false);
  const open = openProp ?? openState;
  const setOpen = (o: boolean) => {
    if (openProp === undefined) setOpenState(o);
    onOpenChange?.(o);
  };
  // One project to choose is chosen already.
  const [chosenId, setChosenId] = useState("");
  const project =
    fixed ?? projects.find((p) => p.id === chosenId) ?? (projects.length === 1 ? projects[0]! : null);
  // What was added, once it is: the dialog then asks how to verify them.
  const [added, setAdded] = useState<{ rows: TargetBulkRow[]; skipped: number } | null>(null);
  const [oneByOne, setOneByOne] = useState(false);
  const [letterFor, setLetterFor] = useState<{ project: Project; rows: TargetBulkRow[] } | null>(null);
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
    mutationFn: () => api.post<TargetBulkResult>(`/projects/${project!.id}/targets/bulk`, body(true)),
  });
  const create = useMutation({
    mutationFn: () => api.post<TargetBulkResult>(`/projects/${project!.id}/targets/bulk`, body(false)),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["project-targets", project!.id] });
      qc.invalidateQueries({ queryKey: ["targets"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // active targets in use
      setAdded({
        rows: r.rows.filter((row) => row.outcome === "created" && row.target_id),
        skipped: r.rows.length - r.created,
      });
    },
  });

  const addApp = useMutation({
    mutationFn: () => uploadInPieces<ApkAnalysisDetail>("apk", `/projects/${project!.id}/apk`, apk!, setProgress),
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
  const projectId = project?.id;
  useEffect(() => {
    window.clearTimeout(timer.current);
    if (!open || mobile || !projectId || entries === 0 || tooMany) {
      resetPreview();
      return;
    }
    timer.current = window.setTimeout(() => runPreview(), PREVIEW_DEBOUNCE_MS);
    return () => window.clearTimeout(timer.current);
  }, [open, mobile, projectId, text, type, scheme, entries, tooMany, runPreview, resetPreview]);

  function close() {
    setOpen(false);
    setText("");
    setApk(null);
    setAdded(null);
    setOneByOne(false);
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
    if (!project) return;
    if (mobile) {
      if (apk && !addApp.isPending) addApp.mutate();
    } else if (ready) create.mutate();
  }

  const dialog = added && project ? (
    <Dialog open={open} onOpenChange={(o) => (o ? setOpen(true) : close())}>
      {trigger === undefined ? (
        <Button variant="primary" size="sm" onClick={() => setOpen(true)}>
          <Plus /> Add targets
        </Button>
      ) : (
        trigger
      )}
      <AddedTargets
        project={project}
        rows={added.rows}
        skipped={added.skipped}
        oneByOne={oneByOne}
        canVerify={can("targets:verify")}
        onOneByOne={() => setOneByOne(true)}
        onLetter={() => {
          setLetterFor({ project, rows: added.rows });
          close();
        }}
        onDone={close}
      />
    </Dialog>
  ) : (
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
        dirty={text.trim() !== ""}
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
              <Button
                type="submit"
                form="add-targets"
                size="sm"
                variant="primary"
                disabled={!apk || !project}
                loading={addApp.isPending}
              >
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
          {!fixed && (
            <Field
              id="bt-project"
              label="Project"
              hint={!projectsPending && projects.length === 0 ? "No project is open." : undefined}
            >
              <Select
                value={project?.id ?? ""}
                onValueChange={setChosenId}
                disabled={addApp.isPending || create.isPending}
              >
                <SelectTrigger id="bt-project">
                  <SelectValue placeholder={projectsPending ? "Loading…" : "Choose a project"} />
                </SelectTrigger>
                <SelectContent>
                  {projects.map((p) => (
                    <SelectItem key={p.id} value={p.id} hint={p.status === "draft" ? "Draft" : p.organization_name}>
                      {p.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          {fixed && showProject && (
            <p className="text-sm text-fg-muted">
              To <span className="font-medium text-fg">{fixed.name}</span>
              {fixed.organization_name && ` · ${fixed.organization_name}`}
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

  return (
    <>
      {dialog}
      {letterFor && (
        <VerifyWithLetterDialog
          project={letterFor.project}
          targets={letterFor.rows.map((r) => ({ id: r.target_id!, base_url: r.base_url ?? r.input, label: r.label }))}
          open
          onOpenChange={(o) => !o && setLetterFor(null)}
          onDone={() => setLetterFor(null)}
        />
      )}
    </>
  );
}

/** Where adding targets ends: what was added, and how to verify it — one
 *  signed letter for them all, or each on its own page. */
function AddedTargets({
  project,
  rows,
  skipped,
  oneByOne,
  canVerify,
  onOneByOne,
  onLetter,
  onDone,
}: {
  project: Project;
  rows: TargetBulkRow[];
  skipped: number;
  oneByOne: boolean;
  canVerify: boolean;
  onOneByOne: () => void;
  onLetter: () => void;
  onDone: () => void;
}) {
  const n = rows.length;
  const these = n === 1 ? "this one" : `these ${n.toLocaleString()}`;
  return (
    <DialogContent
      className="max-w-lg"
      title={`Added ${n.toLocaleString()} target${n === 1 ? "" : "s"}`}
      description={
        <>
          To <span className="font-medium text-fg">{project.name}</span>
          {skipped > 0 && ` · ${skipped.toLocaleString()} line${skipped === 1 ? "" : "s"} skipped`}
        </>
      }
      footer={
        <>
          <Button size="sm" onClick={onDone}>
            {canVerify && n > 0 && !oneByOne ? "Later" : "Done"}
          </Button>
          {canVerify && n > 0 && !oneByOne && (
            <>
              <Button size="sm" onClick={onOneByOne}>
                One by one
              </Button>
              <Button size="sm" variant="primary" onClick={onLetter}>
                <FileCheck2 /> Verify {these} with one letter
              </Button>
            </>
          )}
        </>
      }
    >
      <div className="space-y-3">
        {n > 0 && (
          <p className="text-sm text-fg">
            {n === 1 ? "It can't" : "None can"} be scanned until {n === 1 ? "its" : "each one's"} ownership is
            verified.
          </p>
        )}
        <ul
          aria-label="Added"
          className="max-h-64 divide-y divide-border overflow-y-auto rounded-[var(--radius-md)] border border-border"
        >
          {rows.map((r) => (
            <li key={r.target_id} className="flex items-center justify-between gap-3 px-3 py-1.5 text-xs">
              <span className="min-w-0">
                <span className="block truncate font-mono text-fg">{displayAddress(r.base_url ?? r.input)}</span>
                {r.label && <span className="block truncate text-fg-subtle">{r.label}</span>}
              </span>
              {oneByOne && (
                <Button asChild size="sm" variant="ghost">
                  <Link
                    to={`${targetPath(project.id, r.target_id!)}?tab=settings`}
                    aria-label={`Verify ${r.label || displayAddress(r.base_url ?? r.input)}`}
                    onClick={onDone}
                  >
                    Verify
                  </Link>
                </Button>
              )}
            </li>
          ))}
        </ul>
      </div>
    </DialogContent>
  );
}
