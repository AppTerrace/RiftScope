import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Sparkles, Trash2 } from "lucide-react";
import { useState } from "react";

import { useUnsavedChanges } from "@/components/layout/useUnsavedChanges";
import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  InfoTip,
  Input,
  inputClass,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dayTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { ReportLang } from "@/lib/types";
import {
  MAX_REPORT_TEXT,
  REPORT_SECTIONS,
  SECTIONS,
  type ProjectTester,
  type ReportDraft,
  type ReportSection,
  type ReportText,
  type TesterCandidate,
} from "./content";
import { REPORT_LANGS, REPORT_LANGUAGE } from "./language";

const textKey = (projectId: string) => ["report-texts", projectId];
const testersKey = (projectId: string) => ["report-testers", projectId];

const area = cn(inputClass, "h-auto resize-y py-1.5 leading-5");

/** What people put into the project's reports: the three texts a person
 *  writes, and who tested. Each row says how it stands and opens its editor.
 *  For whoever generates reports. */
export function ReportContent({ projectId }: { projectId: string }) {
  const [editing, setEditing] = useState<ReportSection | "testers" | null>(null);
  const texts = useQuery({
    queryKey: textKey(projectId),
    queryFn: () => api.get<ReportText[]>(`/projects/${projectId}/report-texts`),
  });
  const testers = useQuery({
    queryKey: testersKey(projectId),
    queryFn: () => api.get<ProjectTester[]>(`/projects/${projectId}/testers`),
  });
  const written = (section: ReportSection) =>
    REPORT_LANGS.filter((lang) => texts.data?.some((t) => t.section === section && t.lang === lang));
  const count = testers.data?.length ?? 0;

  return (
    <div role="group" aria-label="Report content" className="border-t border-border">
      <div className="flex items-center gap-1.5 px-3.5 pt-2.5 pb-1">
        <span className="label-mono">Written by a person</span>
        <InfoTip label="About what a person writes">
          These are kept with the project, so a report generated again carries them. A report prints each text with
          the name of whoever saved it. Each is written once per report language.
        </InfoTip>
      </div>
      <ul className="divide-y divide-border">
        {texts.isPending && <li role="status" className="px-3.5 py-2 text-sm">Loading report text…</li>}
        {texts.isError && (
          <li role="alert" className="flex items-center justify-between gap-3 px-3.5 py-2 text-sm">
            Couldn’t load the saved report text.
            <Button size="sm" onClick={() => void texts.refetch()}>Retry</Button>
          </li>
        )}
        {texts.isSuccess && SECTIONS.map((section) => {
          const langs = written(section);
          const action = langs.length > 0 ? "Edit" : "Write";
          return (
            <li key={section} className="flex items-center justify-between gap-3 px-3.5 py-2">
              <span className="min-w-0 text-sm">
                <span className="font-medium text-fg">{REPORT_SECTIONS[section].label}</span>
                <span className="ml-2 text-fg-muted">
                  {langs.length > 0
                    ? `Written · ${langs.map((l) => REPORT_LANGUAGE[l]).join(", ")}`
                    : REPORT_SECTIONS[section].unwritten}
                </span>
              </span>
              <Button size="sm" onClick={() => setEditing(section)} aria-label={`${action} ${REPORT_SECTIONS[section].label}`}>
                {action}
              </Button>
            </li>
          );
        })}
        <li className="flex items-center justify-between gap-3 px-3.5 py-2">
          <span className="min-w-0 text-sm">
            <span className="font-medium text-fg">Testers</span>
            <span className="ml-2 text-fg-muted">{count > 0 ? `${count} listed` : "None listed"}</span>
          </span>
          <Button size="sm" onClick={() => setEditing("testers")} aria-label={count > 0 ? "Edit testers" : "Add testers"}>
            {count > 0 ? "Edit" : "Add"}
          </Button>
        </li>
      </ul>
      {editing && editing !== "testers" && texts.data && (
        <ReportTextDialog
          key={projectId}
          projectId={projectId}
          section={editing}
          texts={texts.data}
          failed={texts.isError}
          retry={() => void texts.refetch()}
          onClose={() => setEditing(null)}
        />
      )}
      {editing === "testers" && (
        <TestersDialog projectId={projectId} testers={testers.data ?? []} onClose={() => setEditing(null)} />
      )}
    </div>
  );
}

/** One section, in one language at a time. For the executive summary the
 *  reporter agent's approved draft can be taken as a start: it fills the box
 *  and nothing more — it is in no report until the person saves it. */
function ReportTextDialog({
  projectId,
  section,
  texts,
  failed,
  retry,
  onClose,
}: {
  projectId: string;
  section: ReportSection;
  texts: ReportText[];
  failed: boolean;
  retry: () => void;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  // A refetch can change the comparison copy, never the revision the author edited.
  const [baseline, setBaseline] = useState(texts);
  const saved = (l: ReportLang) => baseline.find((t) => t.section === section && t.lang === l);
  const [lang, setLang] = useState<ReportLang>("en");
  const [drafts, setDrafts] = useState<Record<ReportLang, string>>({
    en: saved("en")?.text ?? "",
    id: saved("id")?.text ?? "",
  });
  // The proposal a text was started from, per language, until it is saved.
  const [from, setFrom] = useState<Partial<Record<ReportLang, string>>>({});
  const current = saved(lang);
  const latest = texts.find((t) => t.section === section && t.lang === lang);
  const conflict = current?.revision !== latest?.revision;
  const text = drafts[lang];
  const changed = text.trim() !== (current?.text ?? "");
  // Written in either language and not saved: closing would throw it away.
  const unsaved = REPORT_LANGS.some((l) => drafts[l].trim() !== (saved(l)?.text ?? ""));
  useUnsavedChanges({ dirty: unsaved, what: "the report text" });

  function replace(rows: ReportText[], value?: ReportText | null) {
    const rest = rows.filter((t) => t.section !== section || t.lang !== lang);
    return value ? [...rest, value] : rest;
  }

  function accept(value?: ReportText | null, keepDraft = false) {
    setBaseline((rows) => replace(rows, value));
    if (!keepDraft) {
      setDrafts((d) => ({ ...d, [lang]: value?.text ?? "" }));
      setFrom((f) => ({ ...f, [lang]: undefined }));
    }
  }

  const aiDraft = useQuery({
    queryKey: ["report-ai-draft", projectId],
    queryFn: () => api.get<ReportDraft | null>(`/projects/${projectId}/report-texts/ai-draft`),
    enabled: section === "executive_summary",
  });
  const save = useMutation({
    mutationFn: (value: string) =>
      api.putJson<ReportText | null>(`/projects/${projectId}/report-texts/${section}/${lang}`, {
        text: value,
        revision: current?.revision,
        from_proposal_id: value.trim() ? (from[lang] ?? null) : null,
      }),
    onSuccess: async (out) => {
      const queryKey = textKey(projectId);
      await qc.cancelQueries({ queryKey });
      qc.setQueryData<ReportText[]>(queryKey, (rows) => replace(rows ?? texts, out));
      accept(out);
      toast(out ? "Text saved" : "Text removed", {
        tone: "success",
        description: `${REPORT_SECTIONS[section].label} · ${REPORT_LANGUAGE[lang]}`,
      });
    },
    onError: async (e) => {
      if (e instanceof ApiError && e.status === 409) {
        await qc.invalidateQueries({ queryKey: textKey(projectId) });
      }
      toast("Couldn't save the text", { tone: "error", description: e.message });
    },
  });

  return (
    <Dialog open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <DialogContent
        className="max-w-[640px]"
        title={REPORT_SECTIONS[section].label}
        dirty={unsaved && !save.isPending}
        footer={
          <>
            {current && (
              <Button size="sm" variant="ghost" className="mr-auto" disabled={save.isPending || conflict || failed} onClick={() => save.mutate("")}>
                <Trash2 /> Remove
              </Button>
            )}
            <DialogClose asChild>
              <Button size="sm">{unsaved ? "Discard changes" : "Close"}</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={!changed || !text.trim() || conflict || failed}
              loading={save.isPending}
              onClick={() => save.mutate(text)}
            >
              Save
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Segmented<ReportLang>
              label="Language of the text"
              value={lang}
              onChange={(next) => !save.isPending && setLang(next)}
              options={REPORT_LANGS.map((l) => ({ value: l, label: REPORT_LANGUAGE[l] }))}
            />
            {section === "executive_summary" && aiDraft.data && (
              <span className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  disabled={save.isPending}
                  onClick={() => {
                    setDrafts((d) => ({ ...d, [lang]: aiDraft.data!.text }));
                    setFrom((f) => ({ ...f, [lang]: aiDraft.data!.proposal_id }));
                  }}
                >
                  <Sparkles /> Start from the AI draft
                </Button>
                <InfoTip label="About the AI draft">
                  The reporter agent&apos;s draft that {aiDraft.data.approved_by_name || "a person"} approved. It
                  fills the box; it is in no report until you save it, and then it is your text, under your name.
                </InfoTip>
              </span>
            )}
          </div>
          {failed ? (
            <div role="alert" className="space-y-2 text-sm">
              <p>Couldn’t check the latest text. Your draft is still here.</p>
              <Button size="sm" onClick={retry}>Retry</Button>
            </div>
          ) : conflict && (
            <div role="alert" className="space-y-2 rounded-md border border-border p-3 text-sm">
              <p>This section changed while you were editing. Compare it with your draft below.</p>
              <p className="font-medium">{latest ? `Latest text by ${latest.written_by_name}` : "The saved text was removed."}</p>
              {latest && <p className="max-h-40 overflow-auto whitespace-pre-wrap break-words">{latest.text}</p>}
              <div className="flex flex-wrap gap-2">
                <Button size="sm" disabled={save.isPending} onClick={() => accept(latest, true)}>Keep my draft</Button>
                <Button size="sm" disabled={save.isPending} onClick={() => accept(latest)}>
                  {latest ? "Use latest text" : "Discard my draft"}
                </Button>
              </div>
            </div>
          )}
          <Field
            id="report-text"
            label={`${REPORT_SECTIONS[section].label} · ${REPORT_LANGUAGE[lang]}`}
            tip={REPORT_SECTIONS[section].about}
            hint={
              current
                ? `Saved by ${current.written_by_name}, ${dayTime(current.updated_at)}`
                : "An empty line starts a new paragraph"
            }
          >
            <textarea
              id="report-text"
              rows={12}
              readOnly={save.isPending}
              maxLength={MAX_REPORT_TEXT}
              className={cn(area, "min-h-[12rem]")}
              value={text}
              onChange={(e) => setDrafts((d) => ({ ...d, [lang]: e.target.value }))}
            />
          </Field>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Who tested: accounts of the installation, each with their part in the
 *  test and their qualifications. The technical report lists them. */
function TestersDialog({
  projectId,
  testers,
  onClose,
}: {
  projectId: string;
  testers: ProjectTester[];
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const candidates = useQuery({
    queryKey: ["report-tester-candidates", projectId],
    queryFn: () => api.get<TesterCandidate[]>(`/projects/${projectId}/testers/candidates`),
  });
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState("");
  const [qualifications, setQualifications] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: testersKey(projectId) });
  const failed = (title: string) => (e: unknown) =>
    toast(title, { tone: "error", description: (e as ApiError).message });

  const add = useMutation({
    mutationFn: () =>
      api.post<ProjectTester>(`/projects/${projectId}/testers`, {
        user_id: userId,
        role_in_test: role.trim(),
        qualifications: qualifications.trim(),
      }),
    onSuccess: () => {
      refresh();
      setUserId("");
      setRole("");
      setQualifications("");
    },
    onError: failed("Couldn't add the tester"),
  });
  const remove = useMutation({
    mutationFn: (t: ProjectTester) => api.del<null>(`/projects/${projectId}/testers/${t.id}`),
    onSuccess: refresh,
    onError: failed("Couldn't remove the tester"),
  });
  const free = (candidates.data ?? []).filter((c) => !testers.some((t) => t.user_id === c.id));

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        className="max-w-[640px]"
        title="Testers"
        description="Who tested in this project. The technical report lists them."
        footer={
          <DialogClose asChild>
            <Button size="sm">Close</Button>
          </DialogClose>
        }
      >
        <div className="space-y-4">
          {testers.length > 0 && (
            <ul aria-label="Listed testers" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
              {testers.map((t) => (
                <TesterRow key={t.id} projectId={projectId} tester={t} onRemove={() => remove.mutate(t)} onSaved={refresh} />
              ))}
            </ul>
          )}
          <div className="space-y-3">
            <Field
              id="tester-user"
              label="Add a tester"
              tip="An account of this installation with a role that tests: Admin, Lead or Tester. A client's account cannot be listed."
            >
              <Select value={userId} onValueChange={setUserId}>
                <SelectTrigger id="tester-user">
                  <SelectValue placeholder={free.length ? "Choose a person" : "Everyone is listed"} />
                </SelectTrigger>
                <SelectContent>
                  {free.map((c) => (
                    <SelectItem key={c.id} value={c.id}>
                      {c.name}
                      <span className="ml-1.5 text-xs text-fg-subtle">{c.role}</span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field id="tester-role" label="Role in the test" hint="Optional · e.g. Lead tester">
              <Input id="tester-role" maxLength={120} value={role} onChange={(e) => setRole(e.target.value)} />
            </Field>
            <Field id="tester-qualifications" label="Qualifications" hint="Optional · as the report should state them">
              <textarea
                id="tester-qualifications"
                rows={2}
                maxLength={1000}
                className={cn(area, "min-h-[3rem]")}
                value={qualifications}
                onChange={(e) => setQualifications(e.target.value)}
              />
            </Field>
            <Button size="sm" variant="primary" disabled={!userId} loading={add.isPending} onClick={() => add.mutate()}>
              Add tester
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function TesterRow({
  projectId,
  tester: t,
  onRemove,
  onSaved,
}: {
  projectId: string;
  tester: ProjectTester;
  onRemove: () => void;
  onSaved: () => void;
}) {
  const [role, setRole] = useState(t.role_in_test);
  const [qualifications, setQualifications] = useState(t.qualifications);
  const changed = role.trim() !== t.role_in_test || qualifications.trim() !== t.qualifications;
  const save = useMutation({
    mutationFn: () =>
      api.patch<ProjectTester>(`/projects/${projectId}/testers/${t.id}`, {
        role_in_test: role.trim(),
        qualifications: qualifications.trim(),
      }),
    onSuccess: onSaved,
    onError: (e) => toast("Couldn't save the tester", { tone: "error", description: (e as ApiError).message }),
  });
  return (
    <li className="space-y-2 px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-medium text-fg">
          {t.name}
          <span className="ml-1.5 text-xs font-normal text-fg-subtle">{t.account_role}</span>
        </span>
        <span className="flex items-center gap-1">
          {changed && (
            <Button size="sm" loading={save.isPending} onClick={() => save.mutate()}>
              Save
            </Button>
          )}
          <Button size="icon-sm" variant="ghost" aria-label={`Remove ${t.name}`} onClick={onRemove}>
            <Trash2 />
          </Button>
        </span>
      </div>
      <Input
        aria-label={`Role of ${t.name} in the test`}
        placeholder="Role in the test"
        maxLength={120}
        value={role}
        onChange={(e) => setRole(e.target.value)}
      />
      <textarea
        aria-label={`Qualifications of ${t.name}`}
        placeholder="Qualifications"
        rows={2}
        maxLength={1000}
        className={cn(area, "min-h-[3rem]")}
        value={qualifications}
        onChange={(e) => setQualifications(e.target.value)}
      />
    </li>
  );
}
