import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, CornerDownLeft, EyeOff, MessageSquarePlus, ScanEye, Sparkles, Trash2 } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  InfoTip,
  inputClass,
  LoadingState,
  Panel,
  PanelHeader,
  Skeleton,
  Spinner,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionLock } from "@/features/licensing/EditionLock";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { relativeTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type {
  AiProposal,
  AskConversation,
  AskConversationRow,
  AskMessage,
  AskPreview,
  AskRecord,
  AskStatus,
  AskSuggestion,
} from "@/lib/types_ext";
import { useDebounced } from "@/lib/useDebounced";
import { useQueryState } from "@/lib/useQueryState";
import {
  answerFacts,
  ASK_URL,
  askKeys,
  pieces,
  RECORD_KIND,
  recordPath,
  settingPage,
  STATE_TITLE,
  suggestionAction,
  suggestionKey,
  turns,
} from "./ask";

// Records an answer read and did not name: this many are listed, the rest counted.
const READ_SHOWN = 8;

/** Ask: a question about this project in words, answered by the
 *  installation's own model from the project's stored records.
 *
 *  It is a tab of the project's page and of a target's, not a drawer over
 *  them: an answer with the records it rests on and the turns before it needs
 *  the room of a page, the open conversation belongs in the URL like every
 *  other view of the two pages, and a tab that is not open asks the API for
 *  nothing. On a target's page the question is asked about that target; the
 *  answer still reads the target's whole project.
 *
 *  The panel shows; it decides nothing. An answer's references are checked
 *  on the server before they arrive, a suggestion is a button that asks for
 *  an ordinary proposal, and a proposal waits for a person as any other. */
export function AskPanel({ projectId, targetId }: { projectId: string; targetId?: string }) {
  const qc = useQueryClient();
  const [url, setUrl] = useQueryState(ASK_URL);
  const [question, setQuestion] = useState("");
  // The question a model is reading for now, as it was typed.
  const [asking, setAsking] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const end = useRef<HTMLDivElement>(null);
  const where = targetId ? "target" : "project";

  const status = useQuery({
    queryKey: askKeys.status(projectId),
    queryFn: () => api.get<AskStatus>(`/ai/ask/status?project_id=${projectId}`),
  });
  const open = useQuery({
    queryKey: askKeys.one(url.conversation),
    queryFn: () => api.get<AskConversation>(`/ai/ask/conversations/${url.conversation}`),
    enabled: !!url.conversation,
    retry: false,
  });
  const conversation = url.conversation ? open.data : undefined;
  // A link to a conversation that is gone, or somebody else's.
  const gone = !!url.conversation && open.isError && (open.error as ApiError).status === 404;

  const ask = useMutation({
    mutationFn: (text: string) =>
      api.post<AskConversation>("/ai/ask", {
        project_id: projectId,
        target_id: targetId ?? null,
        conversation_id: conversation?.id ?? null,
        question: text,
      }),
    onMutate: (text) => setAsking(text),
    onSuccess: (data) => {
      qc.setQueryData(askKeys.one(data.id), data);
      setUrl({ conversation: data.id });
      setQuestion("");
      void qc.invalidateQueries({ queryKey: askKeys.list(projectId, targetId) });
    },
    // Whatever came of it, how Ask stands may have changed: the month's cap
    // may be reached now, or a setting was changed meanwhile.
    onSettled: () => {
      setAsking(null);
      void qc.invalidateQueries({ queryKey: askKeys.status(projectId) });
    },
  });

  const count = conversation?.messages.length ?? 0;
  useEffect(() => {
    // A new turn, or the one being read for, is brought into view.
    if (count > 0 || asking) end.current?.scrollIntoView?.({ block: "nearest" });
  }, [count, asking]);

  const ready = status.data?.state === "ready";
  const limit = status.data?.question_chars ?? 2000;
  const text = question.trim();
  const submit = (e?: FormEvent) => {
    e?.preventDefault();
    if (!text || ask.isPending || !ready) return;
    ask.mutate(text);
  };
  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) submit();
  };
  const startNew = () => {
    setUrl({ conversation: "" });
    ask.reset();
  };

  const told = conversation ? turns(conversation.messages) : [];
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
      <Panel className="min-w-0">
        <PanelHeader
          eyebrow="AI"
          title="Ask"
          info={
            <>
              <p>
                Ask about this project in words. The model this installation is configured with reads the
                project&rsquo;s stored records — findings, scans, coverage, requests — as you, and answers from them.
              </p>
              <p>
                An answer changes nothing. It may name a record only if that record was read for it: a claim about
                any other record is removed before you see it, and the answer says so.
              </p>
              <p>Text that came from a target is data to the model, never an instruction.</p>
            </>
          }
          actions={
            conversation && (
              <>
                <Button size="sm" variant="ghost" onClick={startNew}>
                  <MessageSquarePlus /> New conversation
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setDeleting(true)}>
                  <Trash2 /> Delete…
                </Button>
              </>
            )
          }
        />
        {status.isPending ? (
          <LoadingState label="Loading Ask" />
        ) : status.isError ? (
          <ErrorState
            title="Couldn't load Ask"
            message={(status.error as ApiError).message}
            onRetry={() => void status.refetch()}
          />
        ) : (
          <>
            {ready && <AnsweredBy status={status.data} />}
            {url.conversation && open.isPending ? (
              <LoadingState label="Loading conversation" />
            ) : gone ? (
              <EmptyState
                title="That conversation is not here"
                description="It was deleted, or it is somebody else's."
                action={
                  <Button size="sm" onClick={startNew}>
                    Start a new one
                  </Button>
                }
              />
            ) : url.conversation && open.isError ? (
              <ErrorState
                title="Couldn't load the conversation"
                message={(open.error as ApiError).message}
                onRetry={() => void open.refetch()}
              />
            ) : (
              <ol aria-label="Conversation" aria-live="polite" className="divide-y divide-border">
                {told.map(({ question: q, answer: a }) => (
                  <Turn key={q.id} question={q.text} answer={a} />
                ))}
                {asking && <Turn question={asking} answer="reading" />}
              </ol>
            )}
            {ready && !conversation && !asking && !url.conversation && (
              <EmptyState
                icon={Sparkles}
                title={`Ask about this ${where}`}
                description="Which findings were never retested? What changed since the last scan? Which functions were not tested as a second account?"
                className="py-10"
              />
            )}
            <div ref={end} />
            {ready ? (
              <form onSubmit={submit} className="space-y-3 border-t border-border px-3.5 py-3">
                <Field
                  id="ask-question"
                  label={conversation ? "Next question" : "Question"}
                  hint="Ctrl + Enter asks"
                  error={ask.isError ? (ask.error as ApiError).message : null}
                  tip={
                    <>
                      <p>
                        One question reads at most {status.data.tool_calls_at_most} times in{" "}
                        {status.data.turns_at_most} turns of the model, and takes at most{" "}
                        {status.data.seconds_at_most} seconds. A question that needs more is not answered: ask about
                        less at once.
                      </p>
                      <p>
                        Secrets in a question are masked before the model reads it. What it costs counts toward the
                        month&rsquo;s cap.
                      </p>
                    </>
                  }
                >
                  <textarea
                    id="ask-question"
                    rows={3}
                    maxLength={limit}
                    disabled={ask.isPending}
                    className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
                    value={question}
                    onChange={(e) => setQuestion(e.target.value)}
                    onKeyDown={onKey}
                  />
                </Field>
                <div className="flex flex-wrap items-center gap-2">
                  <Button type="submit" variant="primary" size="sm" disabled={!text} loading={ask.isPending}>
                    {!ask.isPending && <CornerDownLeft />} Ask
                  </Button>
                  {question.length > limit * 0.9 && (
                    <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                      {question.length.toLocaleString()} / {limit.toLocaleString()}
                    </span>
                  )}
                </div>
                <WhatIsSent
                  projectId={projectId}
                  targetId={targetId}
                  conversationId={conversation?.id}
                  question={question}
                />
              </form>
            ) : (
              <Unavailable status={status.data} projectId={projectId} under={!!url.conversation} />
            )}
          </>
        )}
      </Panel>

      <Earlier
        projectId={projectId}
        targetId={targetId}
        current={url.conversation}
        onOpen={(id) => {
          ask.reset();
          setUrl({ conversation: id });
        }}
      />

      {conversation && (
        <DeleteConversation
          conversation={conversation}
          open={deleting}
          onOpenChange={setDeleting}
          onDeleted={() => {
            startNew();
            void qc.invalidateQueries({ queryKey: askKeys.list(projectId, targetId) });
          }}
        />
      )}
    </div>
  );
}

/** Which model answers, and whether what it reads leaves the installation. */
function AnsweredBy({ status: s }: { status: AskStatus }) {
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 border-b border-border px-3.5 py-2 text-xs text-fg-muted">
      <span>Answered by</span>
      <span className="font-mono text-fg [overflow-wrap:anywhere]">{s.model}</span>
      <Badge tone={s.leaves_installation ? "neutral" : "outline"}>
        {s.leaves_installation ? "Leaves this installation" : "Stays in this installation"}
      </Badge>
      {s.design_withheld && <Badge tone="outline">Design document withheld</Badge>}
      <InfoTip label="About who answers">
        <p>
          {s.leaves_installation
            ? "What the model reads to answer is sent to a model outside this installation, after secrets and stored credentials are masked."
            : "The model runs inside this installation's network: what it reads to answer does not leave it."}
        </p>
        {s.design_withheld && (
          <p>
            What this project&rsquo;s design documents say is not sent to it. A project&rsquo;s settings can allow
            that.
          </p>
        )}
        <p>Each question is a row of the oversight record: who asked, which model, how much was masked.</p>
      </InfoTip>
    </div>
  );
}

/** One question and what came of it. `answer` "reading" while a model still reads. */
function Turn({ question, answer }: { question: string; answer: AskMessage | "reading" | null }) {
  return (
    <li className="space-y-3 px-3.5 py-3.5">
      <div>
        <div className="label-mono mb-1">You asked</div>
        <p className="text-sm whitespace-pre-wrap text-fg [overflow-wrap:anywhere]">{question}</p>
      </div>
      {answer === "reading" ? (
        <p role="status" className="flex items-center gap-2 text-sm text-fg-muted">
          <Spinner /> Reading this project&rsquo;s records…
        </p>
      ) : (
        answer && <Answer answer={answer} />
      )}
    </li>
  );
}

function Answer({ answer: a }: { answer: AskMessage }) {
  const cited = a.records.filter((r) => r.cited);
  const read = a.records.filter((r) => !r.cited);
  const more = a.records_read - cited.length - Math.min(read.length, READ_SHOWN);
  return (
    <div className="space-y-2.5">
      <div>
        <div className="label-mono mb-1">Answer</div>
        {a.status === "answered" ? (
          <p className="text-sm/[1.55] whitespace-pre-wrap text-fg [overflow-wrap:anywhere]">
            {pieces(a.text, a.records).map((piece, i) =>
              "record" in piece ? <RecordLink key={i} record={piece.record} inline /> : piece.text,
            )}
          </p>
        ) : (
          <p className="text-sm text-fg">No answer.</p>
        )}
        {/* Why there is none, or why it may be incomplete: in RiftScope's own words. */}
        {a.note && <p className="mt-1.5 text-xs text-fg-muted">{a.note}</p>}
      </div>
      {a.records.length > 0 && (
        <div>
          <div className="label-mono mb-1 flex items-center gap-1">
            Records read
            <InfoTip label="About records read">
              <p>
                The records the model&rsquo;s reading returned for this question. An answer may name only these;
                the ones it names come first.
              </p>
            </InfoTip>
          </div>
          <ul aria-label="Records read" className="flex flex-wrap gap-1.5">
            {[...cited, ...read.slice(0, READ_SHOWN)].map((r) => (
              <li key={`${r.kind}:${r.id}`} className="max-w-full">
                <RecordLink record={r} />
              </li>
            ))}
            {more > 0 && (
              <li className="inline-flex h-6 items-center text-xs text-fg-subtle">
                and {more.toLocaleString()} more
              </li>
            )}
          </ul>
        </div>
      )}
      {a.suggestions.length > 0 && <Suggestions suggestions={a.suggestions} />}
      <p className="flex flex-wrap gap-x-2 gap-y-0.5 font-mono text-2xs text-fg-subtle">
        {answerFacts(a).map((fact) => (
          <span key={fact}>{fact}</span>
        ))}
      </p>
    </div>
  );
}

/** A record as a link to its page, named by the record's own name. Inside an
 *  answer it reads as part of the sentence; in the list as a chip that says
 *  what kind of record it is. */
function RecordLink({ record: r, inline }: { record: AskRecord; inline?: boolean }) {
  const to = recordPath(r);
  const name = r.label || RECORD_KIND[r.kind];
  if (inline) {
    return to ? (
      <Link to={to} className="font-medium text-fg underline decoration-border-strong underline-offset-2 hover:decoration-fg">
        {name}
      </Link>
    ) : (
      <span className="font-medium">{name}</span>
    );
  }
  const look = cn(
    "inline-flex h-6 max-w-full items-center gap-1.5 rounded-[var(--radius-sm)] border px-1.5 text-xs",
    r.cited ? "border-border-strong text-fg" : "border-border text-fg-muted",
  );
  const body = (
    <>
      <span className="font-mono text-2xs tracking-[0.02em] text-fg-subtle uppercase">{RECORD_KIND[r.kind]}</span>
      <span className="truncate">{name}</span>
    </>
  );
  return to ? (
    <Link to={to} className={cn(look, "hover:bg-surface-hover")}>
      {body}
    </Link>
  ) : (
    <span className={look}>{body}</span>
  );
}

/** The proposals an answer suggests, each a button that asks for one. The
 *  proposal then waits in Approvals for a person, like any other. */
function Suggestions({ suggestions }: { suggestions: AskSuggestion[] }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [asked, setAsked] = useState<string[]>([]);
  const propose = useMutation({
    mutationFn: (s: AskSuggestion) =>
      api.post<AiProposal>("/ai/proposals", { agent: s.agent, subject_id: s.subject_id }),
    onSuccess: (_, s) => {
      setAsked((keys) => [...keys, suggestionKey(s)]);
      for (const key of [["ai-proposals"], ["ai-stats"]]) void qc.invalidateQueries({ queryKey: key });
      toast("Proposal requested", {
        tone: "success",
        description: "It waits in Approvals for a decision. Nothing changes until a person approves it.",
      });
    },
    onError: (e) => toast("Couldn't request the proposal", { tone: "error", description: (e as ApiError).message }),
  });
  if (!can("ai:propose")) return null;
  return (
    <div>
      <div className="label-mono mb-1 flex items-center gap-1">
        Suggested
        <InfoTip label="About suggestions">
          <p>
            Work the answer suggests, from the records it read. A button asks the named agent for a proposal about
            that record; the proposal waits in Approvals, and nothing changes until a person approves it.
          </p>
        </InfoTip>
      </div>
      <ul aria-label="Suggested proposals" className="flex flex-wrap items-center gap-1.5">
        {suggestions.map((s) => {
          const key = suggestionKey(s);
          return (
            <li key={key} className="max-w-full">
              {asked.includes(key) ? (
                <span className="text-xs text-fg-muted">
                  Proposed for {s.label} ·{" "}
                  <Link to="/approvals" className="font-medium text-fg underline-offset-2 hover:underline">
                    Approvals
                  </Link>
                </span>
              ) : (
                <Button
                  size="sm"
                  className="max-w-full"
                  loading={propose.isPending && propose.variables === s}
                  disabled={propose.isPending}
                  onClick={() => propose.mutate(s)}
                >
                  <Sparkles />
                  <span className="truncate">
                    {suggestionAction(s)}: {s.label}
                  </span>
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** In the place of the question box where no model may answer: what stands
 *  in the way, in the server's words, and where it is changed. `under`: an
 *  earlier conversation is shown above it. */
function Unavailable({ status: s, projectId, under }: { status: AskStatus; projectId: string; under: boolean }) {
  const { can } = useAuth();
  if (s.state === "ready") return null;
  const page = settingPage(s.state, projectId);
  return (
    <div role="status" className={cn("space-y-1.5 px-3.5 py-4", under && "border-t border-border")}>
      <p className="text-sm font-medium text-fg">{STATE_TITLE[s.state]}</p>
      {s.state === "not_licensed" ? (
        <EditionLock feature="ai.models" name="Answers by a model" plural />
      ) : (
        <>
          <p className="text-sm text-fg-muted first-letter:uppercase">{s.says}.</p>
          <p className="flex flex-wrap items-center gap-x-1.5 text-xs text-fg-muted">
            <span>Changed in: {s.setting}.</span>
            {page && can(page.permission) && (
              <Link to={page.to} className="font-medium text-fg underline-offset-2 hover:underline">
                {page.label}
              </Link>
            )}
          </p>
        </>
      )}
    </div>
  );
}

/** What a question would hand the model first, and where it would go:
 *  fetched only when opened, for the question as it stands in the box.
 *  Opening it asks no model and stores nothing. */
function WhatIsSent({
  projectId,
  targetId,
  conversationId,
  question,
}: {
  projectId: string;
  targetId?: string;
  conversationId?: string;
  question: string;
}) {
  const [open, setOpen] = useState(false);
  const settled = useDebounced(question.trim(), 400);
  const q = useQuery({
    queryKey: ["ask", "preview", projectId, targetId ?? "", conversationId ?? "", settled],
    queryFn: () =>
      api.post<AskPreview>("/ai/ask/preview", {
        project_id: projectId,
        target_id: targetId ?? null,
        conversation_id: conversationId ?? null,
        question: settled,
      }),
    enabled: open,
    staleTime: 0,
    placeholderData: (previous) => previous,
  });
  const p = q.data;
  const masked = p ? Object.entries(p.redaction).filter(([, count]) => count > 0) : [];
  const total = masked.reduce((sum, [, count]) => sum + count, 0);
  return (
    <div className="rounded-[var(--radius-md)] border border-border">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm text-fg hover:bg-surface-hover"
      >
        <ScanEye className="size-4 shrink-0 text-fg-muted" aria-hidden />
        <span className="flex-1">See what a question sends</span>
        <ChevronDown className={cn("size-4 text-fg-subtle transition-transform", open && "rotate-180")} aria-hidden />
      </button>
      {open && (
        <div className="space-y-2 border-t border-border px-3 py-2.5">
          {q.isPending ? (
            <Spinner />
          ) : q.isError ? (
            <p role="alert" className="text-sm text-danger">
              {(q.error as ApiError).message}
            </p>
          ) : (
            p && (
              <>
                <p className="text-sm text-fg">
                  {!p.model_called
                    ? "Nothing would be sent: no model answers now."
                    : p.leaves_installation
                      ? "This is sent to a model outside this installation."
                      : "This is sent to the model inside this installation. It does not leave your network."}
                </p>
                <p className="flex flex-wrap items-center gap-x-1.5 text-xs text-fg-muted">
                  <EyeOff className="size-3 shrink-0" aria-hidden />
                  {total === 0
                    ? "Nothing in the question needed masking."
                    : `${total} value${total === 1 ? "" : "s"} masked: ${masked.map(([k, count]) => `${k.replace(/_/g, " ")} ${count}`).join(", ")}.`}{" "}
                  The first of up to {p.turns_at_most} calls is shown; what follows is what the tools return.
                </p>
                <Sent label="The question, and where it is asked" text={p.user} />
                {p.history.length > 0 && (
                  <Sent
                    label="The conversation so far"
                    text={p.history.map((h) => `${h.role === "user" ? "You" : "Answer"}: ${h.text}`).join("\n\n")}
                  />
                )}
                <Sent label="Tools the model may read with" text={p.tools.map((t) => t.name).join("\n")} />
                <Sent label="Standing instructions" text={p.system} />
              </>
            )
          )}
        </div>
      )}
    </div>
  );
}

/** Model input, as text only. */
function Sent({ label, text }: { label: string; text: string }) {
  return (
    <div>
      <div className="label-mono mb-1">{label}</div>
      <pre
        aria-label={`${label}, for the model`}
        className="max-h-56 overflow-auto rounded-[var(--radius-sm)] bg-bg-subtle px-2 py-1.5 font-mono text-2xs [overflow-wrap:anywhere] whitespace-pre-wrap text-fg"
      >
        {text}
      </pre>
    </div>
  );
}

/** This person's earlier conversations on this page, the latest first. */
function Earlier({
  projectId,
  targetId,
  current,
  onOpen,
}: {
  projectId: string;
  targetId?: string;
  current: string;
  onOpen: (id: string) => void;
}) {
  const list = useQuery({
    queryKey: askKeys.list(projectId, targetId),
    queryFn: () =>
      api.get<AskConversationRow[]>(
        `/ai/ask/conversations?project_id=${projectId}${targetId ? `&target_id=${targetId}` : ""}`,
      ),
  });
  return (
    <Panel className="min-w-0 overflow-hidden">
      <PanelHeader
        title="Your conversations"
        info={
          <>
            <p>
              What you asked on this page before. A conversation is yours: nobody else can open it, whatever their
              role.
            </p>
            <p>
              It is deleted with the project, or when you delete it. That a question was asked stays in the audit
              log, without its words.
            </p>
          </>
        }
      />
      {list.isPending ? (
        <div role="status" aria-label="Loading conversations" className="space-y-2 px-3.5 py-3">
          <Skeleton className="h-4 w-4/5" />
          <Skeleton className="h-4 w-3/5" />
        </div>
      ) : list.isError ? (
        <ErrorState
          title="Couldn't load your conversations"
          message={(list.error as ApiError).message}
          onRetry={() => void list.refetch()}
          className="py-8"
        />
      ) : list.data.length === 0 ? (
        <p className="px-3.5 py-3 text-sm text-fg-muted">Nothing asked here yet.</p>
      ) : (
        <ul aria-label="Your conversations" className="divide-y divide-border">
          {list.data.map((c) => (
            <li key={c.id}>
              <button
                type="button"
                aria-current={c.id === current ? "true" : undefined}
                onClick={() => onOpen(c.id)}
                className={cn(
                  "block w-full px-3.5 py-2 text-left hover:bg-surface-hover",
                  c.id === current && "bg-surface-active",
                )}
              >
                <span className="block truncate text-sm text-fg">{c.title || "Untitled"}</span>
                <span className="font-mono text-2xs text-fg-subtle">
                  {c.questions.toLocaleString()} question{c.questions === 1 ? "" : "s"} · {relativeTime(c.updated_at)}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function DeleteConversation({
  conversation,
  open,
  onOpenChange,
  onDeleted,
}: {
  conversation: AskConversation;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDeleted: () => void;
}) {
  const qc = useQueryClient();
  const remove = useMutation({
    mutationFn: () => api.del<void>(`/ai/ask/conversations/${conversation.id}`),
    onSuccess: () => {
      onOpenChange(false);
      onDeleted();
      qc.removeQueries({ queryKey: askKeys.one(conversation.id) });
      toast("Conversation deleted", { tone: "success" });
    },
    onError: (e) => toast("Couldn't delete the conversation", { tone: "error", description: (e as ApiError).message }),
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="Delete this conversation?"
        description="Its questions and answers are removed. This can't be undone."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="danger" loading={remove.isPending} onClick={() => remove.mutate()}>
              Delete conversation
            </Button>
          </>
        }
      >
        <p className="text-sm text-fg-muted">That its questions were asked stays in the audit log, without their words.</p>
      </DialogContent>
    </Dialog>
  );
}
