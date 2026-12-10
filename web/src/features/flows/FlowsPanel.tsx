import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Footprints, Play, Trash2, Upload } from "lucide-react";
import { useRef, useState } from "react";

import {
  ConfirmAction,
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogContent,
  Field,
  Input,
  Panel,
  PanelHeader,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Flow, FlowMarks } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

const STATUS: Record<Flow["status"], { label: string; tone: "neutral" | "accent" | "inverse" }> = {
  recorded: { label: "Recorded", tone: "neutral" },
  learned: { label: "Walked — to review", tone: "accent" },
  approved: { label: "Approved for testing", tone: "inverse" },
};

const failed = (title: string) => (e: unknown) =>
  toast(title, { tone: "error", description: (e as ApiError).message });

/** The flows of a target's application — a purchase, a transfer, an approval:
 *  recorded once in Chrome's Recorder, walked once by a scan to learn their
 *  requests, reviewed here, and then run again with one thing wrong each
 *  time. Walking and testing do what the flow does: both are scans that wait
 *  for approval like any other, and need the destructive authorization. */
export function FlowsPanel({ target }: { target: TargetRow }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const destructive = useEntitlements().has("scan.destructive");
  const flows = useQuery({
    queryKey: ["flows", target.id],
    queryFn: () => api.get<Flow[]>(`/targets/${target.id}/flows`),
  });
  const [reviewing, setReviewing] = useState<Flow | null>(null);
  const [name, setName] = useState("");
  const file = useRef<HTMLInputElement>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["flows", target.id] });

  const record = useMutation({
    mutationFn: async (recording: string) =>
      api.post<Flow>(`/targets/${target.id}/flows`, { name: name.trim(), recording }),
    onSuccess: () => {
      setName("");
      refresh();
      toast("Flow recorded", { tone: "success", description: "Nothing was sent. Walk it next." });
    },
    onError: failed("Couldn't keep this recording"),
  });
  const scan = useMutation({
    mutationFn: ({ flow, mode }: { flow: Flow; mode: "learn" | "test" }) =>
      api.post(`/targets/${target.id}/scans`, {
        flow_id: flow.id,
        flow_mode: mode,
        destructive: true,
      }),
    onSuccess: (_scan, { mode }) => {
      qc.invalidateQueries({ queryKey: ["scans", target.id] });
      toast(mode === "learn" ? "Plan made: walk the flow" : "Plan made: test the flow", {
        tone: "success",
        description: "It waits for approval under Scans, and lists what it will send.",
      });
    },
    onError: failed("Couldn't plan this"),
  });
  const approve = useMutation({
    mutationFn: (flow: Flow) => api.post<Flow>(`/flows/${flow.id}/approve`, {}),
    onSuccess: () => {
      refresh();
      toast("Flow approved for testing", { tone: "success" });
    },
    onError: failed("Couldn't approve"),
  });
  const remove = useMutation({
    mutationFn: (flow: Flow) => api.del(`/flows/${flow.id}`),
    onSuccess: refresh,
    onError: failed("Couldn't remove"),
  });

  const pick = async (picked: File | undefined) => {
    if (!picked) return;
    record.mutate(await picked.text());
    if (file.current) file.current.value = "";
  };
  const list = flows.data ?? [];
  const manage = can("targets:manage");
  const run = can("scans:run");

  return (
    <Panel>
      <PanelHeader
        eyebrow="Business logic"
        title="Flows"
        info="Record a flow once in Chrome (DevTools → Recorder → export as JSON). A scan walks it to learn its requests; you say which step must not be skipped, which may happen only once and which value is settled; then a scan runs it again with one thing wrong each time."
        actions={<EditionBadge feature="scan.destructive" />}
      />
      <div className="space-y-3 px-3.5 py-3">
        <p className="text-xs text-fg-muted">
          <strong>Walking and testing do what the flow does — an order is placed each time.</strong>
        </p>
        {list.length === 0 && !flows.isLoading && (
          <p className="text-xs text-fg-subtle">No flow recorded for this target.</p>
        )}
        <ul className="space-y-2">
          {list.map((flow) => (
            <li key={flow.id} className="rounded-[var(--radius-md)] border border-border p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="min-w-0 truncate text-sm font-medium text-fg">{flow.name}</span>
                <Badge tone={STATUS[flow.status].tone}>{STATUS[flow.status].label}</Badge>
              </div>
              <p className="mt-1 font-mono text-2xs text-fg-subtle">
                {flow.recording.steps} recorded steps
                {flow.chain.length > 0 &&
                  ` · ${flow.chain.filter((link) => link.writes).length} requests that change something`}
                {flow.tests.length > 0 && ` · ${flow.tests.length} runs when tested`}
              </p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {run && (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={!destructive}
                    loading={scan.isPending && scan.variables?.flow.id === flow.id && scan.variables.mode === "learn"}
                    onClick={() => scan.mutate({ flow, mode: "learn" })}
                  >
                    <Footprints /> {flow.chain.length ? "Walk it again" : "Walk it"}
                  </Button>
                )}
                {flow.chain.length > 0 && (
                  <Button size="sm" variant="secondary" onClick={() => setReviewing(flow)}>
                    <Check /> Review
                  </Button>
                )}
                {flow.status === "learned" && flow.tests.length > 0 && can("scans:run") && (
                  <Button size="sm" variant="primary" loading={approve.isPending} onClick={() => approve.mutate(flow)}>
                    Approve for testing
                  </Button>
                )}
                {flow.status === "approved" && run && (
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={!destructive}
                    loading={scan.isPending && scan.variables?.flow.id === flow.id && scan.variables.mode === "test"}
                    onClick={() => scan.mutate({ flow, mode: "test" })}
                  >
                    <Play /> Test it
                  </Button>
                )}
                {manage && (
                  <ConfirmAction
                    title={`Remove “${flow.name}”?`}
                    description="The recording and what was learnt from walking it are removed; to test the flow again it has to be recorded and uploaded again. Findings it already produced are kept."
                    confirmLabel="Remove flow"
                    onConfirm={() => remove.mutate(flow)}
                  >
                    <Button size="sm" variant="ghost" aria-label={`Remove ${flow.name}`}>
                      <Trash2 />
                    </Button>
                  </ConfirmAction>
                )}
              </div>
            </li>
          ))}
        </ul>
        {manage && (
          <div className="flex flex-wrap items-end gap-2 border-t border-border pt-3">
            <Field id="flow-name" label="Name of the flow">
              <Input
                id="flow-name"
                value={name}
                maxLength={80}
                onChange={(e) => setName(e.target.value)}
                placeholder="Checkout"
                className="w-44"
              />
            </Field>
            <input
              ref={file}
              type="file"
              accept="application/json,.json"
              className="sr-only"
              aria-label="Recording (JSON)"
              onChange={(e) => void pick(e.target.files?.[0])}
            />
            <Button
              size="sm"
              variant="secondary"
              disabled={!name.trim() || !destructive}
              loading={record.isPending}
              onClick={() => file.current?.click()}
            >
              <Upload /> Upload recording
            </Button>
          </div>
        )}
      </div>
      {reviewing && (
        <FlowReviewDialog
          key={reviewing.id}
          flow={reviewing}
          editable={can("scans:run")}
          onClose={() => setReviewing(null)}
          onSaved={refresh}
        />
      )}
    </Panel>
  );
}

function toggled(list: number[], index: number, on: boolean): number[] {
  return on ? [...new Set([...list, index])].sort((a, b) => a - b) : list.filter((i) => i !== index);
}

/** The chain of a walked flow, request by request, and what its tests may
 *  rest on. Nothing is guessed where nothing is marked. */
function FlowReviewDialog({
  flow,
  editable,
  onClose,
  onSaved,
}: {
  flow: Flow;
  editable: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [marks, setMarks] = useState<FlowMarks>(flow.marks);
  const [shown, setShown] = useState<Flow>(flow);
  const save = useMutation({
    mutationFn: () => api.putJson<Flow>(`/flows/${flow.id}/review`, marks),
    onSuccess: (saved) => {
      setShown(saved);
      onSaved();
      toast("Review saved", {
        tone: "success",
        description: "Saying something else of a flow takes an approval back: approve it again.",
      });
    },
    onError: failed("Couldn't save the review"),
  });
  const writes = shown.chain.filter((link) => link.writes);
  const last = writes[writes.length - 1]?.index;
  const settled = (link: number, field: string) =>
    marks.values.some((v) => v.link === link && v.field === field);

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        title={`Review: ${flow.name}`}
        description="What the tests may rest on. A step you do not mark is not tested."
        className="max-w-[760px]"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={onClose}>
              Close
            </Button>
            {editable && (
              <Button variant="primary" size="sm" loading={save.isPending} onClick={() => save.mutate()}>
                Save review
              </Button>
            )}
          </>
        }
      >
        <ol className="space-y-2">
          {writes.map((link) => (
            <li key={link.index} className="rounded-[var(--radius-md)] border border-border p-2.5">
              <p className="font-mono text-xs text-fg">
                {link.request}
                <span className="ml-2 text-fg-subtle">
                  → HTTP {link.status}
                  {link.led_to && `, leads to ${link.led_to}`}
                </span>
              </p>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-fg-muted">
                <span className="flex items-center gap-1.5">
                  <Checkbox
                    checked={marks.must.includes(link.index)}
                    disabled={!editable || link.index === last}
                    onCheckedChange={(on) =>
                      setMarks((m) => ({ ...m, must: toggled(m.must, link.index, on === true) }))
                    }
                    aria-label={`${link.request} must not be left out`}
                  />
                  Must not be left out
                </span>
                <span className="flex items-center gap-1.5">
                  <Checkbox
                    checked={marks.once.includes(link.index)}
                    disabled={!editable}
                    onCheckedChange={(on) =>
                      setMarks((m) => ({ ...m, once: toggled(m.once, link.index, on === true) }))
                    }
                    aria-label={`${link.request} may happen only once`}
                  />
                  May happen only once
                </span>
              </div>
              {link.fields.length > 0 && (
                <ul className="mt-2 space-y-1 border-t border-border pt-2 font-mono text-2xs text-fg-muted">
                  {link.fields.map((field) => (
                    <li key={field.name} className="flex flex-wrap items-center gap-2">
                      <span className="text-fg">{field.name}</span>
                      <span>
                        {field.secret
                          ? "the login's password"
                          : field.comes_from
                            ? `from the answer to ${field.comes_from}`
                            : `= ${field.value}`}
                      </span>
                      {field.number && (
                        <span className="ml-auto flex items-center gap-1.5 font-sans text-xs">
                          <Checkbox
                            checked={settled(link.index, field.name)}
                            disabled={!editable}
                            onCheckedChange={(on) =>
                              setMarks((m) => ({
                                ...m,
                                values:
                                  on === true
                                    ? [...m.values, { link: link.index, field: field.name }]
                                    : m.values.filter((v) => !(v.link === link.index && v.field === field.name)),
                              }))
                            }
                            aria-label={`${field.name} of ${link.request} was settled by an earlier step`}
                          />
                          Settled by an earlier step
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ol>
        <div className="mt-3">
          <Field
            id="flow-success"
            label="What success looks like"
            hint={shown.shows ? `When it was walked, its last page said: “${shown.shows.slice(0, 160)}”` : undefined}
            tip="A few words the flow's end shows when it went through, and not otherwise."
          >
            <Input
              id="flow-success"
              value={marks.success}
              maxLength={200}
              disabled={!editable}
              onChange={(e) => setMarks((m) => ({ ...m, success: e.target.value }))}
              placeholder="Thank you for your order"
            />
          </Field>
        </div>
        {shown.tests.length > 0 && (
          <div className="mt-3 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5">
            <p className="text-xs font-medium text-fg">
              As saved: {shown.tests.length} runs of the flow, each to its end
            </p>
            <ul className="mt-1.5 space-y-1 text-2xs text-fg-muted">
              {shown.tests.map((test) => (
                <li key={test.title}>
                  <span className="text-fg">{test.title}</span> — {test.sends.length} requests
                </li>
              ))}
              {shown.left_out.map((why) => (
                <li key={why} className="text-fg-subtle">
                  Not tested: {why}
                </li>
              ))}
            </ul>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
