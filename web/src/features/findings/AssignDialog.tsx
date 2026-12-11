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
} from "@/components/ui";
import { ROLE_LABEL } from "@/lib/labels";
import { toast } from "@/lib/toast";
import { useAssignees, type FindingActions } from "./useFindingActions";

/** Choose who fixes the finding; it moves to Assigned. An open finding nobody
 *  has confirmed yet is confirmed first: giving it to someone to fix says it
 *  is real. `note` is the Triage area's note, saved with the first step. */
export function AssignDialog({
  a,
  note = "",
  onClose,
  onDone,
}: {
  a: FindingActions;
  note?: string;
  onClose: () => void;
  /** Hears once it is saved, after the dialog closed. */
  onDone?: () => void;
}) {
  const f = a.finding;
  const people = useAssignees(true, f.project_id);
  const [who, setWho] = useState(f.assignee?.id ?? "");
  const chosen = people.data?.find((u) => u.id === who) ?? (f.assignee?.id === who ? f.assignee : null);
  const confirmFirst = f.status === "open";
  const said = note.trim() ? { triage_note: note.trim() } : {};

  function save() {
    if (!chosen) return;
    const give: Record<string, unknown> = { assignee_id: chosen.id, status: "assigned" };
    if (a.noteChanged) give.fix_note = a.fixNote;
    const steps = confirmFirst ? [{ status: "confirmed", ...said }, give] : [{ ...give, ...said }];
    a.decide.mutate(steps, {
      onSuccess: () => {
        toast(`${confirmFirst ? "Confirmed and assigned" : "Assigned"} to ${chosen.name}`, { tone: "success" });
        onClose();
        onDone?.();
      },
    });
  }

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title="Assign to a developer"
        description={f.title}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="primary" disabled={!chosen} loading={a.decide.isPending} onClick={save}>
              {confirmFirst ? "Confirm and assign" : "Assign"}
            </Button>
          </>
        }
      >
        <Field id="assign-to" label="Assignee" hint={confirmFirst ? "Confirms the finding as well" : undefined}>
          <Select value={who} onValueChange={setWho}>
            <SelectTrigger id="assign-to">
              <SelectValue placeholder={people.isPending ? "Loading people…" : "Choose someone"} />
            </SelectTrigger>
            <SelectContent>
              {(people.data ?? []).map((u) => (
                <SelectItem key={u.id} value={u.id}>
                  {u.name} · {ROLE_LABEL[u.role] ?? u.role}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
      </DialogContent>
    </Dialog>
  );
}
