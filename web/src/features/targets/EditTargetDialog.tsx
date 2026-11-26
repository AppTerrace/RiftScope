import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { displayAddress } from "@/lib/format";
import { TARGET_TYPE } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Target, TargetType } from "@/lib/types";

/** The kinds a target can be changed between. A mobile app is a file and a
 *  network range many hosts: each is added as one and stays one (the API
 *  refuses the change, api/app/routers/targets.py update_target). */
const RETYPABLE: TargetType[] = ["web_app", "api", "host"];

/** Rename a target, and change its type where that is allowed. */
export function EditTargetDialog({
  target,
  open,
  onOpenChange,
}: {
  target: Target;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const qc = useQueryClient();
  const [label, setLabel] = useState(target.label);
  const [type, setType] = useState<TargetType>(target.type);
  const retypable = RETYPABLE.includes(target.type);
  const changed = label.trim() !== target.label || type !== target.type;

  const save = useMutation({
    mutationFn: () =>
      api.patch<Target>(`/targets/${target.id}`, {
        label: label.trim(),
        ...(type !== target.type ? { type } : {}),
      }),
    onSuccess: () => {
      for (const key of [["target", target.id], ["targets"], ["project-targets", target.project_id]]) {
        qc.invalidateQueries({ queryKey: key });
      }
      toast("Target saved", { tone: "success" });
      onOpenChange(false);
    },
  });

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (changed && !save.isPending) save.mutate();
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (o) {
          setLabel(target.label);
          setType(target.type);
          save.reset();
        }
        onOpenChange(o);
      }}
    >
      <DialogContent
        title="Edit target"
        description={<span className="font-mono text-xs">{displayAddress(target.base_url)}</span>}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              type="submit"
              form="edit-target"
              size="sm"
              variant="primary"
              disabled={!changed}
              loading={save.isPending}
            >
              Save
            </Button>
          </>
        }
      >
        <form id="edit-target" className="space-y-4" onSubmit={onSubmit}>
          <Field id="et-label" label="Name" hint="Optional · without one, the address is the name">
            <Input id="et-label" value={label} maxLength={200} onChange={(e) => setLabel(e.target.value)} />
          </Field>
          <Field
            id="et-type"
            label="Type"
            tip={
              retypable
                ? "A web app, an API and a host can be changed into one another."
                : "A mobile app or a network range is added as one, and stays one."
            }
          >
            <Select value={type} onValueChange={(v) => setType(v as TargetType)} disabled={!retypable}>
              <SelectTrigger id="et-type">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(retypable ? RETYPABLE : [target.type]).map((k) => (
                  <SelectItem key={k} value={k}>
                    {TARGET_TYPE[k]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          {save.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(save.error as ApiError).message}
            </p>
          )}
        </form>
      </DialogContent>
    </Dialog>
  );
}
