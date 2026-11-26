import { useState } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, inputClass } from "@/components/ui";
import { cn } from "@/lib/cn";

/** Rejecting asks once, and for a reason if there is one: it is kept with the
 *  decision. `consequence` says what rejecting does (and does not do).
 *  `withReason` is off where nothing keeps a reason (a schedule). */
export function RejectDialog({
  open,
  onOpenChange,
  title,
  consequence,
  loading,
  onReject,
  withReason = true,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  consequence: string;
  loading: boolean;
  onReject: (note: string) => void;
  withReason?: boolean;
}) {
  const [note, setNote] = useState("");
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) setNote("");
      }}
    >
      <DialogContent
        title={title}
        description={consequence}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="danger" loading={loading} onClick={() => onReject(note.trim())}>
              Reject
            </Button>
          </>
        }
      >
        {withReason && (
          <Field id="reject-note" label="Reason" hint="Optional">
            <textarea
              id="reject-note"
              rows={3}
              maxLength={2000}
              className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
        )}
      </DialogContent>
    </Dialog>
  );
}
