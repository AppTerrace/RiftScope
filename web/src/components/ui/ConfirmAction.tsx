import type { ReactNode } from "react";

import { Button } from "./Button";
import { Dialog, DialogClose, DialogContent, DialogTrigger } from "./Dialog";

/** A button that removes something, with the question asked first: what goes,
 *  and what is kept. `children` is the button (it opens the question); the
 *  action runs only from the question's own button. */
export function ConfirmAction({
  children,
  title,
  description,
  confirmLabel,
  onConfirm,
}: {
  children: ReactNode;
  title: string;
  /** What is lost and what stays: the consequence, in a sentence. */
  description: ReactNode;
  /** The verb and the thing: "Delete rule", "Remove flow". */
  confirmLabel: string;
  onConfirm: () => void;
}) {
  return (
    <Dialog>
      <DialogTrigger asChild>{children}</DialogTrigger>
      <DialogContent
        title={title}
        description={description}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <DialogClose asChild>
              <Button size="sm" variant="danger" onClick={onConfirm}>
                {confirmLabel}
              </Button>
            </DialogClose>
          </>
        }
      />
    </Dialog>
  );
}
