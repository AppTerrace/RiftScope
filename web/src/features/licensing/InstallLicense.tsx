import { ChevronDown, ClipboardPaste, KeyRound, Upload } from "lucide-react";
import { useRef, useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Field,
  inputClass,
} from "@/components/ui";
import { cn } from "@/lib/cn";
import { toast } from "@/lib/toast";
import { useInstallLicense, useLicenseKey, type LicenseKeyForm } from "./license";

/** Install license: upload the `.riftlicense` file, or paste the license key. */
export function InstallLicense() {
  const fileRef = useRef<HTMLInputElement>(null);
  const [pasting, setPasting] = useState(false);
  // A license is a few kilobytes: one request, as it always was.
  const upload = useInstallLicense();

  return (
    <>
      <input
        ref={fileRef}
        type="file"
        accept=".riftlicense,application/json,.json"
        className="hidden"
        onChange={(ev) => {
          const file = ev.target.files?.[0];
          if (file) {
            upload.mutate({ file }, { onError: (e) => toast("Rejected", { tone: "error", description: e.message }) });
          }
          ev.target.value = "";
        }}
      />
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm" loading={upload.isPending}>
            <KeyRound /> Install license <ChevronDown />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem onSelect={() => fileRef.current?.click()}>
            <Upload /> Upload file
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => setPasting(true)}>
            <ClipboardPaste /> Paste a license key
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <PasteKeyDialog open={pasting} onOpenChange={setPasting} />
    </>
  );
}

function PasteKeyDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const form = useLicenseKey({ onInstalled: () => close() });

  // Radix does not call onOpenChange for a programmatic close: clear here too.
  function close() {
    onOpenChange(false);
    form.clear();
  }

  return (
    <Dialog open={open} onOpenChange={(o) => (o ? onOpenChange(true) : close())}>
      <DialogContent
        className="max-w-[520px]"
        title="Paste a license key"
        description="The key your vendor sent. It starts with RSK1-."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              type="submit"
              form="license-key-form"
              size="sm"
              variant="primary"
              loading={form.install.isPending}
              disabled={!form.ready}
            >
              Install
            </Button>
          </>
        }
      >
        <form id="license-key-form" onSubmit={form.submit}>
          <LicenseKeyField id="license-key" label="License key" form={form} />
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Where a license key or activation key is pasted: monospace, as many lines
 *  as it takes, and the server's reason when it refuses the key. */
export function LicenseKeyField({ id, label, form }: { id: string; label: string; form: LicenseKeyForm }) {
  return (
    <Field id={id} label={label} error={form.install.error?.message}>
      <textarea
        id={id}
        rows={5}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        autoComplete="off"
        placeholder="RSK1-…"
        value={form.key}
        onChange={(e) => form.change(e.target.value)}
        className={cn(inputClass, "h-auto min-h-28 resize-y py-2 font-mono text-xs leading-5")}
      />
    </Field>
  );
}
