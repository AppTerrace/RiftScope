import { FileUp } from "lucide-react";
import { useRef } from "react";

import { Button, Field } from "@/components/ui";

function fileSize(n: number): string {
  return n < 1048576 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

/** Pick one APK file: a button and the name of what was picked. */
export function ApkFileField({
  id,
  file,
  onChange,
  disabled,
  hint,
}: {
  id: string;
  file: File | null;
  onChange: (file: File | null) => void;
  disabled?: boolean;
  hint?: string;
}) {
  const ref = useRef<HTMLInputElement>(null);
  return (
    <Field id={id} label="APK file" hint={hint}>
      <input
        ref={ref}
        id={id}
        type="file"
        accept=".apk,application/vnd.android.package-archive"
        className="sr-only"
        disabled={disabled}
        onChange={(e) => {
          onChange(e.target.files?.[0] ?? null);
          e.target.value = ""; // the same file can be picked again
        }}
      />
      <div className="flex items-center gap-2">
        <Button type="button" size="sm" variant="secondary" disabled={disabled} onClick={() => ref.current?.click()}>
          <FileUp /> {file ? "Choose another" : "Choose file"}
        </Button>
        <span className="min-w-0 truncate font-mono text-xs text-fg-muted">
          {file ? `${file.name} · ${fileSize(file.size)}` : "No file chosen"}
        </span>
      </div>
    </Field>
  );
}
