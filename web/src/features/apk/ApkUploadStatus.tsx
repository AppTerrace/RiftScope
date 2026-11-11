import { Spinner } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { ApkProgress } from "./upload";

const MB = 1048576;

/** How far an upload has got: megabytes sent with a bar, then the analysis. */
export function ApkUploadStatus({
  progress,
  name,
  className,
}: {
  progress: ApkProgress | null;
  /** The file, where the surrounding form does not already show it. */
  name?: string;
  className?: string;
}) {
  const uploading = progress === null || progress.phase === "uploading";
  const percent = progress && progress.total > 0 ? Math.floor((progress.sent / progress.total) * 100) : 0;
  const file = name ? <span className="font-mono text-fg">{name}</span> : null;
  return (
    <div role="status" className={cn("bg-bg-subtle px-3 py-2 text-xs text-fg-muted", className)}>
      <div className="flex items-center gap-2">
        <Spinner />
        {uploading ? (
          <span>
            Uploading {file}
            {progress && (
              <>
                {file ? " — " : ""}
                {(progress.sent / MB).toFixed(0)} of {(progress.total / MB).toFixed(0)} MB ({percent}%)
              </>
            )}
          </span>
        ) : (
          <span>
            Uploaded. Analysing{file ? " " : ""}
            {file} — a large app can take a minute.
          </span>
        )}
      </div>
      {uploading && progress && (
        <div
          role="progressbar"
          aria-label="Upload"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={percent}
          className="mt-2 h-1 overflow-hidden rounded-full bg-border"
        >
          <div className="h-full bg-accent transition-[width]" style={{ width: `${percent}%` }} />
        </div>
      )}
    </div>
  );
}
