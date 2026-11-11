import { cn } from "@/lib/cn";
import { uploadPercent, uploadProgressLabel, type UploadProgress } from "@/lib/upload";
import { Spinner } from "./Spinner";

/** How far an upload sent in pieces has got: megabytes sent with a bar, then
 *  what the server does with the file. */
export function UploadStatus({
  progress,
  name,
  after,
  className,
}: {
  progress: UploadProgress | null;
  /** The file, where the surrounding form does not already show it. */
  name?: string;
  /** What happens once it is uploaded, e.g. "Analysing — this can take a minute." */
  after: string;
  className?: string;
}) {
  const uploading = progress === null || progress.phase === "uploading";
  const percent = progress ? uploadPercent(progress) : 0;
  const file = name ? <span className="font-mono text-fg">{name}</span> : null;
  return (
    <div role="status" className={cn("bg-bg-subtle px-3 py-2 text-xs text-fg-muted", className)}>
      <div className="flex items-center gap-2">
        <Spinner />
        {uploading ? (
          <span>
            Uploading {file}
            {progress && (file ? " — " : "") + uploadProgressLabel(progress)}
          </span>
        ) : (
          <span>
            Uploaded{file ? " " : ""}
            {file}. {after}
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
