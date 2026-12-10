import { api, ApiError } from "./api";

/* A large file goes to the server in pieces, then the request that uses it
   names the upload instead of carrying the file.

   Sent as one request, a large file has to pass everything in front of the API
   in one go, and a reverse proxy that gives a request a minute to arrive, or
   refuses a body over 100 MB, ends it before the API sees it. A piece is a few
   megabytes: it is through in seconds, and one that fails is sent again
   instead of the whole file. */

/** The kinds of file the server takes in pieces (api/app/uploads.py). */
export type UploadKind = "apk" | "nuclei_templates" | "bundle" | "har";

/** Where an upload is: bytes sent of the total, then the server's own work on
 *  the file (analysing, extracting, verifying). */
export interface UploadProgress {
  phase: "uploading" | "processing";
  sent: number;
  total: number;
}

/** Megabytes sent of the total, as "64 of 181 MB (35%)". */
export function uploadProgressLabel(progress: UploadProgress): string {
  const mb = (bytes: number) => (bytes / 1048576).toFixed(0);
  return `${mb(progress.sent)} of ${mb(progress.total)} MB (${uploadPercent(progress)}%)`;
}

export function uploadPercent(progress: UploadProgress): number {
  return progress.total > 0 ? Math.floor((progress.sent / progress.total) * 100) : 0;
}

interface StagedUpload {
  id: string;
  size: number;
  /** Bytes the server holds; the next piece starts here. */
  received: number;
  chunk_bytes: number;
}

// A piece that fails for a passing reason is sent again this many times.
const PIECE_ATTEMPTS = 4;
// A server busy with other files of the kind (it analyses two APKs at once)
// says so with 429, and keeps the upload. The request waits its turn for as
// long as the two analyses ahead of it may take — five minutes — before a
// file that already arrived is given up and has to be sent again.
const BUSY_ATTEMPTS = 60;
let retryDelayMs = 1000;
let busyDelayMs = 5000;

/** Tests wait no time between attempts. */
export function setUploadDelays(retryMs: number, busyMs: number): void {
  retryDelayMs = retryMs;
  busyDelayMs = busyMs;
}

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** A dropped connection or an overloaded server: worth another try. */
function passing(e: unknown): boolean {
  return !(e instanceof ApiError) || e.status === 0 || e.status >= 500 || e.status === 429;
}

async function sendPiece(staged: StagedUpload, file: File, offset: number): Promise<number> {
  const piece = file.slice(offset, offset + staged.chunk_bytes);
  for (let attempt = 1; ; attempt++) {
    try {
      const out = await api.putBytes<StagedUpload>(`/uploads/${staged.id}?offset=${offset}`, piece);
      return out.received;
    } catch (e) {
      // The piece arrived but its answer did not: the server says where the
      // upload is, and it carries on from there.
      if (e instanceof ApiError && e.status === 409) {
        const received = (e.detail as { received?: unknown } | null)?.received;
        if (typeof received === "number" && received !== offset) return received;
      }
      if (!passing(e) || attempt >= PIECE_ATTEMPTS) {
        // Status 0 is the request that never got an answer (see api.ts).
        throw e instanceof ApiError && e.status !== 0
          ? e
          : new ApiError(0, "The connection was lost while uploading. Check the network and try again.");
      }
      await wait(retryDelayMs * attempt);
    }
  }
}

async function finish<T>(path: string, uploadId: string): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await api.postForm<T>(path, { upload: uploadId });
    } catch (e) {
      // Busy: the upload is kept, so only the request is repeated.
      if (!(e instanceof ApiError && e.status === 429) || attempt >= BUSY_ATTEMPTS) throw e;
      await wait(busyDelayMs);
    }
  }
}

/** Upload `file` as a `kind` of file, then POST to `path` — the endpoint that
 *  takes that kind — naming the upload. Resolves with that endpoint's answer.
 *  `onProgress` is told how far along it is. */
export async function uploadInPieces<T>(
  kind: UploadKind,
  path: string,
  file: File,
  onProgress?: (p: UploadProgress) => void,
): Promise<T> {
  if (file.size === 0) throw new ApiError(400, "This file is empty");
  const total = file.size;
  const staged = await api.post<StagedUpload>("/uploads", { kind, filename: file.name, size: total });
  try {
    let sent = 0;
    onProgress?.({ phase: "uploading", sent, total });
    while (sent < total) {
      sent = await sendPiece(staged, file, sent);
      onProgress?.({ phase: "uploading", sent, total });
    }
    onProgress?.({ phase: "processing", sent: total, total });
    return await finish<T>(path, staged.id);
  } catch (e) {
    // Nothing is left behind. Once the file was used the upload is gone
    // already, and this is a 404 nobody needs to hear about.
    void api.del(`/uploads/${staged.id}`).catch(() => undefined);
    throw e;
  }
}
