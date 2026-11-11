import { api, ApiError } from "@/lib/api";
import type { ApkAnalysisDetail } from "@/lib/types_apk";

/* An APK goes to the server in pieces, then is analysed.

   Sent as one request, a large APK has to pass everything in front of the API
   in one go, and a reverse proxy that gives a request a minute to arrive, or
   refuses a body over 100 MB, ends it before the API sees it. A piece is a few
   megabytes: it is through in seconds, and one that fails is sent again
   instead of the whole file. */

/** Where an upload is: bytes sent of the total, then the analysis. */
export interface ApkProgress {
  phase: "uploading" | "analysing";
  sent: number;
  total: number;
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
// The analyser takes two APKs at once; a third waits its turn for about a minute.
const BUSY_ATTEMPTS = 12;
let retryDelayMs = 1000;
let busyDelayMs = 5000;

/** Tests wait no time between attempts. */
export function setApkUploadDelays(retryMs: number, busyMs: number): void {
  retryDelayMs = retryMs;
  busyDelayMs = busyMs;
}

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** A dropped connection or an overloaded server: worth another try. */
function passing(e: unknown): boolean {
  return !(e instanceof ApiError) || e.status >= 500 || e.status === 429;
}

async function sendPiece(staged: StagedUpload, file: File, offset: number): Promise<number> {
  const piece = file.slice(offset, offset + staged.chunk_bytes);
  for (let attempt = 1; ; attempt++) {
    try {
      const out = await api.putBytes<StagedUpload>(`/apk/uploads/${staged.id}?offset=${offset}`, piece);
      return out.received;
    } catch (e) {
      // The piece arrived but its answer did not: the server says where the
      // upload is, and it carries on from there.
      if (e instanceof ApiError && e.status === 409) {
        const received = (e.detail as { received?: unknown } | null)?.received;
        if (typeof received === "number" && received !== offset) return received;
      }
      if (!passing(e) || attempt >= PIECE_ATTEMPTS) {
        throw e instanceof ApiError
          ? e
          : new ApiError(0, "The connection was lost while uploading. Check the network and try again.");
      }
      await wait(retryDelayMs * attempt);
    }
  }
}

async function analyse(path: string, uploadId: string): Promise<ApkAnalysisDetail> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await api.postForm<ApkAnalysisDetail>(path, { upload: uploadId });
    } catch (e) {
      // Busy with other APKs: the upload is kept, so only the request is repeated.
      if (!(e instanceof ApiError && e.status === 429) || attempt >= BUSY_ATTEMPTS) throw e;
      await wait(busyDelayMs);
    }
  }
}

/** Upload `file` and have it analysed by `path` — `/projects/{id}/apk` or
 *  `/targets/{id}/apk`. `onProgress` is told how far along it is. */
export async function analyseApk(
  path: string,
  file: File,
  onProgress?: (p: ApkProgress) => void,
): Promise<ApkAnalysisDetail> {
  if (file.size === 0) throw new ApiError(400, "This file is empty");
  const total = file.size;
  const staged = await api.post<StagedUpload>("/apk/uploads", { filename: file.name, size: total });
  try {
    let sent = 0;
    onProgress?.({ phase: "uploading", sent, total });
    while (sent < total) {
      sent = await sendPiece(staged, file, sent);
      onProgress?.({ phase: "uploading", sent, total });
    }
    onProgress?.({ phase: "analysing", sent: total, total });
    return await analyse(path, staged.id);
  } catch (e) {
    // Nothing is left behind. Once analysed the upload is gone already, and
    // this is a 404 nobody needs to hear about.
    void api.del(`/apk/uploads/${staged.id}`).catch(() => undefined);
    throw e;
  }
}
