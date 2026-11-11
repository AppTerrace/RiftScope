/* A large file is sent in pieces, then the request that uses it names the
   upload (upload.ts). */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/api";
import { apiError, stubApi } from "@/test/harness";
import { setUploadDelays, uploadInPieces, type UploadProgress } from "./upload";

const DETAIL = { id: "a1", package: "com.example.shop" };
const file = (bytes: number) => new File([new Uint8Array(bytes)], "shop.apk");
const send = (f: File, onProgress?: (p: UploadProgress) => void) =>
  uploadInPieces<typeof DETAIL>("apk", "/targets/t1/apk", f, onProgress);

/** A server that takes pieces of `chunk` bytes; `extra` answers first. */
function server(chunk: number, extra: (method: string, path: string) => unknown = () => undefined) {
  let received = 0;
  const kinds: string[] = [];
  const calls = stubApi((method, path, body) => {
    const custom = extra(method, path);
    if (custom !== undefined) return custom;
    if (method === "POST" && path === "/uploads") {
      kinds.push((body as { kind: string }).kind);
      return { id: "u1", size: (body as { size: number }).size, received: 0, chunk_bytes: chunk };
    }
    const piece = /^\/uploads\/u1\?offset=(\d+)$/.exec(path);
    if (method === "PUT" && piece) {
      if (Number(piece[1]) !== received) {
        return new Response(JSON.stringify({ detail: { message: "elsewhere", received } }), {
          status: 409,
          headers: { "content-type": "application/json" },
        });
      }
      received += (body as Blob).size;
      return { id: "u1", size: 0, received, chunk_bytes: chunk };
    }
    if (method === "DELETE") return new Response(null, { status: 204 });
    if (method === "POST" && path === "/targets/t1/apk") {
      return (body as FormData).get("upload") === "u1" ? DETAIL : apiError(422, "no upload named");
    }
    return undefined;
  });
  return { calls, kinds, land: (bytes: number) => (received += bytes) };
}

describe("sending a file in pieces", () => {
  beforeEach(() => setUploadDelays(0, 0));
  afterEach(() => vi.unstubAllGlobals());

  it("sends each piece where the last one ended, then asks for the analysis", async () => {
    const { calls, kinds } = server(4);
    const seen: UploadProgress[] = [];
    const out = await send(file(10), (p) => seen.push(p));
    expect(out).toEqual(DETAIL);
    expect(kinds).toEqual(["apk"]); // the server is told what kind of file is coming
    expect(calls).toEqual([
      "POST /uploads",
      "PUT /uploads/u1?offset=0",
      "PUT /uploads/u1?offset=4",
      "PUT /uploads/u1?offset=8",
      "POST /targets/t1/apk",
    ]);
    expect(seen.map((p) => `${p.phase} ${p.sent}/${p.total}`)).toEqual([
      "uploading 0/10",
      "uploading 4/10",
      "uploading 8/10",
      "uploading 10/10",
      "processing 10/10",
    ]);
  });

  it("sends a piece again when the connection drops, and gives up after a few tries", async () => {
    let drops = 2;
    const { calls } = server(4, (method, path) => {
      if (method === "PUT" && path.endsWith("offset=4") && drops-- > 0) throw new TypeError("Failed to fetch");
      return undefined;
    });
    await expect(send(file(10))).resolves.toEqual(DETAIL);
    expect(calls.filter((c) => c === "PUT /uploads/u1?offset=4")).toHaveLength(3);

    vi.unstubAllGlobals();
    const dead = server(4, (method) => {
      if (method === "PUT") throw new TypeError("Failed to fetch");
      return undefined;
    });
    await expect(send(file(10))).rejects.toThrow(/connection was lost/);
    expect(dead.calls.filter((c) => c.startsWith("PUT"))).toHaveLength(4);
    // What was sent is not left on the server.
    expect(dead.calls.at(-1)).toBe("DELETE /uploads/u1");
  });

  it("carries on from where the server says the upload is", async () => {
    // The first piece arrived, but its answer was lost on the way back.
    let lost = true;
    const s = server(4, (method, path) => {
      if (method === "PUT" && path.endsWith("offset=0") && lost) {
        lost = false;
        s.land(4);
        throw new TypeError("Failed to fetch");
      }
      return undefined;
    });
    await expect(send(file(10))).resolves.toEqual(DETAIL);
    expect(s.calls.filter((c) => c.startsWith("PUT"))).toEqual([
      "PUT /uploads/u1?offset=0",
      "PUT /uploads/u1?offset=0", // told: 4 bytes are here
      "PUT /uploads/u1?offset=4",
      "PUT /uploads/u1?offset=8",
    ]);
  });

  it("waits its turn when the analyser is busy, without sending the file again", async () => {
    let busy = 2;
    const { calls } = server(4, (method, path) =>
      method === "POST" && path === "/targets/t1/apk" && busy-- > 0 ? apiError(429, "Other APKs are being analysed") : undefined,
    );
    await expect(send(file(6))).resolves.toEqual(DETAIL);
    expect(calls.filter((c) => c === "POST /targets/t1/apk")).toHaveLength(3);
    expect(calls.filter((c) => c.startsWith("PUT"))).toHaveLength(2);
  });

  it("stops at once on a refusal, and says what the server said", async () => {
    stubApi((method, path) =>
      method === "POST" && path === "/uploads" ? apiError(413, "APK exceeds 200 MB") : undefined,
    );
    const refused = send(file(10));
    await expect(refused).rejects.toBeInstanceOf(ApiError);
    await expect(refused).rejects.toThrow("APK exceeds 200 MB");

    vi.unstubAllGlobals();
    const calls = stubApi(() => undefined);
    await expect(send(file(0))).rejects.toThrow("This file is empty");
    expect(calls).toEqual([]);
  });
});
