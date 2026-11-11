/* An APK is sent in pieces and then analysed (upload.ts). */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/api";
import { apiError, stubApi } from "@/test/harness";
import { analyseApk, setApkUploadDelays, type ApkProgress } from "./upload";

const DETAIL = { id: "a1", package: "com.example.shop" };
const file = (bytes: number) => new File([new Uint8Array(bytes)], "shop.apk");

/** A server that takes pieces of `chunk` bytes; `extra` answers first. */
function server(chunk: number, extra: (method: string, path: string) => unknown = () => undefined) {
  let received = 0;
  const calls = stubApi((method, path, body) => {
    const custom = extra(method, path);
    if (custom !== undefined) return custom;
    if (method === "POST" && path === "/apk/uploads") {
      return { id: "u1", size: (body as { size: number }).size, received: 0, chunk_bytes: chunk };
    }
    const piece = /^\/apk\/uploads\/u1\?offset=(\d+)$/.exec(path);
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
  return { calls, land: (bytes: number) => (received += bytes) };
}

describe("sending an APK in pieces", () => {
  beforeEach(() => setApkUploadDelays(0, 0));
  afterEach(() => vi.unstubAllGlobals());

  it("sends each piece where the last one ended, then asks for the analysis", async () => {
    const { calls } = server(4);
    const seen: ApkProgress[] = [];
    const out = await analyseApk("/targets/t1/apk", file(10), (p) => seen.push(p));
    expect(out).toEqual(DETAIL);
    expect(calls).toEqual([
      "POST /apk/uploads",
      "PUT /apk/uploads/u1?offset=0",
      "PUT /apk/uploads/u1?offset=4",
      "PUT /apk/uploads/u1?offset=8",
      "POST /targets/t1/apk",
    ]);
    expect(seen.map((p) => `${p.phase} ${p.sent}/${p.total}`)).toEqual([
      "uploading 0/10",
      "uploading 4/10",
      "uploading 8/10",
      "uploading 10/10",
      "analysing 10/10",
    ]);
  });

  it("sends a piece again when the connection drops, and gives up after a few tries", async () => {
    let drops = 2;
    const { calls } = server(4, (method, path) => {
      if (method === "PUT" && path.endsWith("offset=4") && drops-- > 0) throw new TypeError("Failed to fetch");
      return undefined;
    });
    await expect(analyseApk("/targets/t1/apk", file(10))).resolves.toEqual(DETAIL);
    expect(calls.filter((c) => c === "PUT /apk/uploads/u1?offset=4")).toHaveLength(3);

    vi.unstubAllGlobals();
    const dead = server(4, (method) => {
      if (method === "PUT") throw new TypeError("Failed to fetch");
      return undefined;
    });
    await expect(analyseApk("/targets/t1/apk", file(10))).rejects.toThrow(/connection was lost/);
    expect(dead.calls.filter((c) => c.startsWith("PUT"))).toHaveLength(4);
    // What was sent is not left on the server.
    expect(dead.calls.at(-1)).toBe("DELETE /apk/uploads/u1");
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
    await expect(analyseApk("/targets/t1/apk", file(10))).resolves.toEqual(DETAIL);
    expect(s.calls.filter((c) => c.startsWith("PUT"))).toEqual([
      "PUT /apk/uploads/u1?offset=0",
      "PUT /apk/uploads/u1?offset=0", // told: 4 bytes are here
      "PUT /apk/uploads/u1?offset=4",
      "PUT /apk/uploads/u1?offset=8",
    ]);
  });

  it("waits its turn when the analyser is busy, without sending the file again", async () => {
    let busy = 2;
    const { calls } = server(4, (method, path) =>
      method === "POST" && path === "/targets/t1/apk" && busy-- > 0 ? apiError(429, "Other APKs are being analysed") : undefined,
    );
    await expect(analyseApk("/targets/t1/apk", file(6))).resolves.toEqual(DETAIL);
    expect(calls.filter((c) => c === "POST /targets/t1/apk")).toHaveLength(3);
    expect(calls.filter((c) => c.startsWith("PUT"))).toHaveLength(2);
  });

  it("stops at once on a refusal, and says what the server said", async () => {
    stubApi((method, path) =>
      method === "POST" && path === "/apk/uploads" ? apiError(413, "APK exceeds 200 MB") : undefined,
    );
    const refused = analyseApk("/targets/t1/apk", file(10));
    await expect(refused).rejects.toBeInstanceOf(ApiError);
    await expect(refused).rejects.toThrow("APK exceeds 200 MB");

    vi.unstubAllGlobals();
    const calls = stubApi(() => undefined);
    await expect(analyseApk("/targets/t1/apk", file(0))).rejects.toThrow("This file is empty");
    expect(calls).toEqual([]);
  });
});
