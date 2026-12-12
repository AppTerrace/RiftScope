# 0040. Nuclei and ZAP run as separate programs behind one adapter interface, started once per scan, with all their traffic through the scope proxy

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/engines.py`, `api/app/scanning/egress_proxy.py` and `deploy/Dockerfile.api`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

RiftScope has its own checks (record 0039) and also runs two engines it did not write: Nuclei and ZAP. Neither can be made to send through the scan's own client. The module's opening comment says what the arrangement is for: "so the scope boundary applies to them exactly as it does to the built-in checks" (`api/app/scanning/engines.py:1`).

No document says why the engines are run as programs and not linked or kept running as services. The reason for that is not on record.

## Decision

1. Each engine is an adapter with one interface: `is_available` and `run` (`api/app/scanning/engines.py:219`). `run` returns an `EngineResult`: the findings in the shape the built-in checks use, whether the engine was there, and what it left out (`api/app/scanning/engines.py:115`).
2. An engine is started as a child process for one scan and exits when it is done, with a fixed argument list and no shell: Nuclei (`api/app/scanning/engines.py:670`), ZAP (`api/app/scanning/engines.py:1074`). ZAP is not kept running between scans (`api/app/config.py:166`).
3. The engine is given the address of a local forward proxy and no other way out. The proxy asks the same policy as the scan's client for every request (`api/app/scanning/egress_proxy.py:1`; record 0034).
4. Nuclei is held to its HTTP templates. Its other protocols "open their own sockets and do not go through an HTTP proxy" (`api/app/scanning/engines.py:15`).
5. The settings that change nothing on the target are the default. Without the scan's destructive authorization, Nuclei runs only templates whose requests are GET, HEAD or OPTIONS, and ZAP runs its spider and its passive scanner and no active scan (`api/app/scanning/engines.py:9`; record 0035).
6. An engine that is not installed reports itself unavailable. The scan goes on with the built-in checks and says so.
7. Each engine is a licensed feature of its own (`api/app/entitlements.py:62`). The built-in checks are in every edition (record 0047).
8. The process that started an engine stops it: at the scan's time limit, on *Stop*, and when the kill switch is engaged (record 0038).

## Consequences

- An engine's findings pass the same normalizing step as every other finding and land in the same table (record 0041).
- A new version of an engine is a new binary in the image, pinned by its checksum in the build (`deploy/Dockerfile.api:87`; record 0020). Nuclei's templates arrive apart from it, as a signed bundle (record 0048).
- Starting ZAP for each scan costs the start of a Java process every time. Nothing of one scan is left in the engine for the next.
- The proxy is the only thing between an engine and the network at this point. A template that opened its own socket would pass it by; that is why point 4 exists, and why record 0009 later put the engine in a network namespace of its own where the host allows it.
- The request log of record 0042 holds an engine's requests as the proxy saw them, under the engine's name: a request over plain HTTP as it was asked, a tunnel over HTTPS as `CONNECT host:port` (`api/app/scanning/runner.py:1922`). The requests inside a tunnel are the engine's own to count.
