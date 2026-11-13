# Load-test harness

The scripts behind `docs/load-test-2026-11-13.md`. They are a snapshot of what was run, not a
polished tool: paths are the ones of that run (`/home/user/loadtest` for this directory's
contents, `/home/user/RiftScope` and `/home/user/UpdateServer` for the two checkouts), so
either recreate that layout or replace the prefixes.

What it expects to be running on the same machine, as in the compose files but without Docker:
PostgreSQL 16 on 127.0.0.1:5432 with the `riftscope` and `updateserver` databases, each API under
uvicorn (`svc.sh` starts them: RiftScope on 8000, Update Server on 8100), and nginx with each
repository's `web/nginx.conf` in front (RiftScope on 8080, Update Server on 8180). A virtualenv
with `locust`, `httpx`, `psutil` and `pyjwt` drives the load. `rs.env` / `us.env` hold the
`RS_*` / `US_*` settings of the run, test-only secrets included, and are not kept here.

| file | what it does |
|---|---|
| `run.sh LABEL FILE CLASS HOST STAGES PIDFILE DB [K=V…]` | one stepped run: samples CPU and memory, runs Locust headless, prints the per-step table |
| `lt_common.py` | per-request CSV log; `STAGES="users:seconds,…"` load shape |
| `sampler.py` | CPU and memory of the API, PostgreSQL, nginx, Locust and the scan worker, once a second |
| `analyze.py RUN_DIR [--by-name]` | per-step throughput, errors, latency percentiles, CPU, memory |
| `svc.sh` | start/stop an API pinned to chosen cores (optionally several workers, or extra uvicorn arguments via `UVICORN_ARGS`); pin PostgreSQL |
| `pool_fix.py` | test-only launcher: the unmodified app with a larger database pool |

Never point these at a deployment you do not own, and never at production: the ramps are
designed to push the server past the point where it stops answering.
