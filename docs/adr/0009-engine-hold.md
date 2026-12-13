# 0009. Nuclei and ZAP run in a network whose only way out is the scope proxy

- Status: accepted
- Date: 2026-12-11
- Matrix rows: A2b

## Context

Row A2b is the owner's requirement, not a clause of a standard: sub-engines cannot leave scope even if they ignore the proxy.

Nuclei and ZAP are other people's programs. RiftScope starts each with a proxy setting (`nuclei -proxy`, ZAP's `network.connection.httpProxy`) that points at the scope proxy (`api/app/scanning/egress_proxy.py`), which decides every connection by the project's authorization. The setting is a request. Two things were known to go around it:

1. A Nuclei template with a `tcp:` block opens its own socket. RiftScope's screen (`nuclei_screen.py`) hands Nuclei only templates that speak HTTP alone, which rests on the screen knowing every such behaviour.
2. Nuclei 3.11.1 sends a template that asks for pipelined requests on connections it opens itself. The screen holds those back too.

What stood behind the screen was `deploy/worker-egress.sh`: a script an operator runs by hand on the Docker host, for IPv4 only, with the targets' addresses typed in, to be run again whenever the container is recreated. Compose does not apply it.

## Decision

1. An engine is started through `api/app/scanning/engine_cell.py`. That helper forks a small process (the door) that stays in the network it was started in, then moves itself into a new user namespace and a new network namespace, brings the loopback interface up, listens on the scope proxy's port at 127.0.0.1, gives up every capability a program it starts could inherit, sets `no_new_privs`, and starts the engine. Each connection the engine makes to that port is carried to the real scope proxy: the door opens a connection to the proxy's address, which is the only address it was given, and passes it in over a socket pair.
2. Inside the namespace there is a loopback interface and nothing else. There is no route to the target, the database, the other services or the internet, for IPv4 or IPv6. The engine's command line is unchanged: the proxy's address is the same inside as outside.
3. `RS_ENGINE_HOLD` decides what happens where a host does not let an ordinary user make user namespaces. `auto` (the default) starts the engine as before and says so: a warning in the system check row *Engines held to the scope proxy*, and a line in the log when a process that scans starts. `required` does not start the engine; the scan's account says "not run" and why. `off` does not try.
4. Whether the host allows it is tried once in a process (`engine_hold.tried`), with a client of the module's own and two listeners on the loopback interface. Nothing is sent to any other address.
5. An engine run that was started this way is marked (`EngineResult.confined`, `confined` in the scan's stored coverage), and the scan's details say so.
6. Stopping is unchanged. The engine is in the process group RiftScope already signals; the helper leaves when the engine has. If the helper alone is killed, the engine and the door are killed with it (`PR_SET_PDEATHSIG`).
7. The condition is the one Chromium's sandbox already has. Under Docker that is the profile `deploy/seccomp-chromium.json`, which `.env.example` sets. No capability is added to the container, no sidecar, no firewall rule, and the targets' addresses need not be known.

## What it does not do

- It holds the engines' processes. The built-in checks and the scan's browser send through RiftScope's own client, where the scope check is; `deploy/worker-egress.sh` holds the whole container and stays documented.
- It does not let the proxy see inside an HTTPS tunnel. A path or a method inside a tunnel is still the engine's to keep to: the screen for Nuclei, the plan and the replacer rules for ZAP. This part of row A2b stays open.
- The engine keeps the worker's user and file system. It cannot trace or read the memory of processes outside its user namespace, and it reaches no socket but the proxy's; it can still read files that user can read.

## Not chosen

- **Firewall rules in the container, by group owner.** Needs `CAP_NET_ADMIN` in the worker or a privileged sidecar, a second group for the engines, and rules for IPv6 beside IPv4. More privilege to hold programs that need less.
- **A separate container for each engine run.** Needs the Docker socket in the worker, which is root on the host.
- **`required` as the default.** An installation that upgrades without the profile would lose Nuclei and ZAP with the upgrade. The owner can set it; the system check shows where it would bite.
- **The scope proxy on a Unix socket.** The engines speak to a TCP proxy only, so a relay is needed either way; the door keeps the proxy's code as it was.

## Evidence

- `api/tests/test_engine_hold.py`: a program in an engine's place asks once through the real scope proxy and once by itself. In the cell the first arrives, an out-of-scope request is refused by the proxy with 403, and the direct connection is refused though the server is on the same machine; outside the cell the direct connection arrives. Also: the cell's interfaces and capabilities, exit status and output, both ways of stopping, the three modes, the system check row and the log line.
- `.github/smoke-nuclei/check_nuclei.py` and `.github/smoke-zap/check_zap.py` run the real engines through `NucleiEngine.run` and `ZapEngine.run`. On 2026-12-11 they were run on a development machine with `RS_ENGINE_HOLD=required` against servers on that machine only: Nuclei 3.11.1 and ZAP 2.17.0 (the releases the image pins, checked against the checksums in `deploy/Dockerfile.api`) passed every existing check inside the cell. The Nuclei check gained one: a `tcp:` template run without the screen reaches a listener inside the cell and matches, and reaches nothing at a listener outside it.
- Not yet shown: the same two checks inside the built image under Docker with the profile. The CI job that runs them is in the repository; the account's Actions were not running when this was written.
