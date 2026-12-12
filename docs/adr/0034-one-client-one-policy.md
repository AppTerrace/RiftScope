# 0034. Every request to a target passes one client and one policy, and the engines that are not ours go through a proxy that asks the same policy

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/policy.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `README.md` (*Non-negotiable invariants*) and `docs/scan-flow.md` section 3; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The fourth of the README's invariants is "Scope enforced below the AI — an egress proxy constrains the engine; it cannot reach anything the proxy does not allow" (`README.md:38`). The plans written later take it as given: "Every request through the scope guard, the connection pinned to the address that was judged" (`docs/plan-2026-11-26-flexible-attacker.md`, section 3), and "A model-written request has no other door" (`docs/plan-2026-11-27-model-attacker.md`, section 3).

Two reasons are written down. The policy is one pure function "so it can be exhaustively tested" (`api/app/scanning/policy.py:3`). A request connects to the exact address the policy judged, with no second DNS lookup, "so a rebinding name cannot swap in an internal address" (`README.md:329`).

## Decision

1. The policy is one function, `evaluate` (`api/app/scanning/policy.py:222`). It is deny by default. The host must be in the project's scope, and the port among the ports in scope; the time must be inside the authorization window; an address in a private, loopback, link-local or reserved range is refused unless the project records that the Rules of Engagement authorize it; and the cloud metadata addresses need a grant of their own.
2. The built-in checks, the crawl, the sign-in, a retest and the TLS handshakes all send through one client, `ScopedHttpClient` (`api/app/scanning/transport.py:1455`). Before each request it runs one chain, `_vet` (`api/app/scanning/transport.py:2705`): the kill switch and Stop, the target's excluded paths, the policy, the request budget, then the rate limit. The connection is made to the address that was judged.
3. Without the destructive authorization the client sends GET, HEAD and OPTIONS only (`api/app/scanning/transport.py:94`; record 0035).
4. A program that is not ours cannot be made to call the client. Nuclei and ZAP are pointed at a forward proxy, which decides every connection by the same `evaluate` (`api/app/scanning/egress_proxy.py:1`).
5. The scan's browser sends nothing by itself. Each request a page makes is intercepted and asked of the client (`api/app/scanning/transport.py:2957`), and the one proxy the browser is given accepts a connection and closes it (`api/app/scanning/render.py:164`).
6. A request that is refused is written to the request log with its reason, like one that was sent (record 0042).

## Consequences

- Scope is decided in one place for every sender, a check written next year included. A new sender uses the client, or goes through the proxy.
- No model can widen it. An agent proposes a plan and the engine sends; a request a model writes (record 0054) is sent by the same client.
- A setting on Nuclei or ZAP is a request to that program, not a guarantee. Record 0009 put the engines in a network whose only way out is the proxy, and the firewall script of `deploy/README.md` (*Network posture*) holds the whole container.
- The proxy sees the host and port of an HTTPS tunnel and not what is sent inside it. A path or a method inside a tunnel is the engine's to keep to (record 0009, *What it does not do*).
- Later records added rules to the same chain and policy: the rate ceiling across processes (0007), sign-in hosts and the installation's own addresses (0008), and the impact class of each request (0010).
