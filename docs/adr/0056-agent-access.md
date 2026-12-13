# 0056. An outside agent reaches RiftScope through one layer of tools that read or propose, as the person whose token it carries; no tool approves anything

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-12-10-next-features.md` (sections 2, 3, 8, 9 and 11) and `api/app/agent_tools/`, `api/app/agent_mcp.py`, `api/app/agent_access.py` and `api/app/routers/agent_access.py`; the decision itself was taken on 10 December 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

Testers and developers work with agents of their own. Before this decision such an agent could not read RiftScope. The plan of 10 December 2026 proposed that RiftScope answer the Model Context Protocol as a server (section 3), under the rules every part of that plan keeps (section 2): nothing approves, grants or sends; a model's word is never a finding; text from a target is data; leaving the installation is a switch a person sets; one set of rights.

What a tool returns goes to a model RiftScope does not choose. The module says so: "RiftScope cannot know which model that is. So it is a switch a person sets, off until an administrator turns it on" (`api/app/agent_access.py:1`).

## Decision

1. The tools are declared once, in one package (`api/app/agent_tools/__init__.py:1`). A tool acts as one person and "can do no more than that person": it calls the same functions the API's routes call, with that person's role and scoping (record 0045).
2. A tool reads, or it leaves something for a person to decide: a plan waiting for approval, a proposal in the review queue, a draft of a finding. "No tool approves, grants, verifies or releases anything; no tool reads a stored credential."
3. A test walks the tool list and fails where a tool can reach a route held to a signed-in person (`api/tests/test_agent_tools_guard.py:1`). A new tool has to pass it before an agent can call it.
4. Text a target wrote comes back masked and fenced, in fields named as untrusted. The propose tools take ids the read tools returned, not free addresses, so an agent that was steered by a target's text still cannot name a host (section 3.3).
5. A finding an agent writes down is a draft in a table of its own. No list, count or report reads it until its owner confirms it (`api/app/models.py:2576`).
6. The endpoint signs in with a personal API token and nothing else, never a session cookie (`api/app/routers/agent_access.py:1`; record 0044). A read-only token gets the read tools only. A client viewer's token is refused.
7. The switch is off by default, an administrator's, and audited. A server setting holds it off whatever is saved. An air-gapped installation is off unless the operator set it on (`api/app/agent_access.py:49`; record 0048).
8. Agent access is a licensed feature (`api/app/entitlements.py:69`).
9. The endpoint keeps no state between requests. One module imports the protocol's SDK, and it is loaded only when a request arrives while agent access is on (`api/app/agent_mcp.py:1`).
10. RiftScope is a server only. It is not a client of other servers of the protocol. The plan gives the reason: "It would let content from outside decide what a run does" (section 8).
11. The built-in chat, Ask, is a second front of the same layer and is handed the read tools only (`api/app/ai/ask/__init__.py:1`).

## Consequences

- The worst an agent can do through RiftScope is fill a review queue, which a rate limit bounds (section 3.3).
- What an agent can do is what its token's owner can do, less everything held to a person. There is no second set of rights to keep in step.
- Every tool call is in the audit log (`api/app/agent_tools/__init__.py:1`).
- The protocol and its SDK move quickly; the SDK is pinned to one major version (`api/pyproject.toml:38`), and a new revision of the protocol is work in one module.
- Two things differ from the plan, and its progress table says so (section 11): the page is under Admin, not System; and no run by hand from a real client has been made.
