"""What an agent may do in RiftScope, as the person it acts for.

A tool is one thing an agent can ask for: read a project's findings, plan a
scan, draft a finding. This package declares them once and knows nothing of
how they are asked for. Its first front is the Model Context Protocol
endpoint (app/routers/agent_access.py); its second is Ask, the chat built
into RiftScope (app/ai/ask), which is handed the read tools only.

What holds for every tool, whatever the front:

- It acts as one signed-in person and can do no more than that person
  (app/rbac.py, app/scoping.py): the same functions the API's routes call.
- It reads, or it leaves something for a person to decide. No tool approves,
  grants, verifies or releases anything; no tool reads a stored credential.
- Text a target wrote comes back masked and fenced, in fields named as
  untrusted (base.py).
- Every call is written to the audit log (record.py).

``TOOLS`` is the list; ``call`` runs one; ``visible_to`` says which a person
may call.
"""

from app.agent_tools.base import Kind, Tool, ToolError
from app.agent_tools.registry import BY_NAME, TOOLS, call, call_as, is_staff, visible_to

__all__ = [
    "BY_NAME",
    "TOOLS",
    "Kind",
    "Tool",
    "ToolError",
    "call",
    "call_as",
    "is_staff",
    "visible_to",
]
