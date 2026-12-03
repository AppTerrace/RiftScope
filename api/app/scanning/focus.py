"""Focus-scan scoping: map approved spec functions to scanned endpoints.

A Focus scan is restricted to functions a human approved in the Function
Catalog. Each scoped endpoint carries its catalog_function_id so every finding
produced on it traces back to the function (and thus its spec section).
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import CatalogFunctionStatus
from app.models import CatalogFunction, Target
from app.specs.parsers import BODY_PLACES, MAX_BODY_FIELDS

# Parameters of one path a plan carries.
MAX_PARAMS = 40
# Of those, the query parameters a function's page checks are told about —
# as many as a crawl keeps for a page, which is what a plan's estimate allows.
MAX_QUERY_NAMES = 10
_NAME_OK = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]")


def query_names(endpoint: object) -> tuple[str, ...]:
    """The query parameters the specification gives a scoped function, as
    names a probe can carry. The checks that ask about a page's parameters
    are given these for the function's address: a specification knows the
    names, where a page would have to show them."""
    params = endpoint.get("params") if isinstance(endpoint, dict) else None
    out: list[str] = []
    for p in params if isinstance(params, list) else []:
        if not isinstance(p, dict) or str(p.get("in") or "query") != "query":
            continue
        name = str(p.get("name") or "")
        if name and len(name) <= 100 and set(name) <= _NAME_OK and name not in out:
            out.append(name)
    return tuple(out[:MAX_QUERY_NAMES])


_METHOD_ORDER = {"GET": 0, "HEAD": 1, "OPTIONS": 2, "POST": 3, "PUT": 4, "PATCH": 5, "DELETE": 6}


def focus_scope_endpoints(db: Session, target: Target, function_ids: list[uuid.UUID]) -> list[dict]:
    """Resolve approved catalog functions for this target into scoped endpoints.

    Only APPROVED functions belonging to the target are scoped; anything else
    (pending, excluded, another target's, or an unknown id) is dropped.
    """
    if not function_ids:
        return []
    rows = db.scalars(
        select(CatalogFunction).where(
            CatalogFunction.id.in_(function_ids),
            CatalogFunction.target_id == target.id,
            CatalogFunction.status == CatalogFunctionStatus.APPROVED,
        )
    ).all()
    scoped: list[dict] = []
    by_path: dict[str, dict] = {}
    # In one order whatever order the rows came in: a plan is a pure function
    # of what was approved.
    for fn in sorted(rows, key=lambda f: (f.path, _METHOD_ORDER.get(f.method, 9), str(f.id))):
        entry = by_path.get(fn.path)
        if entry is None:
            entry = by_path[fn.path] = {
                "function_id": str(fn.id),
                "path": fn.path,
                "method": fn.method,
                "name": fn.name,
                # What the destructive classes need to attack the function as
                # an API's (scanning/api_attacks.py): every approved method of
                # the path, its parameters, and who the specification says it
                # is for.
                "methods": [],
                "params": [],
                "role": fn.role_required or "",
                # Per method that writes: the fields of its body, where the
                # specification states them (app/specs/parsers.py).
                "bodies": {},
                # The methods a person said only read, though they are sent
                # with a body (a search by POST): never any but POST.
                "reads_only": [],
            }
            scoped.append(entry)
        if fn.reads_only and fn.method == "POST" and "POST" not in entry["reads_only"]:
            entry["reads_only"].append("POST")
        if fn.method not in entry["methods"]:
            entry["methods"].append(fn.method)
        # A method the specification says is for someone other than the
        # path's first (POST /users for "admin" beside GET /users for every
        # account): who it is for (scanning/function_writes.py). Absent where
        # every method of the path is for the same.
        if (fn.role_required or "") != entry["role"]:
            entry.setdefault("roles", {}).setdefault(fn.method, fn.role_required or "")
        fields = [
            dict(p)
            for p in fn.params or []
            if isinstance(p, dict)
            and p.get("name")
            and p.get("in") in BODY_PLACES
            and p.get("type")
        ][:MAX_BODY_FIELDS]
        if fields and fn.method in ("POST", "PUT", "PATCH"):
            entry["bodies"][fn.method] = fields
        elif fn.method in ("POST", "PUT", "PATCH"):
            # A body whose fields the specification does not state, of a kind
            # it does: an XML document is sent whole (scanning/xml_entities.py).
            stated = next(
                (
                    str(p["media"])[:100]
                    for p in fn.params or []
                    if isinstance(p, dict) and p.get("in") == "body" and p.get("media")
                ),
                "",
            )
            # …or an XML body whose fields the description states: the
            # catalog keeps what its request is made of (specs/parsers.py).
            request = fn.request if isinstance(fn.request, dict) else {}
            if not stated and request.get("kind") == "xml":
                stated = str(request.get("media") or "")[:100]
            if stated:
                entry.setdefault("media", {})[fn.method] = stated
        if fn.takes_prompt and fn.method != "DELETE":
            # The methods a person said take a prompt
            # (scanning/prompt_canary.py). Absent where nobody said so.
            entry.setdefault("takes_prompt", [])
            if fn.method not in entry["takes_prompt"]:
                entry["takes_prompt"].append(fn.method)
        for p in fn.params or []:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            param = {"name": str(p["name"]), "in": str(p.get("in") or "query")}
            if param not in entry["params"] and len(entry["params"]) < MAX_PARAMS:
                entry["params"].append(param)
    return scoped
