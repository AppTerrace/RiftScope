"""What the design gives the Function Catalog, and how the two compare.

Code, no model. The catalog holds what RiftScope tests as an API's
functions; the checks that work on it read a function's role, its fields
and the limits each field is given (app/scanning/api_attacks.py). A design
document states those in prose. From the items a person approved:

- **who a function is for** — a permission that keeps a function for one
  role fills its role, where the catalog has none;
- **how sensitive it is** — a function an ownership rule is about touches
  somebody's own data: at least confidential;
- **what a field may hold** — an input rule with a bound (a minimum, a
  maximum, a length, a set of values, required) is written onto the field
  of the function that takes it, where the field has no such limit yet; a
  field the catalog does not know is added. The class that sends a body
  with one rule broken then tests it (API input validation);
- **the rules, in words** — each function lists the rules that are about it;
- **functions the catalog lacks** — an address the document writes and the
  catalog does not hold is added as a *pending* function, for a person to
  approve on the catalog screen like any other.

Nothing is written before a person asks (:func:`apply`); :func:`proposal`
shows what would be. A value already in the catalog is never overwritten:
what a specification states, or a person typed, stands.

:func:`compare` sets the design beside what was seen: what is documented
and was never seen, what was seen and is not documented, and the roles no
account was given for.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.design import items as design_items
from app.design import linking
from app.enums import CatalogFunctionStatus, DataSensitivity, SpecFormat
from app.models import CatalogFunction, DesignItem, Scan, SpecDocument, User
from app.specs.parsers import IN_BODY, MAX_RULES

_WRITES = frozenset({"POST", "PUT", "PATCH"})
_SENSITIVITY = [
    DataSensitivity.PUBLIC,
    DataSensitivity.INTERNAL,
    DataSensitivity.CONFIDENTIAL,
    DataSensitivity.RESTRICTED,
]
# The name the functions a design adds are filed under.
FROM_DESIGN = "From the design documents"
MAX_NEW = 200
MAX_LISTED = 150


def _number(text: str) -> int | float | None:
    try:
        value = float(text.strip().replace(",", ""))
    except ValueError:
        return None
    if value != value or abs(value) >= 10**15:
        return None
    return int(value) if value == int(value) else value


def _limit(rule: str, value: str) -> dict[str, Any]:
    """An input rule as the limit a body field carries ({} where it is none
    a field can carry)."""
    if rule in ("min", "max"):
        number = _number(value)
        return {rule: number, "type": "number"} if number is not None else {}
    if rule in ("length_min", "length_max"):
        number = _number(value)
        key = "min_length" if rule == "length_min" else "max_length"
        if isinstance(number, int) and 0 <= number <= 1_000_000:
            return {key: number, "type": "string"}
        return {}
    if rule == "one_of":
        options = [v.strip()[:100] for v in value.split(",") if v.strip()][:20]
        return {"enum": options, "type": "string"} if options else {}
    if rule == "required":
        return {"required": True}
    if rule == "format":
        return {"format": value.strip().lower()[:30]} if value.strip() else {}
    return {}


def _items(db: Session, target_id: uuid.UUID) -> list[DesignItem]:
    return list(
        db.scalars(
            select(DesignItem)
            .where(
                DesignItem.target_id == target_id,
                DesignItem.status == design_items.APPROVED,
            )
            .order_by(DesignItem.number)
        )
    )


def proposal(db: Session, target_id: uuid.UUID) -> dict[str, Any]:
    """What the approved items would change in the catalog: per function
    what would be filled in, and the functions that would be added."""
    items = _items(db, target_id)
    functions = {
        str(fn.id): fn
        for fn in db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == target_id))
    }
    changes: dict[str, dict[str, Any]] = {}

    def of(fn: CatalogFunction) -> dict[str, Any]:
        return changes.setdefault(
            str(fn.id),
            {
                "function_id": str(fn.id),
                "method": fn.method,
                "path": fn.path,
                "name": fn.name,
                "role": None,
                "sensitivity": None,
                "fields": [],
                "rules": [],
            },
        )

    known_paths = {(fn.method.upper(), linking.path_key(fn.path)) for fn in functions.values()}
    new: list[dict[str, Any]] = []
    for item in items:
        a = item.attributes or {}
        linked = [
            functions[i] for i in (item.links or {}).get("function_ids") or [] if i in functions
        ]
        if item.kind == design_items.FUNCTION and a.get("path") and not linked:
            method = str(a.get("method") or "GET").upper()
            key = (method, linking.path_key(str(a["path"])))
            if key not in known_paths and len(new) < MAX_NEW:
                known_paths.add(key)
                new.append(
                    {
                        "method": method,
                        "path": str(a["path"]),
                        "name": item.statement[:300],
                        "section": item.section_title,
                        "rule": item.number,
                    }
                )
            continue
        if item.kind not in design_items.RULE_KINDS:
            continue
        for fn in linked:
            entry = of(fn)
            line = f"Design rule {item.number}: {item.statement}"
            if line not in (fn.business_rules or "") and line not in entry["rules"]:
                entry["rules"].append(line)
            if (
                item.kind == design_items.PERMISSION
                and a.get("rule") == "only"
                and a.get("role")
                and not (fn.role_required or "").strip()
            ):
                entry["role"] = str(a["role"])[:100]
            if item.kind == design_items.OWNERSHIP and _SENSITIVITY.index(
                fn.data_sensitivity
            ) < _SENSITIVITY.index(DataSensitivity.CONFIDENTIAL):
                entry["sensitivity"] = DataSensitivity.CONFIDENTIAL.value
            if item.kind == design_items.INPUT_RULE and a.get("field"):
                limit = _limit(str(a.get("rule") or ""), str(a.get("value") or ""))
                if not limit or fn.method.upper() not in _WRITES:
                    continue
                name = str(a["field"])
                had = next(
                    (
                        p
                        for p in fn.params or []
                        if isinstance(p, dict)
                        and linking.role_key(str(p.get("name") or "")) == linking.role_key(name)
                    ),
                    None,
                )
                fresh = {k: v for k, v in limit.items() if had is None or k not in had}
                if had is not None:
                    fresh.pop("type", None)
                if fresh:
                    entry["fields"].append(
                        {
                            "name": str(had.get("name")) if had else name,
                            "new": had is None,
                            "sets": fresh,
                            "rule": item.number,
                        }
                    )
    kept = [
        c for c in changes.values() if c["role"] or c["sensitivity"] or c["fields"] or c["rules"]
    ]
    return {"functions": kept, "new": new}


def apply(db: Session, actor: User, target_id: uuid.UUID, project_id: uuid.UUID) -> dict[str, int]:
    """Write :func:`proposal` to the catalog. Functions the design adds are
    pending: a person approves them on the catalog screen. Flushes; the
    caller commits."""
    wanted = proposal(db, target_id)
    changed = 0
    for entry in wanted["functions"]:
        fn = db.get(CatalogFunction, uuid.UUID(entry["function_id"]))
        if fn is None:
            continue
        if entry["role"]:
            fn.role_required = entry["role"]
        if entry["sensitivity"]:
            fn.data_sensitivity = DataSensitivity(entry["sensitivity"])
        if entry["fields"]:
            params = [dict(p) for p in fn.params or [] if isinstance(p, dict)]
            for field in entry["fields"]:
                if field["new"]:
                    params.append({"name": field["name"], "in": IN_BODY, **field["sets"]})
                    continue
                for p in params:
                    if p.get("name") == field["name"]:
                        p.update(field["sets"])
            fn.params = params
        if entry["rules"]:
            said = [fn.business_rules.strip()] if (fn.business_rules or "").strip() else []
            fn.business_rules = "\n".join([*said, *entry["rules"]])[:MAX_RULES]
        changed += 1
    added = 0
    if wanted["new"]:
        home = db.scalar(
            select(SpecDocument).where(
                SpecDocument.target_id == target_id, SpecDocument.filename == FROM_DESIGN
            )
        )
        if home is None:
            home = SpecDocument(
                project_id=project_id,
                target_id=target_id,
                filename=FROM_DESIGN,
                content_type="",
                source_format=SpecFormat.MARKDOWN,
                data=b"",
                uploaded_by=actor.id,
            )
            db.add(home)
            db.flush()
        for entry in wanted["new"]:
            db.add(
                CatalogFunction(
                    spec_document_id=home.id,
                    project_id=project_id,
                    target_id=target_id,
                    name=entry["name"],
                    method=entry["method"][:10],
                    path=entry["path"],
                    source_section=(entry["section"] or "Design")[:500],
                    status=CatalogFunctionStatus.PENDING,
                )
            )
            added += 1
    db.flush()
    if changed or added:
        linking.link_target(db, target_id)
    return {"functions_changed": changed, "functions_added": added}


def _seen_paths(db: Session, target_id: uuid.UUID) -> dict[str, str]:
    """{path key: the path as written} of what the last scans of the target
    came across: their places, and the pages they crawled."""
    out: dict[str, str] = {}
    scans = db.scalars(
        select(Scan).where(Scan.target_id == target_id).order_by(Scan.created_at.desc()).limit(5)
    )
    for scan in scans:
        places = scan.places if isinstance(scan.places, dict) else {}
        for place in places.get("places") or []:
            if isinstance(place, dict) and place.get("path"):
                out.setdefault(linking.path_key(str(place["path"])), str(place["path"]))
        crawl = (scan.engines or {}).get("crawl") if isinstance(scan.engines, dict) else None
        for page in (crawl or {}).get("pages") or []:
            if isinstance(page, str) and page.startswith("/"):
                out.setdefault(linking.path_key(page), page)
    return out


def compare(db: Session, target_id: uuid.UUID) -> dict[str, Any]:
    """The design beside what was seen."""
    rows = list(
        db.scalars(
            select(DesignItem)
            .where(DesignItem.target_id == target_id, DesignItem.status != design_items.EXCLUDED)
            .order_by(DesignItem.number)
        )
    )
    functions = list(
        db.scalars(
            select(CatalogFunction).where(
                CatalogFunction.target_id == target_id,
                CatalogFunction.status != CatalogFunctionStatus.EXCLUDED,
            )
        )
    )
    seen = _seen_paths(db, target_id)
    catalog_paths = {linking.path_key(fn.path) for fn in functions}
    documented: dict[str, dict[str, Any]] = {}
    linked_ids: set[str] = set()
    for item in rows:
        a = item.attributes or {}
        linked_ids.update(str(i) for i in (item.links or {}).get("function_ids") or [])
        if a.get("path"):
            documented.setdefault(
                linking.path_key(str(a["path"])),
                {
                    "method": str(a.get("method") or ""),
                    "path": str(a["path"]),
                    "rule": item.number,
                    "statement": item.statement,
                },
            )
    never_seen = [
        entry
        for key, entry in documented.items()
        if not linking.among(key, seen) and not linking.among(key, catalog_paths)
    ][:MAX_LISTED]
    documented_keys = set(documented) | {
        linking.path_key(fn.path) for fn in functions if str(fn.id) in linked_ids
    }
    undocumented: list[dict[str, str]] = []
    listed: set[str] = set()
    for fn in functions:
        key = linking.path_key(fn.path)
        known = linking.among(key, documented_keys)
        if not known and key not in listed and fn.spec.filename != FROM_DESIGN:
            listed.add(key)
            undocumented.append({"method": fn.method, "path": fn.path, "from": "catalog"})
    for key, path in seen.items():
        if not linking.among(key, documented_keys) and key not in listed and key != "/":
            listed.add(key)
            undocumented.append({"method": "", "path": path, "from": "scan"})
    roles: list[dict[str, Any]] = []
    for item in rows:
        if item.kind != design_items.ROLE:
            continue
        links = item.links or {}
        if links.get("account") and links.get("account_confirmed"):
            continue
        name = str((item.attributes or {}).get("role") or item.statement)
        key = linking.role_key(name)
        needs = [
            other.number
            for other in rows
            if other.kind in design_items.RULE_KINDS
            and key
            in {
                linking.role_key(str((other.attributes or {}).get("role") or "")),
                linking.role_key(str((other.attributes or {}).get("value") or ""))
                if (other.attributes or {}).get("rule") == "set_only_by"
                else "",
            }
        ]
        roles.append(
            {
                "item_id": str(item.id),
                "role": name,
                "suggested": str(links.get("account") or ""),
                "rules": needs[:30],
            }
        )
    # Only where anything of the design is known is "not documented" a thing
    # to say: without a design, nothing is.
    has_design = bool(documented) or any(r.kind in design_items.RULE_KINDS for r in rows)
    return {
        "never_seen": never_seen,
        "undocumented": undocumented[:MAX_LISTED] if has_design else [],
        "undocumented_left_out": max(0, len(undocumented) - MAX_LISTED) if has_design else 0,
        "roles_without_account": roles,
        "scanned": bool(seen),
    }
