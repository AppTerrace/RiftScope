"""What a plan was approved on, and whether that still stands when it runs.

A plan freezes what it can: the rate, the request budget, the timeouts, the
User-Agent, the crawl's caps, the checks and the endpoints it is scoped to.
The rest is read when the run starts, because it cannot sensibly be copied
into a plan: the probe lists, the header rules, the target's own scan settings
and its credentials, the project's network permissions, the Nuclei templates.
A reviewer who approved 26 requests without a session would otherwise find
that 176 were sent with one, because the lists and the target changed while
the scan waited.

So a plan carries a fingerprint of all of that, taken when it is made
(:func:`stamp`), and it is taken again when the plan is approved and when the
run would start (:func:`refusal`). When the two differ the scan does not
start: it is blocked, and someone plans it again and sees what will now run.
A schedule keeps the fingerprint of the plan its standing approval was given
for (app/scanning/schedules.py).

What is in it, and why:

  ``probe_lists``      the lists the plan's own checks read — they decide which
                       paths and parameters are requested;
  ``header_rules``     when the plan reads security headers — they decide what
                       is reported, and at which severity;
  ``engine_settings``  Scan configuration's values that go into a plan. A plan
                       already made carries its own copy, so this part only
                       matters to a schedule, whose plan is made again at
                       every run;
  ``target_settings``  the target's address and its scan settings (excluded
                       paths, rate ceiling, extra headers, certificate);
  ``credentials``      the kind of login and when it last changed — never the
                       secret, nor anything derived from it. Everything a
                       login carries is saved with it and moves that moment:
                       its password or token, a refresh token, a signing rule
                       and its secret, a client certificate and its key
                       (app/target_auth.py; tests/test_sign_in_settings.py
                       holds this for each);
  ``network``          whether the project lets scans reach private and
                       metadata addresses;
  ``templates``        which Nuclei template set would run, when the plan
                       includes Nuclei.

What is not: the CVE feed and the script-library data. A definitions update
that adds CVE entries changes what a version banner is matched against, not
one request that is sent; blocking every waiting scan and lapsing every
schedule on each update would teach people to approve without reading.

A plan made before fingerprints existed has none and runs as it always did.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import uuid
from datetime import UTC
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import (
    ACCOUNT_TEST_CLASSES,
    NETWORK_TEST_CLASSES,
    CatalogFunctionStatus,
    DestructiveClass,
    TargetAuthKind,
    TestClass,
)
from app.models import CatalogFunction, Scan, Target, TargetIdentity
from app.scanning import attack_values, header_rules, nuclei, target_settings, wordlists
from app.scanning import settings as scan_settings

# The key the fingerprint is stored under in a plan document.
KEY = "config_fingerprint"
VERSION = 1

# Which probe list each check reads. A list no check of the plan reads is left
# out of its fingerprint: adding a redirect parameter does not change a scan
# that only reads headers. (tests/test_review_flow.py fails when a list is
# added to Wordlists without a line here.)
LISTS_READ_BY: dict[TestClass, tuple[str, ...]] = {
    TestClass.DIRECTORY_LISTING: ("dirs",),
    TestClass.SENSITIVE_FILES: ("sensitive_files",),
    TestClass.API_EXPOSURE: ("api_docs",),
    # …and the names a Thorough scan's crawl asks its pages about
    # (app/scanning/content_discovery.py): one a page is seen to read is
    # probed by these three checks.
    TestClass.OPEN_REDIRECT: ("redirect_params", "param_names"),
    TestClass.INPUT_REFLECTION: ("reflection_params", "param_names"),
    TestClass.INJECTION_PROBES: ("param_names",),
    TestClass.VERBOSE_ERRORS: ("error_signatures",),
    TestClass.INPUT_VALIDATION: ("error_signatures",),
}

# Scan configuration values that never reach a plan.
_NOT_IN_A_PLAN = frozenset(
    {"max_concurrent_scans", "second_approver", "letter_second_approver", "apk_rules"}
)

# What each part is called when a person is told it changed.
LABELS: dict[str, str] = {
    "probe_lists": "the probe lists",
    "attack_values": "the values the attack classes send",
    "header_rules": "the header rules",
    "engine_settings": "Scan configuration",
    "target_settings": "the target's scan settings",
    "credentials": "the target's credentials",
    "accounts": "the target's further accounts",
    "network": "the project's network permissions",
    "templates": "the Nuclei templates",
}
# A plan that was made carries its own copy of the engine settings: a change
# to them afterwards changes nothing it will do.
FROZEN_IN_A_PLAN = frozenset({"engine_settings"})

CHANGED = (
    "The scan configuration, the target's settings or its credentials changed after "
    "this plan was made; plan the scan again"
)

# The most files looked at to tell one mounted template directory from
# another. A full set is some ten thousand files.
_MAX_TEMPLATE_FILES = 50_000


def _digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:32]


def _directory_identity(path: str) -> dict[str, Any]:
    """A cheap identity for a directory nobody recorded a version of: its
    name, how many files it holds and the newest of their change times."""
    count, newest = 0, 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            count += 1
            try:
                newest = max(newest, int(os.stat(os.path.join(root, name)).st_mtime))
            except OSError:
                continue
            if count >= _MAX_TEMPLATE_FILES:
                break
        if count >= _MAX_TEMPLATE_FILES:
            break
    return {"dir": os.path.basename(os.path.normpath(path)), "files": count, "newest": newest}


def templates_identity(db: Session) -> dict[str, Any]:
    """Which Nuclei template set a run started now would use."""
    try:
        resolved = nuclei.resolve_templates_dir(db)
        if not resolved:
            return {"source": "none"}
        if resolved == nuclei.uploaded_dir():
            meta = nuclei.uploaded_meta() or {}
            if meta:
                return {"source": "uploaded", **{k: meta.get(k) for k in sorted(meta)}}
            return {"source": "uploaded", **_directory_identity(resolved)}
        vendor = nuclei.vendor_templates(db)
        if vendor is not None and vendor[0] == resolved:
            return {"source": vendor[1].get("kind", "vendor"), **vendor[1]}
        return {"source": "mounted", **_directory_identity(resolved)}
    except Exception as e:  # unreadable just now: that is an identity of its own
        return {"source": "unreadable", "error": type(e).__name__}


class Basis:
    """Takes fingerprints. The parts that are the same for every scan (the
    lists, the rules, the engine settings, the templates) are read once per
    instance, so a dispatch pass that looks at several scans asks once."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self._lists: wordlists.Wordlists | None = None
        self._rules: str | None = None
        self._engine: str | None = None
        self._templates: dict[str, Any] | None = None

    def _probe_lists(self, classes: set[str]) -> str | None:
        fields = sorted(
            {f for tc, names in LISTS_READ_BY.items() if tc.value in classes for f in names}
        )
        if not fields:
            return None
        if self._lists is None:
            self._lists = wordlists.load(self.db)
        lists = {f: getattr(self._lists, f) for f in fields}
        if lists.get("param_names") == wordlists.DEFAULT_PARAM_NAMES:
            # Only where the list is not the built-in one: a plan made before
            # there was this list keeps the fingerprint it was given.
            del lists["param_names"]
        return _digest(lists) if lists else None

    def _header_rules(self) -> str:
        if self._rules is None:
            self._rules = _digest([dataclasses.asdict(r) for r in header_rules.load(self.db)])
        return self._rules

    def _engine_settings(self) -> str:
        if self._engine is None:
            # Only what an administrator changed (as it is stored): a setting
            # a later version adds, at its default, is not a change of theirs.
            changed = scan_settings.changed_values(scan_settings.load(self.db))
            self._engine = _digest({k: v for k, v in changed.items() if k not in _NOT_IN_A_PLAN})
        return self._engine

    def _nuclei_templates(self) -> dict[str, Any]:
        if self._templates is None:
            self._templates = templates_identity(self.db)
        return self._templates

    def fingerprint(self, target: Target, test_classes: list[str]) -> dict[str, Any]:
        """The fingerprint of a plan of ``test_classes`` against ``target``,
        as things stand now."""
        classes = {str(c) for c in test_classes}
        project = target.project
        anonymous = target.auth_kind in (None, TargetAuthKind.NONE)
        changed_at = None if anonymous else target.auth_updated_at
        out: dict[str, Any] = {
            "version": VERSION,
            "engine_settings": self._engine_settings(),
            "target_settings": _digest(
                {
                    "base_url": target.base_url,
                    "settings": target_settings.changed_values(target_settings.load(target)),
                }
            ),
            # When it changed stands in for what it is: the secret itself, or
            # a digest of it, has no place in a plan anybody may read.
            "credentials": {
                "kind": TargetAuthKind.NONE.value if anonymous else target.auth_kind.value,
                "changed_at": (
                    changed_at.astimezone(UTC).isoformat() if changed_at is not None else None
                ),
            },
            "network": {
                "private": bool(project.allow_private_ips),
                "metadata": bool(project.allow_metadata_ip),
                # Only for a plan that asks for one: a plan made before this
                # authorization existed keeps the fingerprint it was given.
                **(
                    {"port_scan": bool(project.allow_port_scan)}
                    if set(classes) & {t.value for t in NETWORK_TEST_CLASSES}
                    else {}
                ),
            },
        }
        if classes & (
            {t.value for t in ACCOUNT_TEST_CLASSES} | {_WRITES_AS_ACCOUNTS, _TESTS_SIGN_INS}
        ):
            # Only for a plan that asks as an account: who it would ask as.
            # As with the target's own login, when each changed stands in
            # for what it is.
            further = [
                {
                    "label": i.label,
                    "rank": i.rank,
                    "kind": i.auth_kind.value,
                    "changed_at": (
                        i.auth_updated_at.astimezone(UTC).isoformat()
                        if i.auth_updated_at is not None
                        else None
                    ),
                }
                for i in self.db.scalars(
                    select(TargetIdentity)
                    .where(
                        TargetIdentity.target_id == target.id,
                        TargetIdentity.auth_kind != TargetAuthKind.NONE,
                    )
                    .order_by(TargetIdentity.label)
                )
            ]
            if further:
                # Left out while there are none: a target given its first
                # login changed its credentials, not its accounts.
                out["accounts"] = further
        lists = self._probe_lists(classes)
        if lists is not None:
            out["probe_lists"] = lists
        if classes & _SENDS_ATTACK_VALUES:
            # Only where the set is not the built-in one: a plan made before
            # values could be added keeps the fingerprint it was given.
            values = attack_values.load(self.db).digest()
            if values != attack_values.DEFAULT.digest():
                out["attack_values"] = values
        if TestClass.SECURITY_HEADERS.value in classes:
            out["header_rules"] = self._header_rules()
        if TestClass.NUCLEI.value in classes:
            out["templates"] = self._nuclei_templates()
        return out


def fingerprint(db: Session, target: Target, test_classes: list[str]) -> dict[str, Any]:
    return Basis(db).fingerprint(target, test_classes)


# The class that sends an API's functions as another account
# (app/scanning/api_objects.py): a plan that holds it, for a scan scoped to
# functions, is a plan for the target's accounts as one of the account
# checks is.
# The classes that send what a set of attack values holds
# (app/scanning/attack_values.py): a plan made with one set is stale under
# another.
_SENDS_ATTACK_VALUES = frozenset(
    {
        DestructiveClass.ACTIVE_SQL_INJECTION.value,
        DestructiveClass.COMMAND_INJECTION.value,
        TestClass.INJECTION_PROBES.value,
    }
)
_WRITES_AS_ACCOUNTS = DestructiveClass.API_ACCESS_CONTROL.value
# …and the class that sends the target's own sign-in wrong sign-ins
# (app/scanning/signin_tests.py), for an account of the target: the
# lowest-ranked further one where there is one.
_TESTS_SIGN_INS = DestructiveClass.BRUTE_FORCE.value


def classes_of(plan: dict[str, Any] | None) -> list[str]:
    """What a plan runs, as far as its fingerprint goes by it: its checks,
    and the two classes above where the plan would send them."""
    plan = plan or {}
    classes = [str(c) for c in plan.get("test_classes") or []]
    if plan.get("scoped_endpoints") and _WRITES_AS_ACCOUNTS in (
        plan.get("destructive_classes") or []
    ):
        classes.append(_WRITES_AS_ACCOUNTS)
    if _TESTS_SIGN_INS in (plan.get("destructive_classes") or []):
        classes.append(_TESTS_SIGN_INS)
    for sends in (DestructiveClass.ACTIVE_SQL_INJECTION, DestructiveClass.COMMAND_INJECTION):
        if sends.value in (plan.get("destructive_classes") or []):
            classes.append(sends.value)
    return classes


def stamp(plan: dict[str, Any], db: Session, target: Target) -> dict[str, Any]:
    """``plan`` (a plan document) with the fingerprint of the moment it was made."""
    plan[KEY] = fingerprint(db, target, classes_of(plan))
    return plan


def changed_parts(
    planned: dict[str, Any] | None,
    current: dict[str, Any],
    *,
    ignore: frozenset[str] = frozenset(),
) -> list[str]:
    """The parts of two fingerprints that differ, by name ([] = none, or
    there is nothing to compare with: a plan made before fingerprints, or one
    taken by another version of this module)."""
    if not isinstance(planned, dict) or planned.get("version") != current.get("version"):
        return []
    keys = sorted((set(planned) | set(current)) - {"version"} - ignore)
    return [k for k in keys if planned.get(k) != current.get(k)]


def describe(parts: list[str]) -> str:
    return ", ".join(LABELS.get(p, p.replace("_", " ")) for p in parts)


def changed_since_planned(scan: Scan, basis: Basis) -> list[str]:
    """What this scan's run reads that is no longer as it was when its plan
    was made."""
    planned = (scan.plan or {}).get(KEY)
    if not isinstance(planned, dict):
        return []
    current = basis.fingerprint(scan.target, classes_of(scan.plan))
    return changed_parts(planned, current, ignore=FROZEN_IN_A_PLAN)


def withdrawn_functions(db: Session, scan: Scan) -> list[str]:
    """The catalog functions a Focus plan is scoped to whose approval has
    since been withdrawn (or that are gone), by path."""
    scoped = (scan.plan or {}).get("scoped_endpoints") or []
    wanted: dict[uuid.UUID, str] = {}
    for ep in scoped:
        if not isinstance(ep, dict) or not ep.get("function_id"):
            continue
        try:
            wanted[uuid.UUID(str(ep["function_id"]))] = str(ep.get("path") or "")
        except ValueError:
            continue
    if not wanted:
        return []
    approved = set(
        db.scalars(
            select(CatalogFunction.id).where(
                CatalogFunction.id.in_(list(wanted)),
                CatalogFunction.target_id == scan.target_id,
                CatalogFunction.status == CatalogFunctionStatus.APPROVED,
            )
        )
    )
    return sorted(path or str(fid) for fid, path in wanted.items() if fid not in approved)


def refusal(
    db: Session, scan: Scan, basis: Basis | None = None
) -> tuple[list[str], dict[str, Any]]:
    """Why this plan no longer stands ([] = it does), and what to put in the
    audit entry. Asked when the plan is approved and again when it would start."""
    reasons: list[str] = []
    details: dict[str, Any] = {}
    parts = changed_since_planned(scan, basis or Basis(db))
    if parts:
        reasons.append(f"{CHANGED} (changed: {describe(parts)})")
        details["changed"] = parts
    gone = withdrawn_functions(db, scan)
    if gone:
        shown = ", ".join(gone[:5]) + (f" and {len(gone) - 5} more" if len(gone) > 5 else "")
        reasons.append(
            f"{len(gone)} function(s) this Focus plan is scoped to are no longer approved "
            f"({shown}); plan the scan again"
        )
        details["functions_no_longer_approved"] = gone[:50]
    return reasons, details
