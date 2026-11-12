"""Editable security-header rules — the deterministic analogue of a Nuclei
template, but for the "missing security header" checks.

Each rule says: which response header to look for, and — when it is absent — what
to report (title, severity, CWE, OWASP category, CVSS vector, and why it matters).
The rules come in layers, each over the one before (:func:`load`):

1. the **base**: the vendor's rules from the installed ``web-rules`` package,
   or, with none installed, the defaults built into this file;
2. the **operator's** rows (``SecurityHeaderRule``): a field changed on a base
   rule, a base rule switched off, or a rule of their own.

An operator's row remembers the base rule it was made against (``row.base``).
A field that still equals it was not changed by the operator and follows the
vendor; a field that differs is the operator's and stays, and when the vendor
later changes that same field the rule is flagged (:func:`drift`) rather than
silently overwritten. This is the data behind the findings on a target's page,
so tuning a rule's severity or CWE here changes how the next scan reports.
"""

from __future__ import annotations

from dataclasses import dataclass, fields, replace
from typing import Any

from app.enums import Severity


@dataclass(frozen=True)
class HeaderRule:
    """One security-header check. ``header`` is the (lowercased) response header
    whose absence is reported with the rest of the fields."""

    header: str
    severity: Severity
    cwe: str
    owasp: str
    cvss: str
    description: str
    # The finding title; defaults to "Missing security header: <header>".
    title: str = ""
    # Only report this rule on an HTTPS origin (HSTS is meaningless over HTTP).
    requires_https: bool = False

    @property
    def effective_title(self) -> str:
        return self.title or f"Missing security header: {self.header}"


# The built-in rule set. Order is the scan/report order.
DEFAULT_HEADER_RULES: tuple[HeaderRule, ...] = (
    HeaderRule(
        "content-security-policy",
        Severity.MEDIUM,
        "CWE-1021",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "No Content-Security-Policy, so injected content is not constrained by the browser.",
    ),
    HeaderRule(
        "strict-transport-security",
        Severity.MEDIUM,
        "CWE-319",
        "A02:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "No HSTS on an HTTPS origin, so clients can be downgraded to cleartext.",
        requires_https=True,
    ),
    HeaderRule(
        "x-frame-options",
        Severity.LOW,
        "CWE-1021",
        "A05:2021",
        # Rated Low: framing needs a victim led through a crafted page (AC:H).
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "No X-Frame-Options or frame-ancestors, so the page can be framed (clickjacking).",
    ),
    HeaderRule(
        "x-content-type-options",
        Severity.LOW,
        "CWE-693",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No X-Content-Type-Options: nosniff, so browsers may MIME-sniff responses.",
    ),
    HeaderRule(
        "referrer-policy",
        Severity.LOW,
        "CWE-200",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "No Referrer-Policy, so full URLs may leak to third parties via the Referer header.",
    ),
    HeaderRule(
        "permissions-policy",
        Severity.LOW,
        "CWE-693",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No Permissions-Policy, so powerful browser features (camera, geolocation) are open.",
    ),
    HeaderRule(
        "cross-origin-opener-policy",
        Severity.LOW,
        "CWE-1021",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No Cross-Origin-Opener-Policy, so cross-origin openers share the browsing-context group.",
    ),
    HeaderRule(
        "cross-origin-resource-policy",
        Severity.LOW,
        "CWE-1021",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "No Cross-Origin-Resource-Policy, so the resource can be embedded cross-origin.",
    ),
)

DEFAULT_BY_HEADER: dict[str, HeaderRule] = {r.header: r for r in DEFAULT_HEADER_RULES}


@dataclass(frozen=True)
class Base:
    """The rules under the operator's layer: the vendor's, or the built-in ones."""

    rules: tuple[HeaderRule, ...] = DEFAULT_HEADER_RULES
    # Headers whose rule arrives switched off, until an operator turns it on.
    off: frozenset[str] = frozenset()
    # The release they come from (app/offline/packages.Source); None = built in.
    source: Any = None

    @property
    def by_header(self) -> dict[str, HeaderRule]:
        return {r.header: r for r in self.rules}


BUILT_IN = Base()


def base(db) -> Base:
    """The vendor's header rules when a ``web-rules`` release that carries them
    is installed, else the built-in ones."""
    from app.offline import packages

    layer = packages.layer(db, packages.WEB_RULES)
    if layer is None or layer.definitions.header_rules is None:
        return BUILT_IN
    vendor = layer.definitions.header_rules
    return Base(
        rules=tuple(v.rule for v in vendor),
        off=frozenset(v.rule.header for v in vendor if not v.default_enabled),
        source=layer.source,
    )


# The fields an operator can change, in the order the page shows them.
FIELDS = ("title", "severity", "cwe", "owasp", "cvss", "description", "requires_https")


def values(rule: HeaderRule) -> dict[str, Any]:
    """A rule's editable fields as plain JSON (the title in its effective form)."""
    return {
        "title": rule.effective_title,
        "severity": rule.severity.value,
        "cwe": rule.cwe,
        "owasp": rule.owasp,
        "cvss": rule.cvss,
        "description": rule.description,
        "requires_https": rule.requires_https,
    }


def rule_from_row(row) -> HeaderRule:
    """Build a :class:`HeaderRule` from a ``SecurityHeaderRule`` ORM row."""
    return HeaderRule(
        header=row.header,
        severity=row.severity,
        cwe=row.cwe,
        owasp=row.owasp,
        cvss=row.cvss,
        description=row.description,
        title=row.title or "",
        requires_https=row.requires_https,
    )


def made_against(row) -> dict[str, Any] | None:
    """The base rule an operator's row was made against, as :func:`values`
    gives it. A row from before that was recorded was made against the rule
    built into the code; a rule the operator added has none."""
    if isinstance(row.base, dict):
        return row.base
    built_in = DEFAULT_BY_HEADER.get(row.header)
    return values(built_in) if built_in is not None else None


def is_override(row) -> bool:
    """Whether a row changes a base rule (as opposed to adding the operator's own)."""
    return made_against(row) is not None


def _changed_fields(row) -> dict[str, Any]:
    """The fields of a row the operator changed: those that differ from the
    base rule it was made against. Every field, for a rule of their own."""
    mine = values(rule_from_row(row))
    snapshot = made_against(row)
    if snapshot is None:
        return mine
    return {f: mine[f] for f in FIELDS if mine[f] != snapshot.get(f)}


def merged(row, current: HeaderRule | None) -> HeaderRule:
    """The rule a row gives over ``current``, the base rule for its header now:
    the operator's changed fields, and the vendor's for the rest."""
    if current is None or not is_override(row):
        return rule_from_row(row)
    changed = _changed_fields(row)
    if not changed:
        return current
    out = {f.name: getattr(current, f.name) for f in fields(HeaderRule)}
    for name, value in changed.items():
        out[name] = Severity(value) if name == "severity" else value
    return HeaderRule(**out)


def drift(row, current: HeaderRule | None) -> list[dict[str, Any]]:
    """Fields the operator changed that the vendor has changed since: for each,
    the vendor's value when the override was made (``was``), the vendor's value
    now (``now``) and the operator's (``mine``). Empty when there is nothing to
    decide, including when the vendor moved to the operator's value."""
    snapshot = made_against(row)
    if current is None or snapshot is None:
        return []
    now = values(current)
    return [
        {"field": f, "was": snapshot.get(f), "now": now[f], "mine": mine}
        for f, mine in _changed_fields(row).items()
        if snapshot.get(f) != now[f] and mine != now[f]
    ]


def is_retired(row, current: HeaderRule | None) -> bool:
    """An override of a rule the vendor has since removed: kept, but not used."""
    return current is None and is_override(row)


def load(db) -> tuple[HeaderRule, ...]:
    """The effective header rules: the base with operator rows merged on top.
    An enabled row overrides fields of the base rule for its header, or adds a
    rule; a disabled row removes that header's check. An override of a rule the
    vendor removed is not used. No rows => the base, unchanged."""
    from sqlalchemy import select

    from app.models import SecurityHeaderRule

    current = base(db)
    by_header = current.by_header
    rows = {
        r.header: r
        for r in db.scalars(select(SecurityHeaderRule).order_by(SecurityHeaderRule.created_at))
    }
    ordered: list[HeaderRule] = []
    for rule in current.rules:
        row = rows.get(rule.header)
        if row is None:
            if rule.header not in current.off:
                ordered.append(rule)
        elif row.enabled:
            ordered.append(merged(row, rule))
    for header, row in rows.items():
        if header in by_header or not row.enabled or is_retired(row, None):
            continue
        ordered.append(rule_from_row(row))
    return tuple(ordered)


def default_rule(header: str, current: Base = BUILT_IN) -> HeaderRule | None:
    return current.by_header.get(header)


def is_default_values(rule: HeaderRule, current: Base = BUILT_IN) -> bool:
    """True when ``rule`` matches the base rule for its header exactly."""
    base_rule = current.by_header.get(rule.header)
    if base_rule is None:
        return False
    # Compare on the meaningful fields (normalise the title to its effective form).
    return replace(rule, title=rule.effective_title) == replace(
        base_rule, title=base_rule.effective_title
    )
