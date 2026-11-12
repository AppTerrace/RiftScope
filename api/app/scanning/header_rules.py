"""Editable security-header rules — the deterministic analogue of a Nuclei
template, but for the "missing security header" checks.

Each rule says: which response header to look for, and — when it is absent — what
to report (title, severity, CWE, OWASP category, CVSS vector, and why it matters).
The built-in defaults below are the same set the engine always shipped; an
operator can now override any field of a built-in, disable one, or add their own
rule, all without a code change (``SecurityHeaderRule`` rows merged over the
defaults by :func:`load`). This is the data behind the findings on a target's
page, so tuning a rule's severity or CWE here changes how the next scan reports.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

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


def load(db) -> tuple[HeaderRule, ...]:
    """The effective header rules: built-in defaults with operator rows merged on
    top. An enabled row overrides (same header) or adds a rule; a disabled row
    removes that header's check. No rows => the defaults, unchanged."""
    from sqlalchemy import select

    from app.models import SecurityHeaderRule

    rows = list(db.scalars(select(SecurityHeaderRule).order_by(SecurityHeaderRule.created_at)))
    # Start from the defaults in order; track custom additions separately so
    # built-ins keep their order and custom rules append after them.
    active: dict[str, HeaderRule] = dict(DEFAULT_BY_HEADER)
    custom_order: list[str] = []
    for row in rows:
        if row.enabled:
            if row.header not in DEFAULT_BY_HEADER and row.header not in active:
                custom_order.append(row.header)
            active[row.header] = rule_from_row(row)
        else:
            active.pop(row.header, None)
            if row.header in custom_order:
                custom_order.remove(row.header)

    ordered: list[HeaderRule] = [active[h] for h in DEFAULT_BY_HEADER if h in active]
    ordered += [active[h] for h in custom_order if h in active]
    return tuple(ordered)


def default_rule(header: str) -> HeaderRule | None:
    return DEFAULT_BY_HEADER.get(header)


def is_default_values(rule: HeaderRule) -> bool:
    """True when ``rule`` matches the built-in default for its header exactly."""
    base = DEFAULT_BY_HEADER.get(rule.header)
    if base is None:
        return False
    # Compare on the meaningful fields (normalise the title to its effective form).
    return replace(rule, title=rule.effective_title) == replace(base, title=base.effective_title)
