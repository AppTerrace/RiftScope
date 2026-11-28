"""CVSS 3.1 base scoring for a rating a person gives a finding.

The equations and the rounding are the specification's (FIRST, "Common
Vulnerability Scoring System v3.1: Specification Document", sections 7.1 and
Appendix A). Only base metrics are read: a temporal or environmental metric
describes one organization at one time, and the number a report prints is the
base score.

A vector is accepted when it is exactly what the specification writes: the
``CVSS:3.1/`` prefix, then each of the eight base metrics once, with a value
that metric has. The metrics may come in any order (the specification allows
it); what is stored is in the specification's own order.
"""

from __future__ import annotations

import math

from app.enums import Severity

PREFIX = "CVSS:3.1"
# The base metrics in the order the specification writes them, each with its
# values. (A value's weight may depend on Scope: see ``_PR``.)
METRICS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("AV", ("N", "A", "L", "P")),
    ("AC", ("L", "H")),
    ("PR", ("N", "L", "H")),
    ("UI", ("N", "R")),
    ("S", ("U", "C")),
    ("C", ("H", "L", "N")),
    ("I", ("H", "L", "N")),
    ("A", ("H", "L", "N")),
)
_VALUES = dict(METRICS)

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
# Privileges Required weighs more once the scope changes.
_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


class InvalidVector(ValueError):
    """Not a CVSS 3.1 base vector. The message says what is wrong with it."""


def parse(vector: str) -> dict[str, str]:
    """The base metrics of ``vector`` by name, or :class:`InvalidVector`."""
    if not isinstance(vector, str):
        raise InvalidVector("A CVSS 3.1 vector is text")
    parts = vector.strip().split("/")
    if parts[0] != PREFIX:
        raise InvalidVector("A CVSS 3.1 vector starts with CVSS:3.1/")
    seen: dict[str, str] = {}
    for part in parts[1:]:
        name, sep, value = part.partition(":")
        if not sep or name not in _VALUES:
            raise InvalidVector(f"{part or 'An empty part'} is not a base metric of CVSS 3.1")
        if name in seen:
            raise InvalidVector(f"{name} is given twice")
        if value not in _VALUES[name]:
            raise InvalidVector(f"{name} cannot be {value or 'empty'}")
        seen[name] = value
    missing = [name for name, _ in METRICS if name not in seen]
    if missing:
        raise InvalidVector(f"Missing {', '.join(missing)}")
    return seen


def canonical(vector: str) -> str:
    """``vector`` with its metrics in the specification's order."""
    metrics = parse(vector)
    return "/".join([PREFIX, *(f"{name}:{metrics[name]}" for name, _ in METRICS)])


def roundup(value: float) -> float:
    """The smallest number with one decimal that is not below ``value``, as
    Appendix A of the specification computes it: on integers, so that a value
    floating point holds as 4.000000000000001 is 4.0 and not 4.1."""
    as_int = round(value * 100000)
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


def base_score(vector: str) -> float:
    """The base score of a CVSS 3.1 vector, or :class:`InvalidVector`."""
    m = parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * _PR[m["S"]][m["PR"]] * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


def severity(score: float) -> Severity:
    """The qualitative rating of a base score (section 5 of the specification)."""
    if score <= 0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL
