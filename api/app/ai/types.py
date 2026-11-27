"""Dependency-light enums shared by the AI layer and the ORM.

Kept import-free so models.py can use them without a circular import.
"""

from __future__ import annotations

from enum import StrEnum


class AgentKind(StrEnum):
    SPEC = "spec"
    PLANNER = "planner"
    TRIAGE = "triage"
    REPORTER = "reporter"
    REMEDIATION = "remediation"
    APK_REVIEW = "apk_review"  # decompiled Android code, reviewed for vulnerabilities
    COMPLIANCE = "compliance"  # a finding, mapped to the controls it bears on
    # The inputs a scan found, each given a purpose and the validation tests
    # of the catalog to send it (app/scanning/input_tests.py).
    INPUT_TESTS = "input_tests"
    # The next round of a pentest: which families of tests, on which pages
    # and forms (app/ai/agents/rounds.py).
    ROUND_DESIGNER = "round_designer"
    # From the approved rules of a target's design: what to go after, and
    # how (app/ai/agents/brief.py).
    DESIGN_BRIEF = "design_brief"


class ProposalStatus(StrEnum):
    PENDING = "pending"  # awaiting a human decision
    APPLIED = "applied"  # approved and written to the real entity
    APPROVED = "approved"  # approved; advisory content, nothing to apply
    REJECTED = "rejected"  # declined by a human
