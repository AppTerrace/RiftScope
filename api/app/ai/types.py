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


class ProposalStatus(StrEnum):
    PENDING = "pending"  # awaiting a human decision
    APPLIED = "applied"  # approved and written to the real entity
    APPROVED = "approved"  # approved; advisory content, nothing to apply
    REJECTED = "rejected"  # declined by a human
