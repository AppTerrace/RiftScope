"""What is put to a model, and what is not.

Every call to a model backend goes through one step
(app/ai/providers/guard.py) that no caller can leave out: the call is not
made without a :class:`Boundary`. This module says what that step does to the
text of a call:

1. The secrets the installation itself holds for the project's targets (a
   header value, a cookie, a login password) are masked wherever they stand,
   in whatever shape (``Boundary.scrub``).
2. What has the shape of a secret is masked (app/redaction.py): tokens, keys,
   cookies, credentials in a URL, card numbers.
3. Personal data is masked: e-mail addresses, telephone numbers, Indonesian
   identity (NIK) and tax (NPWP) numbers. An installation may leave these in
   for a model inside its own network (``RS_AI_REDACT_PII``); a call that
   leaves the installation is never sent them.
4. The names the project's own records hold — the client organization, the
   project, the people named on it and on its authorization record — are
   replaced by a stand-in (``[NAME:1]``) and put back in the model's answer
   when it comes home. The model works without knowing whom it works for.

What a caller masked before (each agent masks what it gathers, and counts it
for the audit log) stays as it is: a placeholder is not masked twice.

The other half of the boundary is where a call may go. ``may_leave`` says
whether what the call carries may be sent to a model outside the installation
when the model it was meant for, inside, declines it (app/ai/routing.py). It
is true only where the project has a switch for that kind of data and the
switch is on.

docs/adr/0015-ai-data-boundary.md has the decision.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.redaction import MODEL_SKIP, redact

# A name shorter than this is not masked: "API" or "Web" as a project's name
# would take the word out of every sentence.
MIN_NAME = 4
MAX_NAMES = 60
_STAND_IN = re.compile(r"\[NAME:(\d{1,3})\]")
_SPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class Boundary:
    """What one call may carry, and where it may go."""

    # Masks the secrets the installation holds for the project ("" in, "" out).
    scrub: Callable[[str], str] | None = None
    # The names the project's own records hold.
    names: tuple[str, ...] = ()
    # Whether a call a model inside the installation declined may go to one
    # outside it.
    may_leave: bool = False


# A call that is about no project: patterns only.
NO_PROJECT = Boundary()


def _names(values: Iterable[object]) -> tuple[str, ...]:
    seen: dict[str, str] = {}
    for value in values:
        name = _SPACE.sub(" ", str(value or "")).strip()
        if len(name) >= MIN_NAME and name.lower() not in seen:
            seen[name.lower()] = name
    # Longest first: "Acme Bank Indonesia" before "Acme Bank".
    return tuple(sorted(seen.values(), key=lambda n: (-len(n), n.lower()))[:MAX_NAMES])


def names_of(db: Session, project_id: uuid.UUID | None) -> tuple[str, ...]:
    """The names the project's own records hold: the client organization, the
    project, its person in charge, who signed its rules of engagement, who
    approved its authorization and for which organization, and its testers."""
    from app.models import Authorization, Organization, Project, ProjectTester

    if project_id is None:
        return ()
    project = db.get(Project, project_id)
    if project is None:
        return ()
    found: list[object] = [project.name, project.pic, project.roe_signed_by]
    org = db.get(Organization, project.organization_id)
    if org is not None:
        found.append(org.name)
    record = db.get(Authorization, project.authorization_id) if project.authorization_id else None
    if record is not None:
        found += [
            record.organization_name,
            record.project_name,
            record.approver_name,
            record.approver_organization,
        ]
    for tester in db.scalars(select(ProjectTester).where(ProjectTester.project_id == project_id)):
        found.append(getattr(tester.user, "name", None))
    return _names(found)


def of(db: Session, project_id: uuid.UUID | None, *, may_leave: bool = False) -> Boundary:
    """The boundary of a call about ``project_id``."""
    from app.ai.redaction import credential_scrubber

    return Boundary(
        scrub=credential_scrubber(db, project_id),
        names=names_of(db, project_id),
        may_leave=may_leave,
    )


def with_mask(masked: Callable[[str], str] | None, base: Boundary = NO_PROJECT) -> Boundary:
    """``base`` with a run's own mask in place of its scrub (a scan holds the
    secrets of its accounts, some of which are not stored)."""
    if masked is None:
        return base
    inner = base.scrub

    def both(text: str) -> str:
        return masked(inner(text) if inner else text)

    return Boundary(scrub=both, names=base.names, may_leave=base.may_leave)


class Pass:
    """The cleaning of one call: what goes out, and what is put back in the
    answer."""

    def __init__(self, boundary: Boundary, *, pii: bool) -> None:
        self._boundary = boundary
        self._pii = pii
        self._stand_ins: dict[str, str] = {}  # name, lower-cased -> "[NAME:n]"
        self._real: dict[str, str] = {}  # "[NAME:n]" -> the name as recorded
        self._pattern: re.Pattern[str] | None = None
        if boundary.names:
            for n, name in enumerate(boundary.names, 1):
                self._stand_ins[name.lower()] = f"[NAME:{n}]"
                self._real[f"[NAME:{n}]"] = name
            alternatives = "|".join(
                r"\s+".join(re.escape(word) for word in name.split(" ")) for name in boundary.names
            )
            self._pattern = re.compile(rf"(?<![\w])(?:{alternatives})(?![\w])", re.IGNORECASE)
        self.hits: Counter[str] = Counter()

    def clean(self, text: str) -> str:
        """``text`` as a model may be sent it."""
        if not text:
            return text
        out = text
        if self._boundary.scrub is not None:
            scrubbed = self._boundary.scrub(out)
            if scrubbed != out:
                self.hits["credential"] += max(
                    1, scrubbed.count("[REDACTED:credential]") - out.count("[REDACTED:credential]")
                )
            out = scrubbed
        result = redact(out, redact_pii=self._pii, skip=MODEL_SKIP)
        self.hits.update(result.hits)
        out = result.text
        if self._pattern is not None:

            def stand_in(m: re.Match[str]) -> str:
                self.hits["name"] += 1
                return self._stand_ins[_SPACE.sub(" ", m.group(0)).lower()]

            out = self._pattern.sub(stand_in, out)
        return out

    def call(self, system: str, user: str, fixed: int = 0) -> tuple[str, str, int]:
        """One call as a model may be sent it: (system, user, how much of the
        system text never changes). That part is cleaned by itself, so it is
        the same text in the next call and a backend may keep it."""
        if fixed:
            head = self.clean(system[:fixed])
            return head + self.clean(system[fixed:]), self.clean(user), len(head)
        return self.clean(system), self.clean(user), 0

    def restore(self, value: Any) -> Any:
        """A model's answer with the names put back, whatever its shape."""
        if not self._real:
            return value
        if isinstance(value, str):
            return _STAND_IN.sub(lambda m: self._real.get(m.group(0), m.group(0)), value)
        if isinstance(value, list):
            return [self.restore(v) for v in value]
        if isinstance(value, tuple):
            return tuple(self.restore(v) for v in value)
        if isinstance(value, dict):
            return {self.restore(k): self.restore(v) for k, v in value.items()}
        return value
