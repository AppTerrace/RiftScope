"""When a filter answers instead of the application.

A value with a quote in it is sent, and the answer is "403 Forbidden" from
something in front of the application — a web application firewall, a
gateway's rule. The scan then knows nothing about the application: the
value never reached it. A tester notices, and writes the same value another
way.

  - **A block is recognised** (:func:`blocked`): the marked request is
    refused where the plain one was served, and a control — the same value
    with harmless letters in place of the attack — is served too. It is the
    content of the value that was refused, not the request.
  - **Other spellings of the same value** (:data:`SPELLINGS`): its keywords
    in mixed case, its spaces as tabs or line breaks, the whole of it
    encoded once more. The same statement, written differently —
    nothing is added to it, so what a class promises of its values
    (app/scanning/attack_values.py) holds for every spelling. At most
    :data:`MAX_SPELLINGS` a place, stopping at the first that is served.
  - **What is reported**: the finding says which spelling passed. That a
    filter can be passed is a finding of its own, once a run: a filter is
    not a fix, and whoever relies on one should know it is not one.

It does not hide the scan. The User-Agent, the rate and the request log are
what they are for every other request: a spelling changes what a value
looks like to a pattern, not who sends it or how often.

Off unless the project's Rules of Engagement put filters in scope (the
project's *Filters in scope* switch): without it a block is noted — the
place was not tested, and the run says so — and nothing else is tried.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from app.enums import Confidence, Severity
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.transport import ScopedHttpClient, ScopedResponse

MAX_SPELLINGS = 6
# What one place costs beside its class's own requests: the request that
# shows the block (or the one sent again past it), the control, and the
# spellings.
REQUESTS_PER_PLACE = 2 + MAX_SPELLINGS

# How a filter says no.
_BLOCK_STATUS = frozenset({403, 406, 418, 451, 501, 999})
_BLOCK_SAYS = re.compile(
    r"request (?:was )?blocked|access denied|not acceptable|web application firewall|mod_security"
    r"|modsecurity|incident id|support id|attention required|request rejected|forbidden by"
    r"|security policy|potentially (?:dangerous|malicious)",
    re.I,
)
# The words a pattern is most often written for.
_KEYWORDS = re.compile(
    r"\b(and|like|select|from|sleep|waitfor|delay|pg_sleep|dbms_pipe|receive_message|echo"
    r"|ping|timeout)\b",
    re.I,
)


def _mixed(match: re.Match[str]) -> str:
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(match.group(0)))


def _mixed_case(tail: str) -> str:
    return _KEYWORDS.sub(_mixed, tail)


Spelling = tuple[str, Callable[[str], str]]

# In the order they are tried. Each writes the same statement another way.
SPELLINGS: tuple[Spelling, ...] = (
    ("with its keywords in mixed case", _mixed_case),
    ("with tabs for its spaces", lambda t: t.replace(" ", "\t")),
    ("with line breaks for its spaces", lambda t: t.replace(" ", "\n")),
    ("with its keywords in mixed case and tabs for its spaces",
     lambda t: _mixed_case(t).replace(" ", "\t")),
    ("encoded once more", lambda t: quote(t, safe="")),
    ("with its keywords in mixed case, encoded once more",
     lambda t: quote(_mixed_case(t), safe="")),
)  # fmt: skip
assert len(SPELLINGS) <= MAX_SPELLINGS  # noqa: S101


def blocked(resp: ScopedResponse | None, usual_status: int) -> bool:
    """Whether ``resp`` is a filter's refusal of a request whose plain form
    was served (``usual_status``)."""
    if resp is None or usual_status >= 400:
        return False
    if resp.status in _BLOCK_STATUS:
        return True
    return resp.status >= 400 and _BLOCK_SAYS.search((resp.text or "")[:4000]) is not None


class Spelled:
    """A point (or a place) whose values are sent in another spelling: what
    is written after the value under test is respelled, the value itself is
    left as it is."""

    def __init__(self, inner: Any, spelling: Spelling) -> None:
        self._inner = inner
        self.spelling = spelling[0]
        self._respell = spelling[1]
        self.name = inner.name
        self.method = inner.method
        self.path = inner.path
        self.value = inner.value

    def send(self, client: ScopedHttpClient, value: str) -> ScopedResponse | None:
        plain = self.value
        if value.startswith(plain) and len(value) > len(plain):
            value = plain + self._respell(value[len(plain) :])
        return self._inner.send(client, value)

    def where(self) -> str:
        # Every line of evidence a class writes names where it was sent: a
        # value sent in another spelling says so there.
        return (
            f"{self._inner.where()} [sent {self.spelling}: a filter refused the value as written]"
        )


def passing(
    client: ScopedHttpClient, point: Any, usual_status: int, tail: str
) -> tuple[Spelled | None, bool]:
    """A spelling of ``tail`` (a harmless attack value of the class, written
    after the point's own) that the filter serves: (the point respelled, or
    None where every spelling was refused; whether it was the value's
    content that was refused at all).

    The control comes first: the point's value with harmless letters after
    it. Refused too, the filter is not reading the value — it refuses the
    request, and no spelling changes that."""
    control = point.send(client, point.value + "rsfilter")
    if blocked(control, usual_status) or control is None:
        return None, False
    for spelling in SPELLINGS[:MAX_SPELLINGS]:
        respelled = Spelled(point, spelling)
        resp = respelled.send(client, point.value + tail)
        if resp is not None and not blocked(resp, usual_status):
            return respelled, True
    return None, True


def can_be_passed(
    where: str, name: str, refused_status: int, spelling: str, stage: str
) -> RawFinding:
    """That a filter in front of the application lets a refused value
    through in another spelling: a finding of its own. ``stage``: the attack
    class whose value was refused; the finding is filed under it and names
    its check (app/scanning/check_registry.yaml)."""
    return RawFinding(
        title="A filter in front of the application can be passed",
        description=(
            "Something in front of the application — a web application firewall, a gateway's "
            "rule — refuses a request whose value looks like an attack. The same value "
            f"written {spelling} is served. A filter of this kind lowers the noise an "
            "application sees; it does not fix what the application does with a value, and "
            "what it refuses today in one spelling it serves in another. Whatever weakness "
            "stands behind it is to be fixed in the application."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        cwe="CWE-693",
        owasp_category="A05:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        endpoint=where.split(" ", 1)[-1].split(" (", 1)[0],
        param=name,
        evidence=(
            f"{where}: the value as written -> HTTP {refused_status} (refused); the same "
            f"value {spelling} -> served. The scan's User-Agent and rate were unchanged."
        ),
        check=f"{stage}.filter_passed",
    )
