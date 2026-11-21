"""Reading an answer against the page as it is.

What several checks need and none of them owns: a page cut into pieces that
can be compared, and a page read twice to know what of it stays put — so
that an answer can be told to be that page, or not, whatever the page varies
by itself (a clock, a token, an advertisement). The destructive classes use
it to see what a probe changed (app/scanning/attacks.py); the access matrix
to see whether one account was given another's page
(app/scanning/access_matrix.py).
"""

from __future__ import annotations

import html
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import quote, quote_plus

from app.scanning.transport import ScopedResponse

_PIECES = re.compile(r"(?<=>)|\n")
# An API's answer is one line of JSON: its pieces are its members.
_JSON_PIECES = re.compile(r"(?<=[,{\[])|(?=[}\]])|\n")


def pieces(text: str) -> Counter[str]:
    """``text`` as pieces that can be counted and compared: a page by its
    tags and lines, a JSON answer by its members."""
    cut = _JSON_PIECES if text.lstrip()[:1] in ("{", "[") else _PIECES
    return Counter(p.strip() for p in cut.split(text) if p.strip())


def written_back(body: str, sent: str, plain: str) -> str:
    """``body`` with the value that was sent put back to what the page had
    there, however the page wrote it out: a page that shows what was searched
    for differs by that alone, and that is not the database answering."""
    for form in {sent, html.escape(sent), html.escape(sent, quote=False), quote(sent)} | {
        quote_plus(sent)
    }:
        if form and form != plain:
            body = body.replace(form, plain)
    return body


@dataclass
class Usual:
    """A page as it answers when nothing is attacked, read twice: what is the
    same both times is the page, what differs is what it varies by itself."""

    status: int
    steady: Counter[str]
    varies: int
    elapsed_ms: int
    text: str

    @classmethod
    def of(cls, first: ScopedResponse, second: ScopedResponse) -> Usual | None:
        if first.status != second.status:
            return None
        a, b = pieces(first.text or ""), pieces(second.text or "")
        steady = a & b
        if len(steady) < 2:
            return None  # nothing that stays put to compare an answer with
        varies = max(sum((a - steady).values()), sum((b - steady).values()))
        return cls(
            first.status,
            steady,
            varies,
            max(first.elapsed_ms, second.elapsed_ms),
            first.text or "",
        )

    def missing(self, resp: ScopedResponse, sent: str, plain: str) -> frozenset[str]:
        """The pieces of the page that this answer lacks."""
        got = pieces(written_back(resp.text or "", sent, plain))
        return frozenset((self.steady - got).keys())

    def same(self, resp: ScopedResponse, sent: str, plain: str) -> bool:
        if resp.status != self.status:
            return False
        got = pieces(written_back(resp.text or "", sent, plain))
        return not (self.steady - got) and sum((got - self.steady).values()) <= self.varies
