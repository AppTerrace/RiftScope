"""The claim words RiftScope does not write, and where a text has one.

A report maps a weakness to the controls it bears on and shows the evidence.
Whether an organization meets a standard is an auditor's judgement, so two
adjectives are written nowhere in this product, in English or in Bahasa
Indonesia: the one that says a system meets a standard, and the one that says
somebody attested to it (docs/adr/0004). Nouns stay: a "compliance mapping" and
a "TLS certificate" claim nothing.

This module is the one place that knows the words. They are spelled here in
two halves, so that a search of the repository for either finds no product
text at all, and the test that makes that search (tests/test_claim_words.py)
needs no exception for the file that defines them.

- :func:`find`: the claim words in a text, in order.
- :data:`QUOTED`: sentences of other parties this product must reproduce
  word for word, which may contain one. Kept short; each says whose it is.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_MEETS = "compli" + "ant"
_ATTESTED = "certi" + "fied"

# What a search is made for, by language. The Indonesian forms are the
# adjectives a report would use for the same two claims ("… terhadap PCI DSS",
# "telah …"); "kepatuhan" (compliance) and "sertifikat" (certificate) are
# nouns and are not among them.
WORDS: dict[str, tuple[str, ...]] = {
    "en": (_MEETS, _ATTESTED),
    "id": ("pa" + "tuh", "terserti" + "fikasi", "berserti" + "fikat", "berserti" + "fikasi"),
}

# Text of another party that is reproduced as that party wrote it.
QUOTED: tuple[tuple[str, str], ...] = (
    # NVD's terms of use ask for this notice from whoever uses its API.
    ("NVD (NIST)", f"This product uses the NVD API but is not endorsed or {_ATTESTED} by the NVD."),
)

# A word counts with a negation before it ("non-…", "un…") and in any case; it
# does not count inside a longer word ("kepatuhan", "uncertifiedly").
_PATTERN = re.compile(
    r"(?<![^\W\d_])(?:non[-\s]?|un)?(" + "|".join(w for ws in WORDS.values() for w in ws) + r")"
    r"(?![^\W\d_])",
    re.IGNORECASE,
)
_SPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class Hit:
    """One claim word in a text: the word as written, and the words around it."""

    word: str
    excerpt: str


def _without_quoted(text: str) -> str:
    for _whose, sentence in QUOTED:
        text = text.replace(sentence, " ")
    return text


def find(text: str | None) -> list[Hit]:
    """The claim words in ``text``, in the order they occur. Sentences in
    :data:`QUOTED` are read past. Line breaks inside a quoted sentence are
    not: a notice is reproduced on one line."""
    if not text:
        return []
    text = _without_quoted(text)
    hits: list[Hit] = []
    for match in _PATTERN.finditer(text):
        start, end = max(0, match.start() - 40), min(len(text), match.end() + 40)
        excerpt = _SPACE.sub(" ", text[start:end]).strip()
        hits.append(Hit(word=match.group(0), excerpt=excerpt))
    return hits


def has(text: str | None) -> bool:
    return bool(text) and _PATTERN.search(_without_quoted(text or "")) is not None
