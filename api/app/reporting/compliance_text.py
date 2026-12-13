"""The compliance catalog in Bahasa Indonesia.

Each framework's file (app/standards, read through app/compliance.py) carries
a control's identifier, a title in English and one in Bahasa Indonesia. A
report written in Bahasa Indonesia names the same controls in Bahasa, by
framework and identifier. They are
our own short descriptions of what a control asks for — not the standard's
text, and not a translation of the regulation's wording — beside the
identifier an auditor looks up.

A control without a title here is shown with its English one: a test holds
that there is none.
"""

from __future__ import annotations

from typing import Any

from app import compliance


def title(framework: str, control: str, lang: str = "en") -> str:
    """A control's title in ``lang`` ("" for one the catalog does not hold)."""
    titles = compliance.titles_id() if lang == "id" else compliance.all_controls()
    return titles.get(framework, {}).get(control, "")


def label(framework: str, lang: str = "en") -> str:
    """A framework's name in ``lang``."""
    fw = compliance.all_frameworks().get(framework)
    if fw is None:
        return framework
    return (fw.label_id or fw.label) if lang == "id" else fw.label


def __getattr__(name: str) -> Any:
    # The names from before the titles were data (PEP 562).
    if name == "TITLES_ID":
        return compliance.titles_id()
    if name == "LABELS_ID":
        return {key: fw.label_id or fw.label for key, fw in compliance.all_frameworks().items()}
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
