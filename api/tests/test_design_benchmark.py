"""The benchmark's own application has a design document
(tools/benchmark/standin/design.md), written as its owner would write one.
What it says of each weakness is listed beside the answer key; these tests
hold the two together, and show what the built-in reader makes of it."""

from __future__ import annotations

import os
import sys

import yaml

from app.design import items as design_items
from app.design import reader, sections

BENCHMARK = os.path.join(os.path.dirname(__file__), "..", "..", "tools", "benchmark")


def _document() -> bytes:
    with open(os.path.join(BENCHMARK, "standin", "design.md"), "rb") as fh:
        return fh.read()


def _yaml(*parts: str) -> dict:
    with open(os.path.join(BENCHMARK, *parts), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_every_sentence_listed_is_in_the_document_and_is_about_a_weakness_there_is() -> None:
    said = _yaml("standin", "design-rules.yaml")
    known = {w["id"] for w in _yaml("truth", "standin.yaml")["weaknesses"]}
    whole = sections.normalized(_document().decode())
    for rule in said["rules"]:
        assert rule["weakness"] in known, rule
        assert sections.normalized(rule["says"]) in whole, rule["says"]
        assert rule["kind"] in design_items.KINDS


def test_the_document_names_no_weakness() -> None:
    """It says what the application is meant to do. A word that gives a
    weakness away would make the benchmark measure the document's author."""
    text = _document().decode().lower().split("## 1. purpose")[1]
    for word in ("vulnerab", "weakness", "injection", "traversal", "exploit", "bypass", "bug"):
        assert word not in text, word


def test_the_built_in_reader_finds_the_rules_a_scan_can_ask_without_a_model() -> None:
    _fmt, split = sections.read(_document(), "design.md", "text/markdown")
    assert len(split.sections) >= 4 and split.note == ""
    # A title of each part is kept where short sections were read as one.
    assert any("Signing in" in s.title for s in split.sections)
    found = [item for s in split.sections for item in reader.built_in(s.text)]
    report = next(i for i in found if "daily report" in i.quote)
    assert report.kind == design_items.PERMISSION
    assert report.attributes == {
        "role": "desk staff",
        "method": "GET",
        "path": "/staff/report",
        "rule": "only",
    }
    own = next(i for i in found if i.quote == "A customer sees only their own parcels.")
    assert (own.kind, own.attributes) == (
        design_items.OWNERSHIP,
        {"role": "customer", "rule": "own"},
    )
    served = next(i for i in found if "only its owner" in i.quote)
    assert served.kind == design_items.OWNERSHIP and served.attributes["path"] == (
        "/api/parcels/{id}"
    )
    # Each is a sentence of the document, whatever else is made of it.
    whole = _document().decode()
    assert all(design_items.grounded(i.quote, whole) for i in found)


def test_the_benchmark_target_says_which_account_stands_for_which_role() -> None:
    sys.path.insert(0, BENCHMARK)
    try:
        import targets
    finally:
        sys.path.remove(BENCHMARK)
    for name in ("standin", "standin-hardened"):
        [target] = targets.load([name])
        assert target.design == "standin/design.md"
        # Two customers and nobody of the desk: said, not guessed.
        assert target.design_roles == {"Customer": "primary", "Desk staff": "none"}
        assert os.path.isfile(os.path.join(BENCHMARK, target.design))
