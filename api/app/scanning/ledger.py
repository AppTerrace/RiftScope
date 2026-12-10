"""The coverage ledger: what became of every place a run knew.

A scan reports findings. A list of findings alone lets a reader think that
everything else was looked at and found sound — and a run that knew four
hundred places and was cut off after forty reads the same as one that asked
at all of them. What a check says of itself (``Scan.engines``) is by check:
it ran, it sent so many requests. It cannot say *which place* a test never
came to.

The ledger can. For each family of tests and each place the family is tried
at (app/scanning/places.py), a run says once how it ended:

    finding     the family reported something there
    clean       it was asked there, to the end, and reported nothing
    with_page   it was asked together with its page, by a check that works
                page by page; how that check ended is the check's own
                coverage to say
    cut_short   it was this place's turn and no request went out, or the
                asking ended before it was through
    not_sent    it was never this place's turn — and why: beyond the bound,
                under an excluded path, the keys a test there would need

Where two things are said of one place and family, the one that knows more
stands (in that order): a place asked clean by one tactic and cut short in
another was asked.

What is stored with the scan (``scans.ledger``) is counts by family, counts
by place — *tested*: some family got to the end there — and the gaps, each
with its reason, up to a bound: the place's shape, never a value. The
report's caveats are written from the gaps, not by hand.

Nothing here sends a request or decides what is tested.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

from app.scanning.crawl import path_template

FINDING = "finding"
CLEAN = "clean"
WITH_PAGE = "with_page"
CUT_SHORT = "cut_short"
NOT_SENT = "not_sent"
VERDICTS = (FINDING, CLEAN, WITH_PAGE, CUT_SHORT, NOT_SENT)
# A verdict that says the place was asked.
TESTED = frozenset({FINDING, CLEAN, WITH_PAGE})
_KNOWS_MORE = {v: i for i, v in enumerate(reversed(VERDICTS))}

# Gaps one scan lists by place (the counts hold all of them).
MAX_GAPS = 200
# One character a place, in the order the scan's places are stored in
# (``scans.places``): what the rounds of a pentest are read together by.
_MARK = {FINDING: "f", CLEAN: "c", WITH_PAGE: "p", CUT_SHORT: "x", NOT_SENT: "n", "": "-"}
_OF_MARK = {mark: verdict for verdict, mark in _MARK.items()}
MAX_WHY = 200

NO_FAMILY_FITS = "no test of this run is tried at a place of this kind"
NOT_REACHED = "the run ended before it came to this place"
NO_REQUEST = "no request went out: refused, out of budget, or an address a scan leaves alone"

Key = tuple[str, str, str, str]


class Ledger:
    """One run's ledger. ``say`` is called as the run goes; ``document`` at
    its end."""

    def __init__(self) -> None:
        self._said: dict[tuple[str, Key], tuple[str, str]] = {}

    def __len__(self) -> int:
        return len(self._said)

    def say(self, family: str, place: Any, verdict: str, why: str = "") -> None:
        """``family`` ended ``verdict`` at ``place`` (a ``Place``, or its
        key). Said twice, what knows more stands."""
        if verdict not in _KNOWS_MORE or not family:
            return
        key: Key = place if isinstance(place, tuple) else place.key
        held = self._said.get((family, key))
        if held is None or _KNOWS_MORE[verdict] > _KNOWS_MORE[held[0]]:
            self._said[(family, key)] = (verdict, why[:MAX_WHY])

    def expect(self, family: str, found: Iterable[Any], why: str = NOT_REACHED) -> None:
        """These places are the family's to ask at. Until something more is
        said of one, the run did not come to it."""
        for place in found:
            self.say(family, place, NOT_SENT, why)

    def said(self, family: str, place: Any) -> str:
        """The verdict held for a place and a family ("" = none)."""
        key: Key = place if isinstance(place, tuple) else place.key
        return self._said.get((family, key), ("", ""))[0]

    def overlay(self, findings: Iterable[Any]) -> None:
        """What the run reported, read back onto the places it was reported
        at: a finding of a family, at a path, about a name, makes the entry
        of that family there a finding — whichever routine had asked."""
        by_spot: dict[tuple[str, str, str], list[tuple[str, Key]]] = {}
        for family, key in self._said:
            by_spot.setdefault((family, key[1], key[3]), []).append((family, key))
        for f in findings:
            family = str(getattr(f, "test_class", "") or "")
            name = str(getattr(f, "param", "") or "")
            if not family or not name:
                continue
            path = path_template(urlsplit(str(getattr(f, "endpoint", "") or "")).path or "/")
            for entry in by_spot.get((family, path, name), ()):
                self._said[entry] = (FINDING, "")

    def document(
        self,
        known: Iterable[Any],
        *,
        masked: Callable[[str], str] | None = None,
        labels: Callable[[str], str] | None = None,
    ) -> dict[str, Any] | None:
        """What is stored with the scan. ``known``: every place of the run
        (``Places``). None for a run that knew no place."""
        places = list(known)
        if not places:
            return None
        label = labels or (lambda family: family)
        families: dict[str, dict[str, Any]] = {}
        best: dict[Key, tuple[str, str, str]] = {}  # place -> (verdict, why, family)
        for (family, key), (verdict, why) in self._said.items():
            row = families.setdefault(
                family, {"label": label(family), "places": 0, **dict.fromkeys(VERDICTS, 0)}
            )
            row["places"] += 1
            row[verdict] += 1
            held = best.get(key)
            if held is None or _KNOWS_MORE[verdict] > _KNOWS_MORE[held[0]]:
                best[key] = (verdict, why, family)
        tested = 0
        marks: list[str] = []
        gaps: list[dict[str, Any]] = []
        left_out = 0
        by_reason: dict[str, int] = {}
        for place in places:
            verdict, why, family = best.get(place.key, ("", NO_FAMILY_FITS, ""))
            marks.append(_MARK[verdict])
            if verdict in TESTED:
                tested += 1
                continue
            reason = why or (NO_REQUEST if verdict == CUT_SHORT else NOT_REACHED)
            by_reason[reason] = by_reason.get(reason, 0) + 1
            if len(gaps) >= MAX_GAPS:
                left_out += 1
                continue
            shape = place.shape(masked)
            gaps.append(
                {
                    "method": shape["method"],
                    "path": shape["path"],
                    "kind": shape["kind"],
                    "name": shape["name"],
                    "verdict": verdict or NOT_SENT,
                    "family": family,
                    "why": reason,
                }
            )
        return {
            "places": len(places),
            "tested": tested,
            "not_tested": len(places) - tested,
            "families": dict(sorted(families.items())),
            "why_not": dict(sorted(by_reason.items(), key=lambda kv: -kv[1])),
            "gaps": gaps,
            "gaps_left_out": left_out,
            # Place by place, in the order of ``scans.places``.
            "by_place": "".join(marks),
        }


def counts(document: Any) -> dict[str, int]:
    """``{"places", "tested", "not_tested"}`` of a stored ledger; zeros for
    a scan that has none."""
    if not isinstance(document, dict):
        return {"places": 0, "tested": 0, "not_tested": 0}
    return {k: int(document.get(k) or 0) for k in ("places", "tested", "not_tested")}


def _spot(shape: Any) -> Key | None:
    if not isinstance(shape, dict):
        return None
    return (
        str(shape.get("method", "")),
        str(shape.get("path", "")),
        str(shape.get("kind", "")),
        str(shape.get("name", "")),
    )


def standing(rounds: Iterable[tuple[Any, Any]]) -> dict[Key, tuple[str, str]]:
    """Each place the rounds of a pentest knew — oldest first, each as its
    stored places and its stored ledger — with the verdict that stands for
    it ("": no family of any round fitted it) and, for a place no round
    asked at, why. A place one round asked at is tested, whatever a later,
    narrower round said of it; of a place no round asked at, the latest
    reason given stands. A round that kept no ledger says nothing.

    What :func:`across` counts, and what a map of the target shows place by
    place (app/assets)."""
    best: dict[Key, str] = {}
    why: dict[Key, str] = {}
    for stored_places, stored in rounds:
        shapes = stored_places.get("places") if isinstance(stored_places, dict) else None
        marks = stored.get("by_place") if isinstance(stored, dict) else None
        if not isinstance(shapes, list) or not isinstance(marks, str):
            continue
        for shape, mark in zip(shapes, marks, strict=False):
            spot = _spot(shape)
            verdict = _OF_MARK.get(mark)
            if spot is None or verdict is None:
                continue
            held = best.get(spot)
            if held is None or _KNOWS_MORE.get(verdict, -1) > _KNOWS_MORE.get(held, -1):
                best[spot] = verdict
        for gap in stored.get("gaps") or []:
            spot = _spot(gap)
            if spot is not None and isinstance(gap.get("why"), str):
                why[spot] = gap["why"]
    return {
        spot: (
            verdict,
            ""
            if verdict in TESTED
            else why.get(spot) or (NO_FAMILY_FITS if not verdict else NOT_REACHED),
        )
        for spot, verdict in best.items()
    }


def across(rounds: Iterable[tuple[Any, Any]]) -> dict[str, Any]:
    """The rounds of a pentest read together, oldest first: each as its
    stored places and its stored ledger. A place one round asked at is
    tested, whatever a later, narrower round said of it; of a place no round
    asked at, the latest reason given stands (:func:`standing`).

    ``{"places", "tested", "not_tested", "why_not": {reason: n}}`` — zeros
    where no round kept a ledger."""
    stands = standing(rounds)
    tested = sum(1 for verdict, _why in stands.values() if verdict in TESTED)
    reasons: dict[str, int] = {}
    for verdict, reason in stands.values():
        if verdict not in TESTED:
            reasons[reason] = reasons.get(reason, 0) + 1
    return {
        "places": len(stands),
        "tested": tested,
        "not_tested": len(stands) - tested,
        "why_not": dict(sorted(reasons.items(), key=lambda kv: -kv[1])),
    }
