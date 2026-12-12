"""Findings against an answer key: what was found, missed and falsely reported.

Nothing here talks to anything. ``score`` takes the findings a run stored (the
rows the API lists), the answer key of the application they are about and the
judgements a person recorded, and says where each finding and each known
weakness stands. ``regressions`` holds a score against the committed baseline.

A finding matches a weakness of the answer key when its class is one the key
names for it and its address and parameter are the weakness's. A finding that
matches nothing is not called false for that: the application may have a
weakness its own published list leaves out. It is false only where a person
judged it so, or where it reports, on an application's hardened twin, a
weakness the twin does not have. A finding nobody has judged is counted as
unjudged, and a run with one does not pass.

A finding is established or a lead as RiftScope itself has it
(api/app/triage.py, ``is_lead``): a run's findings are all open and none is a
person's, so a finding is a lead unless the engine was sure of it. A report
carries what is established; a lead waits for a person. Both are scored, and
the two numbers that speak of a report made with no person in between —
weaknesses found by an established finding, false reports among the
established — are kept beside the totals.

Two rates are worked out from those counts (``Score.rates``):

- **recall**: of the known weaknesses, the share a finding showed. It is
  given twice, because the two say different things: over the weaknesses an
  automated scan can be expected to reach, and over every weakness the
  application is known to have, those left to a person included. The first
  measures the scanner against what a scanner can do; the second says how
  much of the application a scan alone accounts for.
- **precision**: of the findings somebody could judge, the share that are
  true. True is a finding that shows a known weakness, or one a person
  checked and found true; false is one a person judged false or, on a
  hardened twin, a report of a weakness the twin does not have. A finding
  nobody has judged is in neither number, and a run with one does not pass.
  It is given over all findings and over the established ones, which are
  what a report carries.

A rate with nothing to divide by is ``None``, not 0 and not 1: an application
with no known weakness has no recall. ``baseline.json`` may hold a floor for
each rate of a target (``floors``); a run below one is worse, whatever the
baseline's own counts were.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any

# Where a weakness of the answer key can be expected to be found.
SCAN = "scan"  # an automated scan can reach it
PERSON = "person"  # it takes a person: a puzzle, a chain of steps, a judgement
REACHES = (SCAN, PERSON)

# What a person said of a finding the answer key does not hold.
TRUE = "true"  # the application has it; its published list does not name it
FALSE = "false"  # it is not there
VERDICTS = (TRUE, FALSE)


class BadKey(ValueError):
    """An answer key or a judgement file that does not say what it must."""


@dataclass(frozen=True)
class Weakness:
    """One known weakness of an application."""

    id: str
    title: str
    cwes: tuple[str, ...]
    reach: str = SCAN
    # Regular expressions, searched in the finding's address and matched
    # against the whole of its parameter. "" is any.
    endpoint: str = ""
    param: str = ""
    # …and, where the class and the place are not enough to tell this
    # weakness from another at the same place, a pattern the finding's title
    # must hold.
    says: str = ""
    # Whether the application's hardened twin still has it.
    in_twin: bool = False
    source: str = ""
    note: str = ""

    def holds(self, finding: dict[str, Any]) -> bool:
        if _cwe(finding) not in self.cwes:
            return False
        if self.endpoint and not re.search(self.endpoint, _path(finding)):
            return False
        if self.says and not re.search(self.says, str(finding.get("title") or ""), re.IGNORECASE):
            return False
        return not self.param or bool(
            re.fullmatch(self.param, str(finding.get("param") or ""), re.IGNORECASE)
        )


@dataclass(frozen=True)
class Judgement:
    """What a person said of findings the answer key does not hold: shell
    patterns over the target, the title and the address."""

    target: str
    title: str
    verdict: str
    endpoint: str = "*"
    note: str = ""

    def covers(self, target: str, finding: dict[str, Any]) -> bool:
        return (
            fnmatch.fnmatchcase(target, self.target)
            and fnmatch.fnmatchcase(str(finding.get("title") or ""), self.title)
            and fnmatch.fnmatchcase(_path(finding), self.endpoint)
        )


@dataclass
class Score:
    """Where one application's weaknesses and one run's findings stand."""

    target: str
    twin: bool = False
    # Weakness id -> the findings that showed it.
    found: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    missed: list[str] = field(default_factory=list)
    # Of the weaknesses that take a person: those a scan found all the same.
    person: list[str] = field(default_factory=list)
    unlisted: list[tuple[dict[str, Any], Judgement]] = field(default_factory=list)
    false: list[tuple[dict[str, Any], str]] = field(default_factory=list)
    unjudged: list[dict[str, Any]] = field(default_factory=list)

    def in_reach(self, weaknesses: list[Weakness]) -> list[Weakness]:
        return [w for w in weaknesses if w.reach == SCAN and (w.in_twin or not self.twin)]

    def rate(self, weaknesses: list[Weakness]) -> tuple[int, int]:
        """(found, of) among the weaknesses a scan can be expected to reach."""
        reach = self.in_reach(weaknesses)
        return sum(1 for w in reach if w.id in self.found), len(reach)

    def established(self, weaknesses: list[Weakness]) -> list[str]:
        """The weaknesses in reach that an established finding showed: found
        with no person in between."""
        return sorted(
            w.id
            for w in self.in_reach(weaknesses)
            if any(not is_lead(f) for f in self.found.get(w.id, ()))
        )

    def false_established(self) -> list[tuple[dict[str, Any], str]]:
        """The false reports a report would carry as findings."""
        return [(f, why) for f, why in self.false if not is_lead(f)]

    def true_reports(self) -> list[dict[str, Any]]:
        """The findings that are true: each one that shows a known weakness,
        once, and each a person checked and found true."""
        seen: dict[int, dict[str, Any]] = {}
        for hits in self.found.values():
            for f in hits:
                seen[id(f)] = f
        for f, _judged in self.unlisted:
            seen[id(f)] = f
        return list(seen.values())

    def known(self, weaknesses: list[Weakness], left: int = 0) -> int:
        """Every weakness this application is known to have: in reach of a
        scan or not, with the ``left`` challenges its answer key leaves to a
        person without matching them (a twin has none of those)."""
        return sum(1 for w in weaknesses if w.in_twin or not self.twin) + (0 if self.twin else left)

    def rates(self, weaknesses: list[Weakness], left: int = 0) -> dict[str, float | None]:
        """Recall and precision, as the module's docstring defines them."""
        found, of = self.rate(weaknesses)
        shown = sum(1 for w in weaknesses if w.id in self.found and (w.in_twin or not self.twin))
        true, false = self.true_reports(), [f for f, _why in self.false]
        sure_true = sum(1 for f in true if not is_lead(f))
        sure_false = sum(1 for f in false if not is_lead(f))
        return {
            "recall_in_reach": ratio(found, of),
            "recall_all": ratio(shown, self.known(weaknesses, left)),
            "precision": ratio(len(true), len(true) + len(false)),
            "precision_established": ratio(sure_true, sure_true + sure_false),
        }


# The rates a score has, in the order they are shown, each with its name in
# a sentence.
RATES = {
    "recall_in_reach": "recall over the weaknesses in reach of a scan",
    "recall_all": "recall over every known weakness",
    "precision": "precision over all findings",
    "precision_established": "precision over the established findings",
}


def ratio(n: int, of: int) -> float | None:
    """``n`` of ``of`` as a rate to four places; ``None`` where there is
    nothing to divide by."""
    return round(n / of, 4) if of else None


def left_to_a_person(doc: Any) -> int:
    """How many challenges an answer key leaves to a person without matching
    them against findings (``left_to_a_person``)."""
    groups = doc.get("left_to_a_person") if isinstance(doc, dict) else None
    return sum(len(g.get("challenges") or ()) for g in groups or ())


def is_lead(finding: dict[str, Any]) -> bool:
    """Whether RiftScope lists the finding as a lead and not in a report."""
    return str(finding.get("confidence") or "").lower() != "high"


def same(finding: dict[str, Any]) -> tuple[str, ...]:
    """What makes two runs' findings the same finding."""
    return tuple(str(finding.get(k) or "") for k in ("engine", "title", "endpoint", "param", "cwe"))


def _cwe(finding: dict[str, Any]) -> str:
    return str(finding.get("cwe") or "").strip().upper()


def _path(finding: dict[str, Any]) -> str:
    return str(finding.get("endpoint") or "")


def weaknesses_of(doc: Any) -> list[Weakness]:
    """The weaknesses of an answer key as it is written down."""
    if not isinstance(doc, dict) or not isinstance(doc.get("weaknesses"), list):
        raise BadKey("an answer key is a mapping with a list of weaknesses")
    out: list[Weakness] = []
    seen: set[str] = set()
    for raw in doc["weaknesses"]:
        if not isinstance(raw, dict):
            raise BadKey("each weakness is a mapping")
        wid = str(raw.get("id") or "")
        cwes = tuple(str(c).strip().upper() for c in raw.get("cwe") or ())
        reach = str(raw.get("reach") or SCAN)
        if not wid or wid in seen:
            raise BadKey(f"a weakness needs an id of its own: {wid!r}")
        if not cwes or not all(re.fullmatch(r"CWE-\d+", c) for c in cwes):
            raise BadKey(f"{wid}: name its class as CWE-<number>")
        if reach not in REACHES:
            raise BadKey(f"{wid}: reach is one of {', '.join(REACHES)}")
        if not str(raw.get("source") or "").strip():
            raise BadKey(f"{wid}: say where the claim comes from")
        for pattern in (raw.get("endpoint"), raw.get("param"), raw.get("says")):
            try:
                re.compile(str(pattern or ""))
            except re.error as e:
                raise BadKey(f"{wid}: {pattern!r} is not a pattern ({e})") from e
        seen.add(wid)
        out.append(
            Weakness(
                id=wid,
                title=str(raw.get("title") or wid),
                cwes=cwes,
                reach=reach,
                endpoint=str(raw.get("endpoint") or ""),
                param=str(raw.get("param") or ""),
                says=str(raw.get("says") or ""),
                in_twin=bool(raw.get("in_twin")),
                source=str(raw.get("source")),
                note=str(raw.get("note") or ""),
            )
        )
    return out


def judgements_of(doc: Any) -> list[Judgement]:
    """The judgements of a file as it is written down."""
    if doc is None:
        return []
    if not isinstance(doc, list):
        raise BadKey("the judgements are a list")
    out: list[Judgement] = []
    for raw in doc:
        if not isinstance(raw, dict):
            raise BadKey("each judgement is a mapping")
        verdict = str(raw.get("verdict")).lower()
        if verdict not in VERDICTS:
            raise BadKey(f"a verdict is one of {', '.join(VERDICTS)}: {raw.get('verdict')!r}")
        if not raw.get("title") or not str(raw.get("note") or "").strip():
            raise BadKey("a judgement names the findings by title and says why")
        out.append(
            Judgement(
                target=str(raw.get("target") or "*"),
                title=str(raw["title"]),
                verdict=verdict,
                endpoint=str(raw.get("endpoint") or "*"),
                note=str(raw["note"]),
            )
        )
    return out


def score(
    target: str,
    findings: list[dict[str, Any]],
    weaknesses: list[Weakness],
    judgements: list[Judgement],
    *,
    twin: bool = False,
) -> Score:
    """Where each weakness and each finding stands. On a twin, a finding of a
    weakness the twin does not have is a false report."""
    out = Score(target, twin=twin)
    for finding in findings:
        hit = [w for w in weaknesses if w.holds(finding)]
        gone = [w for w in hit if twin and not w.in_twin]
        here = [w for w in hit if w not in gone]
        if gone and not here:
            out.false.append(
                (finding, f"reports '{gone[0].title}', which this hardened twin does not have")
            )
            continue
        if here:
            for w in here:
                out.found.setdefault(w.id, []).append(finding)
            continue
        judged = next((j for j in judgements if j.covers(target, finding)), None)
        if judged is None:
            out.unjudged.append(finding)
        elif judged.verdict == FALSE:
            out.false.append((finding, judged.note))
        else:
            out.unlisted.append((finding, judged))
    for w in weaknesses:
        if twin and not w.in_twin:
            continue
        if w.reach == PERSON:
            if w.id in out.found:
                out.person.append(w.id)
        elif w.id not in out.found:
            out.missed.append(w.id)
    return out


def summary(s: Score, weaknesses: list[Weakness], left: int = 0) -> dict[str, Any]:
    """A score as it is kept from one run to the next. ``left``: how many
    challenges the answer key leaves to a person unmatched
    (:func:`left_to_a_person`)."""
    found, of = s.rate(weaknesses)
    return {
        "found": sorted(s.found),
        "missed": sorted(s.missed),
        "in_reach_found": found,
        "in_reach": of,
        "known": s.known(weaknesses, left),
        "established": s.established(weaknesses),
        "unlisted": len(s.unlisted),
        "true_reports": len(s.true_reports()),
        "false": len(s.false),
        "false_established": len(s.false_established()),
        "unjudged": len(s.unjudged),
        "rates": s.rates(weaknesses, left),
    }


def below_floors(target: str, rates: dict[str, Any], floors: dict[str, Any]) -> list[str]:
    """Where a target's rates are under the floors set for it, in words."""
    out: list[str] = []
    for name, floor in sorted(floors.items()):
        if name not in RATES:
            raise BadKey(f"{target}: no rate is called {name!r}")
        if not isinstance(floor, (int, float)) or isinstance(floor, bool) or not 0 <= floor <= 1:
            raise BadKey(f"{target}: the floor of {name} is a number from 0 to 1")
        rate = rates.get(name)
        if rate is None:
            out.append(
                f"{target}: {RATES[name]} has a floor of {floor:.2f} and cannot be worked out"
            )
        elif rate < floor:
            out.append(f"{target}: {RATES[name]} is {rate:.2f}, under its floor of {floor:.2f}")
    return out


def regressions(now: dict[str, dict[str, Any]], baseline: dict[str, dict[str, Any]]) -> list[str]:
    """What got worse since the baseline, in words. Nothing = no worse."""
    out: list[str] = []
    for target, was in sorted(baseline.items()):
        if target not in now:
            out.append(f"{target}: was scored before and not in this run")
            continue
        lost = sorted(set(was.get("found") or ()) - set(now[target].get("found") or ()))
        if lost:
            out.append(f"{target}: found before and missed now: {', '.join(lost)}")
        more = int(now[target].get("false") or 0) - int(was.get("false") or 0)
        if more > 0:
            out.append(f"{target}: {more} more false report(s) than before")
        sure = int(now[target].get("false_established") or 0) - int(
            was.get("false_established") or 0
        )
        if sure > 0:
            out.append(
                f"{target}: {sure} more false report(s) among the established findings — "
                "what a report carries with no person in between"
            )
    for target, was in sorted(baseline.items()):
        if target in now and was.get("floors"):
            out += below_floors(target, now[target].get("rates") or {}, was["floors"])
    for target, is_ in sorted(now.items()):
        if is_.get("unjudged"):
            out.append(
                f"{target}: {is_['unjudged']} finding(s) nobody has judged — add them to "
                "the answer key or to adjudicated.yaml"
            )
    return out


def differences(runs: list[list[dict[str, Any]]]) -> tuple[int, list[tuple[dict[str, Any], int]]]:
    """Several runs of one application held against each other: how many
    findings every run has, and those only some have — each with the number
    of runs it is in."""
    seen: dict[tuple[str, ...], tuple[dict[str, Any], set[int]]] = {}
    for n, findings in enumerate(runs):
        for finding in findings:
            seen.setdefault(same(finding), (finding, set()))[1].add(n)
    in_all = sum(1 for _f, where in seen.values() if len(where) == len(runs))
    some = [(f, len(where)) for f, where in seen.values() if len(where) < len(runs)]
    return in_all, sorted(some, key=lambda item: same(item[0]))
