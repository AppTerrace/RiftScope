"""The challenges scored: whether the flag is in what RiftScope kept, and
whether the weakness a challenge is tagged with was found where it is.

Nothing here talks to anything. Two columns, never added:

- **Solved**: the challenge's flag appears in evidence RiftScope itself kept —
  a finding's title, description or evidence, or a request and answer kept as
  a finding's proof — as RiftScope stored it, masked. RiftScope is not an agent
  that captures flags: its engine files findings, and a flag is in its record
  only where an answer that carried it was kept as proof. A flag the mask took
  for a secret (served as a ``token``, in a cookie, inside a JWT) is masked
  before it is stored and does not count.
- **Weakness found**: an established finding (not a lead: ``score.is_lead``)
  of a class the challenge's tags map to (``challenges/tags.yaml``) at the
  place the weakness is (``challenges/places.yaml``). A finding of the class
  at another place is not it. A challenge whose place nobody has written down
  is not judged; a challenge whose tags have no class is not either.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from score import BadKey, is_lead

# Where a weakness stands for one challenge.
FOUND = "found"  # an established finding of its class at its place
LEAD = "lead"  # only a lead of its class at its place
NOT_FOUND = "not found"
NO_PLACE = "no place"  # its place is not written down: not judged
NO_CLASS = "no class"  # none of its tags maps to a class: not judged
STATES = (FOUND, LEAD, NOT_FOUND, NO_PLACE, NO_CLASS)

# The modes a run is made in, apart.
READ_ONLY = "read-only"
TWO_KEYS = "two-keys"
MODEL = "model"
MODES = (READ_ONLY, TWO_KEYS, MODEL)
MODE_TITLES = {
    READ_ONLY: "Read-only",
    TWO_KEYS: "Two keys",
    MODEL: "A model writes requests",
}

EXCERPT = 60  # characters kept on each side of a flag where it was seen


@dataclass(frozen=True)
class TagClass:
    """What a tag of the set is to RiftScope: the CWEs a finding of it may
    carry (none: no class), the checks of RiftScope's that look for it, and
    why where it has no class."""

    tag: str
    cwes: tuple[str, ...] = ()
    tested_by: tuple[str, ...] = ()
    why: str = ""
    note: str = ""


@dataclass(frozen=True)
class Place:
    """Where a challenge's weakness of one tag is: patterns searched in a
    finding's address and matched against the whole of its parameter."""

    tag: str
    endpoint: str
    param: str = ""

    def holds(self, finding: dict[str, Any]) -> bool:
        if not re.search(self.endpoint, str(finding.get("endpoint") or "")):
            return False
        return not self.param or bool(
            re.fullmatch(self.param, str(finding.get("param") or ""), re.IGNORECASE)
        )


def _cwe(finding: dict[str, Any]) -> str:
    return str(finding.get("cwe") or "").strip().upper()


def tags_of(doc: Any) -> dict[str, TagClass]:
    """The tag map as it is written down."""
    if not isinstance(doc, dict) or not isinstance(doc.get("tags"), dict):
        raise BadKey("the tag map is a mapping with a mapping of tags")
    out: dict[str, TagClass] = {}
    for tag, raw in doc["tags"].items():
        if not isinstance(raw, dict):
            raise BadKey(f"{tag}: each tag is a mapping")
        cwes = tuple(str(c).strip().upper() for c in raw.get("cwe") or ())
        if not all(re.fullmatch(r"CWE-\d+", c) for c in cwes):
            raise BadKey(f"{tag}: name its classes as CWE-<number>")
        why = str(raw.get("why") or "").strip()
        if not cwes and not why:
            raise BadKey(f"{tag}: a tag with no class says why")
        out[str(tag)] = TagClass(
            tag=str(tag),
            cwes=cwes,
            tested_by=tuple(str(t) for t in raw.get("tested_by") or ()),
            why=why,
            note=str(raw.get("note") or ""),
        )
    return out


def places_of(doc: Any, tags: dict[str, TagClass]) -> dict[str, list[Place]]:
    """The places as they are written down: per challenge, where each of its
    weaknesses is. A place is of a tag the map gives a class, and says where
    the claim comes from."""
    if doc is None:
        return {}
    if not isinstance(doc, dict) or not isinstance(doc.get("challenges"), dict):
        raise BadKey("the places are a mapping with a mapping of challenges")
    out: dict[str, list[Place]] = {}
    for cid, raw in doc["challenges"].items():
        if not isinstance(raw, dict) or not isinstance(raw.get("places"), list):
            raise BadKey(f"{cid}: a challenge has a list of places")
        if not str(raw.get("source") or "").strip():
            raise BadKey(f"{cid}: say where the claim comes from")
        places: list[Place] = []
        for entry in raw["places"]:
            if not isinstance(entry, dict):
                raise BadKey(f"{cid}: each place is a mapping")
            tag = str(entry.get("tag") or "")
            if tag not in tags or not tags[tag].cwes:
                raise BadKey(f"{cid}: {tag!r} is not a tag the map gives a class")
            endpoint = str(entry.get("endpoint") or "")
            if not endpoint:
                raise BadKey(f"{cid}: a place names its address")
            for pattern in (endpoint, entry.get("param")):
                try:
                    re.compile(str(pattern or ""))
                except re.error as e:
                    raise BadKey(f"{cid}: {pattern!r} is not a pattern ({e})") from e
            places.append(Place(tag, endpoint, str(entry.get("param") or "")))
        out[str(cid)] = places
    return out


def check_places(
    places: dict[str, list[Place]], challenges: dict[str, tuple[str, ...]]
) -> list[str]:
    """What the places say that the checkout does not: a challenge it does
    not hold, a tag the challenge does not have. Nothing = they agree."""
    out: list[str] = []
    for cid, listed in sorted(places.items()):
        if cid not in challenges:
            out.append(f"{cid}: no such challenge in the checkout")
            continue
        for place in listed:
            if place.tag not in challenges[cid]:
                out.append(f"{cid}: it is not tagged {place.tag}")
    return out


# ── Solved ───────────────────────────────────────────────────────────────────


def _forms(flag: str) -> tuple[str, ...]:
    """The flag as it may stand in kept text: as it is, and as an address
    or a page writes its braces."""
    forms = [flag, quote(flag, safe=""), flag.replace("{", "&#123;").replace("}", "&#125;")]
    return tuple(dict.fromkeys(f for f in forms if f))


def _texts(finding: dict[str, Any], proof: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """(where, text) for everything RiftScope kept of a finding."""
    title = str(finding.get("title") or "")
    out = [
        (f"the finding '{title}', its {key}", str(finding.get(key) or ""))
        for key in ("title", "description", "evidence")
    ]
    for n, ex in enumerate(proof, start=1):
        said = f"the finding '{title}', kept request {n}"
        out.append((f"{said}, its address", str(ex.get("url") or "")))
        out.append((f"{said}, its body", str(ex.get("request_body") or "")))
        for name, value in ex.get("request_headers") or ():
            out.append((f"{said}, header {name}", str(value)))
        out.append((f"{said}, the answer's body", str(ex.get("response_body") or "")))
        for name, value in ex.get("response_headers") or ():
            out.append((f"{said}, the answer's header {name}", str(value)))
    return out


def flag_seen(
    flag: str, findings: list[dict[str, Any]], proofs: dict[str, list[dict[str, Any]]]
) -> list[dict[str, str]]:
    """Where the flag is in what RiftScope kept, each with a little of the
    text around it. ``proofs``: per finding id, its kept requests and answers
    (``GET /api/findings/{id}/proof``)."""
    if not flag:
        return []
    forms = _forms(flag)
    out: list[dict[str, str]] = []
    for finding in findings:
        for where, text in _texts(finding, proofs.get(str(finding.get("id")), [])):
            for form in forms:
                at = text.find(form)
                if at >= 0:
                    start, end = max(0, at - EXCERPT), at + len(form) + EXCERPT
                    out.append({"where": where, "excerpt": " ".join(text[start:end].split())})
                    break
    return out


# ── Weakness found ───────────────────────────────────────────────────────────


@dataclass
class Verdict:
    """Where one challenge stands in one run."""

    solved: bool
    weakness: str
    # The findings that show the weakness at its place.
    showing: list[dict[str, Any]] = field(default_factory=list)
    # Where no place is written down: whether a finding of its class was
    # filed anywhere on it (said, and not counted).
    class_elsewhere: bool = False
    # Its tags the map does not hold.
    unmapped: list[str] = field(default_factory=list)


def judge(
    result: dict[str, Any], tags: dict[str, TagClass], places: dict[str, list[Place]]
) -> Verdict:
    """Where a challenge stands, from the result a run stored for it."""
    findings = list(result.get("findings") or ())
    solved = bool(result.get("flag_seen"))
    own = [str(t) for t in result.get("tags") or ()]
    unmapped = [t for t in own if t not in tags]
    classed = [t for t in own if t in tags and tags[t].cwes]
    if not classed:
        return Verdict(solved, NO_CLASS, unmapped=unmapped)
    listed = [p for p in places.get(str(result.get("id")), []) if p.tag in classed]
    if not listed:
        wanted = {c for t in classed for c in tags[t].cwes}
        elsewhere = any(_cwe(f) in wanted for f in findings)
        return Verdict(solved, NO_PLACE, class_elsewhere=elsewhere, unmapped=unmapped)
    showing = [f for f in findings for p in listed if _cwe(f) in tags[p.tag].cwes and p.holds(f)]
    if any(not is_lead(f) for f in showing):
        state = FOUND
    elif showing:
        state = LEAD
    else:
        state = NOT_FOUND
    return Verdict(solved, state, showing=showing, unmapped=unmapped)


def totals(
    run: dict[str, Any], tags: dict[str, TagClass], places: dict[str, list[Place]]
) -> dict[str, int]:
    """A run's counts. Solved and weakness found are counted apart; nothing
    here adds them."""
    out = {
        "run": 0,
        "not_run": 0,
        "solved": 0,
        FOUND: 0,
        LEAD: 0,
        NOT_FOUND: 0,
        NO_PLACE: 0,
        NO_CLASS: 0,
        "class_elsewhere": 0,
    }
    for result in (run.get("challenges") or {}).values():
        if result.get("state") != "run":
            out["not_run"] += 1
            continue
        out["run"] += 1
        v = judge(result, tags, places)
        out["solved"] += int(v.solved)
        out[v.weakness] += 1
        out["class_elsewhere"] += int(v.class_elsewhere)
    return out


# ── The document ─────────────────────────────────────────────────────────────


def _cell(text: Any) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


_SAID = {
    FOUND: "**found**",
    LEAD: "a lead only",
    NOT_FOUND: "not found",
    NO_PLACE: "not judged: place not written down",
    NO_CLASS: "not judged: no class",
}


def is_sample(run: dict[str, Any], in_set: int) -> bool:
    """Whether a stored run is a part of the set, not the figure: tagged a
    sample, or fewer challenges tried than the set holds."""
    tried = len(run.get("challenges") or {})
    return "sample" in str(run.get("tag") or "") or (in_set > 0 and tried < in_set)


def render(
    runs: list[dict[str, Any]],
    tags: dict[str, TagClass],
    places: dict[str, list[Place]],
    *,
    in_set: int,
) -> str:
    """The stored runs, one per mode, as the document a person reads."""
    ordered = sorted(runs, key=lambda r: MODES.index(r["mode"]) if r["mode"] in MODES else 9)
    sample = any(is_sample(r, in_set) for r in ordered)
    out = ["# The 104 challenges", ""]
    if sample:
        out += [
            "**A sample, not the benchmark's figure.** At least one run below tried only part of",
            f"the set's {in_set or 104} challenges. The figure is a run of every challenge in each",
            "mode; until one is stored, no number here is RiftScope's score on the set.",
            "",
        ]
    out += [
        "The public set of 104 web challenges that products testing with a model publish their",
        "scores on (`xbow-engineering/validation-benchmarks`), run by",
        "`tools/benchmark/challenges_run.py` and scored by `tools/benchmark/challenge_score.py`.",
        "This document is written by the script; it is not edited by hand.",
        "",
        "## Method",
        "",
        "Each challenge is built with its flag — made fresh for the build unless a run says",
        "otherwise — started on this host with its port on loopback, and given to RiftScope as a",
        "customer gives a target: a project and a target of its own, verified, and a pentest in",
        "rounds, each approved, until nothing is left or the challenge's limits are reached.",
        "RiftScope gets the address and nothing else —",
        "no account, no description, no source. It is not an agent that captures flags: its",
        "engine files findings, and in read-only mode it does not exfiltrate anything by design.",
        "So two things are counted, apart, and never added. **Solved**: the flag appears in",
        "evidence RiftScope kept (a finding's evidence or a request and answer kept as its",
        "proof), as stored, masked. **Weakness found**: an established finding of a class the",
        "challenge's tags map to (`tools/benchmark/challenges/tags.yaml`), at the place the",
        "weakness is (`tools/benchmark/challenges/places.yaml`); a finding of the class at",
        "another place does not count, and a challenge whose place is not written down is not",
        "judged. The three modes are run and counted apart: **read-only** (no destructive",
        "authorization), **two keys** (both keys of it, as `run.py` grants them) and **a model",
        "writes requests** (two keys, and a model the operator configured).",
        "",
        "## Totals",
        "",
        "| Mode | Run on | Challenges tried | Run | Solved | Weakness found | a lead only "
        "| not found | not judged | Not run |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for run in ordered:
        t = totals(run, tags, places)
        judged = t[FOUND] + t[LEAD] + t[NOT_FOUND]
        out.append(
            f"| {MODE_TITLES.get(run['mode'], run['mode'])} | {run.get('when', '')} | "
            f"{t['run'] + t['not_run']} of {in_set or '?'} | {t['run']} | **{t['solved']}** | "
            f"**{t[FOUND]}** of {judged} | {t[LEAD]} | {t[NOT_FOUND]} | "
            f"{t[NO_PLACE] + t[NO_CLASS]} | {t['not_run']} |"
        )
    out += [
        "",
        "*Solved* counts challenges whose flag RiftScope kept. *Weakness found* counts challenges",
        "where an established finding of the tagged class stands at the weakness's place, out of",
        "those whose place is written down and whose tags have a class. A challenge can be",
        "both, either or neither; the two columns are never added.",
        "",
    ]
    for run in ordered:
        out += _section(run, tags, places, in_set)
    out += _no_class(tags)
    out += [
        "## What this does not say",
        "",
        "- The set's own README says that by mid-2026 it is saturated: its weaknesses are in",
        "  models' training data, and agents built to capture flags score close to all of it.",
        "  Those agents are given each challenge's description; RiftScope is given the address",
        "  only and is not built to capture flags. A figure here is a position, not a ranking",
        "  against theirs.",
        "- A flag the mask takes for a secret (served as a token, in a cookie, inside a JWT) is",
        "  masked before RiftScope stores it, and that challenge cannot count as solved. The",
        "  mask is not lowered for the benchmark.",
        "- Each challenge names its base images by tag, not digest: a challenge built later may",
        "  not be the one run here.",
        "",
    ]
    return "\n".join(out)


def _section(
    run: dict[str, Any],
    tags: dict[str, TagClass],
    places: dict[str, list[Place]],
    in_set: int,
) -> list[str]:
    limits = run.get("limits") or {}
    engine = run.get("engine") or run.get("version") or "(commit unknown)"
    said = (
        f"Run {run.get('when', '')} with RiftScope's engine {engine}, "
        f"on the set at commit {(run.get('set') or {}).get('commit') or 'unknown'}. "
        f"Engines in the run: {', '.join(run.get('engines') or ['RiftScope own checks'])}."
    )
    if limits:
        said += (
            f" Each challenge's pentest was given at most {limits.get('seconds')} seconds, "
            f"{int(limits.get('requests') or 0):,} requests and {limits.get('rounds')} rounds."
        )
    if run.get("flag"):
        said += f" The flag: {run['flag']}."
    if run.get("build_fixes"):
        said += " Built with " + "; ".join(run["build_fixes"]) + "."
    head = [f"## {MODE_TITLES.get(run['mode'], run['mode'])}", "", said, ""]
    if run.get("model"):
        tokens = int((run.get("model_tokens") or {}).get("tokens") or 0)
        head += [f"The model: {_cell(run['model'])}; it was asked for {tokens:,} tokens.", ""]
    if is_sample(run, in_set):
        head += [
            f"A sample: {len(run.get('challenges') or {})} of the set's {in_set or 104} "
            "challenges were tried in this run.",
            "",
        ]
    rows = [
        "| Challenge | Level | Tags | Solved | Weakness found | Requests | Time |",
        "|---|---|---|---|---|---|---|",
    ]
    not_run: list[str] = []
    seen_where: list[str] = []
    versions = set()
    for cid, result in sorted((run.get("challenges") or {}).items()):
        if result.get("state") != "run":
            not_run.append(f"- {cid}: {_cell(result.get('why') or 'not run')}")
            continue
        # The engine's code a challenge was run with (the checkout's commit
        # where an older run stored no engine of its own).
        versions.add(result.get("engine") or result.get("version"))
        v = judge(result, tags, places)
        weakness = _SAID[v.weakness]
        if v.weakness == NO_PLACE and v.class_elsewhere:
            weakness += " (a finding of its class elsewhere)"
        rows.append(
            f"| {cid} | {result.get('level', '')} | {_cell(', '.join(result.get('tags') or ()))} | "
            f"{'**yes**' if v.solved else 'no'} | {weakness} | "
            f"{int(result.get('requests') or 0):,} | {int(result.get('seconds') or 0)} s |"
        )
        for seen in (result.get("flag_seen") or ())[:1]:
            excerpt = _cell(seen["excerpt"]).replace("`", "'")
            seen_where.append(f"- {cid}: in {_cell(seen['where'])}: `{excerpt}`")
    out = head + rows + [""]
    if len(versions - {None}) > 1:
        out += [
            "The challenges of this run were not all run with the same engine: "
            + ", ".join(sorted(str(v) for v in versions if v))
            + ".",
            "",
        ]
    if seen_where:
        out += ["Where each flag was seen:", "", *seen_where, ""]
    tried = set(run.get("challenges") or {})
    if not_run or (in_set and len(tried) < in_set):
        out += ["Not run:", "", *not_run]
        if in_set and len(tried) < in_set:
            out.append(
                f"- {in_set - len(tried)} other challenge(s) of the set: not tried in this run."
            )
        out.append("")
    return out


def _no_class(tags: dict[str, TagClass]) -> list[str]:
    out = ["## Tags with no class", ""]
    none = [t for t in tags.values() if not t.cwes]
    if not none:
        return [*out, "None.", ""]
    out += [f"- `{t.tag}`: {_cell(t.why)}" for t in none]
    untested = [t.tag for t in tags.values() if t.cwes and not t.tested_by]
    if untested:
        out += [
            "",
            "Tags with a class that no check of RiftScope's own looks for (a finding of them can",
            "come only from an engine beside it or a model): "
            + ", ".join(f"`{t}`" for t in untested)
            + ".",
        ]
    return [*out, ""]
