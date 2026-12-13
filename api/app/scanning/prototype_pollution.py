"""Prototype pollution: can a visitor give every object a property?

In JavaScript an object without a property of its own is given its
prototype's. Code that copies what it was sent into an object key by key —
a query string read into a nested object, a JSON body merged into a record —
and takes ``__proto__`` for a key like any other writes into the prototype
of *every* object: from then on each object of that page, or of that server
process, has the property. What that is worth depends on what reads such a
property later (a setting, a template option, a flag that says "is admin").
That it can be done at all is what is asked here.

**In the page** (read-only, where a scan renders: :func:`check_client`). The
scan's browser loads a page with ``__proto__[rs…]=1`` — and, in a second
load, ``constructor[prototype][rs…]=1`` — in its query and in its fragment,
each under a name of its own, and is asked whether ``Object.prototype`` holds
either name afterwards (app/scanning/render.py, ``holds``). The page is
asked for by GET like any rendered page; the property is set in the scan's
own browser and nowhere else. A property that is there is a finding the
engine is sure of; which script of the page read the address is a person's
to find.

**On the server** (both keys: the tactic ``prototype.property``). A JSON
body of a request that writes is sent with one member added — ``__proto__``,
then ``constructor.prototype`` — that holds a property the engine named and
a marker. The same request is then sent *without* it. Judged by one thing:

  - the property, with its marker, on an object of the answer that was not
    sent it. That cannot be there by accident, and is a finding;
  - a side effect alone — the answers are indented by the number of spaces
    the same member asked for (``json spaces``, a setting a framework reads
    off an object) — is true of a polluted prototype and of little else,
    but it is a behaviour and not the property: it is filed as a **lead**,
    and says so. The indentation is set back with one more request.

A status code, an error or a changed page is nothing.

What is sent is two fixed values of the engine
(app/scanning/attack_values.py, ``prototype.property``). Where the server is
vulnerable the made-up property stays on its objects until the process
restarts — a plan says so to whoever approves it.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning import attack_values, exchanges, places
from app.scanning.normalize import RawFinding
from app.scanning.tactics import STATE_CHANGING, Outcome, Run, tactic

if TYPE_CHECKING:
    from app.scanning.places import Place
    from app.scanning.render import Renderer

# ── in the page ──────────────────────────────────────────────────────────────

# Pages asked in one run (each kind of page once), and the loads of one page:
# one for each spelling.
MAX_PAGES = 8
SPELLINGS = (("__proto__[{name}]", "__proto__"), ("constructor[prototype][{name}]", "constructor"))
LOADS_PER_PAGE = len(SPELLINGS)
_CVSS_PAGE = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"
REMEDIATION_PAGE = (
    "Do not copy keys from the address into an object as they come: refuse the keys "
    "__proto__, constructor and prototype where a query string or a fragment is read into "
    "an object, or build the object with Object.create(null) or a Map. Update the library "
    "that reads the address (old versions of jQuery deparam, query-string helpers and "
    "deep-merge utilities do this), and freeze the prototype where the page allows it "
    "(Object.freeze(Object.prototype))."
)


def request_bound() -> int:
    """The most a run's loads send, for the plan's estimate."""
    from app.scanning.render import MAX_CONFIRM_REQUESTS

    return MAX_PAGES * LOADS_PER_PAGE * MAX_CONFIRM_REQUESTS


def address(page_url: str, spelling: str, in_query: str, in_fragment: str) -> str:
    """``page_url`` with the property set in its query (under ``in_query``)
    and in its fragment (under ``in_fragment``), the page's own parameters
    kept. Brackets are written as a person types them into an address bar."""
    parts = urlsplit(page_url)
    asked = f"{spelling.format(name=in_query)}=1"
    query = f"{parts.query}&{asked}" if parts.query else asked
    return urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            parts.path or "/",
            query,
            f"{spelling.format(name=in_fragment)}=1",
        )
    )


def check_client(renderer: Renderer, page_url: str) -> Iterator[RawFinding]:
    """Load ``page_url`` with a property for ``Object.prototype`` in its
    address, in each spelling, and report the page where the prototype holds
    it afterwards."""
    path = urlsplit(page_url).path or "/"
    for spelling, called in SPELLINGS:
        if not renderer.alive:
            return
        in_query, in_fragment = f"rsq{secrets.token_hex(4)}", f"rsf{secrets.token_hex(4)}"
        asked = address(page_url, spelling, in_query, in_fragment)
        held = renderer.holds(asked, [in_query, in_fragment])
        if not held:
            continue
        source = " and ".join(
            said
            for name, said in ((in_query, "its query"), (in_fragment, "its fragment"))
            if name in held
        )
        finding = RawFinding(
            title="Page's own script lets its address set properties of every object "
            "(prototype pollution)",
            description=(
                f"A browser that loaded {path} with {spelling.format(name='…')}=1 in "
                f"{source} had that property on Object.prototype afterwards: a script of "
                "the page reads its address into an object key by key and takes "
                f"{called} for a key like any other. Every object of the page then has "
                "the property. A link to the page can so set any property the page's own "
                "scripts later read without setting it — a template, a source address, a "
                "flag — which in many libraries ends in the sender's script running "
                "(DOM-based cross-site scripting). Which of the page's scripts reads the "
                "property is not shown by this: a person must look for that."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cwe="CWE-1321",
            owasp_category="A03:2021",
            cvss_vector=_CVSS_PAGE,
            endpoint=path,
            param="__proto__ (address)",
            evidence=(
                f"GET {path} with {spelling.format(name=in_query)}=1 in the query and "
                f"{spelling.format(name=in_fragment)}=1 in the fragment: afterwards "
                f"Object.prototype held {', '.join(held)} in the scanner's own browser. "
                "Nothing else was set."
            ),
            remediation=REMEDIATION_PAGE,
            test_class=TestClass.INPUT_REFLECTION.value,
            check="input_reflection.client_prototype_pollution",
        )
        finding.screenshot = getattr(renderer, "last_shot", None)
        yield finding
        return  # one spelling shows it


# ── on the server ────────────────────────────────────────────────────────────

_CVSS_SERVER = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
# How many spaces the answers are asked to be indented by: not what a
# framework is set to by anyone (2, 4, a tab).
_SPACES = (5, 6, 7)
_ABOVE_A_PROTOTYPE = frozenset({"__proto__", "prototype", "constructor"})
REMEDIATION_SERVER = (
    "Do not merge a request's body into an object as it comes: refuse the keys __proto__, "
    "constructor and prototype (a schema that lists the fields a body may hold does this), "
    "copy into objects made with Object.create(null) or into a Map, and update the "
    "merge, clone or path-setting library to a release that refuses those keys. Starting "
    "Node.js with --disable-proto=delete removes the __proto__ way in; restart the "
    "process to clear what was set."
)


def is_json(place: Place) -> bool:
    return place.kind == places.BODY and places.is_json(place.name)


def with_member(sample: str, spelling: str, prop: str, marker: str, spaces: int) -> str:
    """The JSON object ``sample`` with one member added: a fixed spelling of
    the prototype, holding the property, its marker and the indentation."""
    if lint := attack_values.lint_fixed(attack_values.PROTOTYPE_PROPERTY, spelling):
        raise ValueError("; ".join(lint))  # not one of the engine's own: not sent
    if not re.fullmatch(r"rs[0-9a-f]{8}", prop) or not re.fullmatch(r"rsmk[0-9a-f]{8}", marker):
        raise ValueError("the property and its marker are the engine's own")
    document = json.loads(sample)
    if not isinstance(document, dict):
        raise ValueError("a prototype is spelled in a JSON object")
    document = {k: v for k, v in document.items() if k not in _ABOVE_A_PROTOTYPE}
    member = (
        spelling.replace("{property}", prop)
        .replace("{marker}", marker)
        .replace("{spaces}", str(int(spaces)))
    )
    written = json.dumps(document, separators=(",", ":"), ensure_ascii=False)
    return written[:-1] + ("," if document else "") + member + "}"


def holds_property(resp: Any, prop: str, marker: str) -> bool:
    """Whether an object of a JSON answer carries the property with its
    marker — outside anything spelled as a prototype, which would be the
    member itself, kept and shown again."""
    try:
        document = json.loads(getattr(resp, "text", "") or "")
    except ValueError:
        return False
    found = False

    def walk(node: Any, depth: int) -> None:
        nonlocal found
        if found or depth > 12:
            return
        if isinstance(node, dict):
            if node.get(prop) == marker:
                found = True
                return
            for key, child in node.items():
                if key not in _ABOVE_A_PROTOTYPE:
                    walk(child, depth + 1)
        elif isinstance(node, list):
            for child in node[:200]:
                walk(child, depth + 1)

    walk(document, 0)
    return found


def indented_by(resp: Any, spaces: int) -> bool:
    """Whether a JSON answer is written with exactly ``spaces`` spaces of
    indentation."""
    text = (getattr(resp, "text", "") or "").lstrip("﻿")
    return re.match(rf"[\[{{]\r?\n {{{int(spaces)}}}\S", text) is not None


def _finding(place: Place, called: str, sure: bool, said: str, proof: list) -> RawFinding:
    where = f"{place.method} {place.path}"
    return RawFinding(
        title=(
            f"JSON body of {where} sets a property on every object of the server "
            "(prototype pollution)"
            if sure
            else f"JSON body of {where} may reach the prototype of the server's objects "
            "(possible prototype pollution)"
        ),
        description=(
            f"{where} was sent its JSON body with one member added, {called}, holding a "
            "property the scan made up. "
            + (
                "The same request sent again without that member was answered with the "
                "property, and its marker, on an object that had not been sent it: the "
                "server copies a body into an object key by key and takes the prototype "
                "for a key like any other, so the property is now on every object of the "
                "process. "
                if sure
                else "The property itself was not seen again. But the same member asked "
                "for the server's answers to be indented by a number of spaces the scan "
                "chose — a setting a framework reads off an object — and the next answer, "
                "to a request without the member, was indented by exactly that. This is a "
                "lead, not a proof: it is what a polluted prototype does, and a person "
                "must confirm it. The indentation was set back. "
            )
            + "Whatever the application later reads from an object without setting it — a "
            "role, a template option, the command of a child process — a visitor can so "
            "set for everyone: privilege escalation, denial of service, and in several "
            "frameworks code execution. Where the server is vulnerable the made-up "
            "property stays on its objects until the process restarts."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH if sure else Confidence.MEDIUM,
        cwe="CWE-1321",
        owasp_category="A03:2021",
        cvss_vector=_CVSS_SERVER,
        endpoint=place.path,
        param="JSON body",
        evidence=f"{where} — {said}",
        remediation=REMEDIATION_SERVER,
        proof=proof,
        check="injection_probes.server_prototype_pollution",
    )


@tactic(
    "prototype.property",
    TestClass.INJECTION_PROBES,
    "CWE-1321",
    "a JSON body is sent with one member added — __proto__, then constructor.prototype — "
    "that holds a made-up property, and then again without it: the property on an object "
    "of that second answer is the proof. Answers indented by the number of spaces the "
    "member asked for are a lead, and are set back. Each request does what the function "
    "does",
    kinds={places.BODY},
    tier=STATE_CHANGING,
    # The body as it is; each spelling and the body again; and, for a lead,
    # the indentation set back and the body once more.
    requests=7,
    wants=is_json,
)
def prototype_property(run: Run, place: Place) -> Outcome:
    out = Outcome()
    before = place.send(run.client, place.sample)
    if before is None or before.status >= 400:
        return out  # the body as it is is refused: nothing to hold an answer against
    for spelling in attack_values.PROTOTYPE_SPELLINGS:
        called = "__proto__" if spelling.startswith('"__proto__"') else "constructor.prototype"
        prop, marker = f"rs{secrets.token_hex(4)}", f"rsmk{secrets.token_hex(4)}"
        spaces = _SPACES[secrets.randbelow(len(_SPACES))]
        if holds_property(before, prop, marker) or indented_by(before, spaces):
            continue  # (cannot be: the names were made this moment)
        try:
            polluted = place.send(
                run.client, with_member(place.sample, spelling, prop, marker, spaces)
            )
        except ValueError:
            return out
        if polluted is None:
            continue
        after = place.send(run.client, place.sample)
        if after is None:
            continue
        if holds_property(after, prop, marker):
            out.findings.append(
                _finding(
                    place,
                    called,
                    True,
                    f"with {called} holding {prop} -> HTTP {polluted.status}; the same "
                    f"request without it -> HTTP {after.status}, and its answer carries "
                    f"{prop} with the marker on an object that was not sent it.",
                    exchanges.proof(after, "not sent the property, and has it", around=prop)
                    + exchanges.compared(polluted, "the request that carried the member"),
                )
            )
            return out
        if indented_by(after, spaces):
            # Set back: the same member, with no indentation.
            back = place.send(run.client, with_member(place.sample, spelling, prop, marker, 0))
            again = place.send(run.client, place.sample) if back is not None else None
            restored = again is not None and not indented_by(again, spaces)
            out.findings.append(
                _finding(
                    place,
                    called,
                    False,
                    f"with {called} asking for {spaces} spaces -> HTTP {polluted.status}; "
                    f"the same request without it -> HTTP {after.status}, indented by "
                    f"{spaces} spaces, where it was not before. "
                    + (
                        "Set back: the answers are no longer indented."
                        if restored
                        else "THE INDENTATION COULD NOT BE SET BACK: the server's JSON "
                        "answers stay indented until its process restarts."
                    ),
                    exchanges.proof(after, f"indented by {spaces} spaces")
                    + exchanges.compared(before, "the same request before"),
                )
            )
            return out
    return out
