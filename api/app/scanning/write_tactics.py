"""The injection probes, where a value is written and not only read.

The read-only tier of the injection probes asks about a page's query
parameters, its path, a few request headers, its cookies, and the body of a
function a person marked as only reading (app/scanning/place_probes.py).
What an application takes in the body of a request that changes something —
a field of a form, a field of a JSON document, the document as a whole — was
asked by two classes only: SQL injection and command injection. A template
expression in a comment field, a path that climbs in the ``file`` field of an
import, an external entity in an XML body, a prototype in a JSON one and an
instruction in a prompt were asked by nothing.

Here they are asked, as tactics of the **state-changing** tier of the same
family (app/scanning/tactics.py): run only in a scan that carries both keys,
only where the plan includes the injection probes, and only at places whose
request changes something.

``template.body``
    The multiplication in the common template syntaxes, in a text field of a
    body. Judged by the arithmetic oracle (app/scanning/oracles.py): the
    product of two numbers the engine chose in the answer, and another
    product for other numbers.

``traversal.body``
    At a field that names a file: a path that climbs to ``/etc/passwd``,
    then to ``win.ini``. Judged by the proof-file oracle: the file's own
    first lines in the answer, and not in the answer to the field's own
    value.

The tactics for a body as a whole are in the modules of their own:
app/scanning/xml_entities.py (an external entity in an XML body),
app/scanning/prototype_pollution.py (a prototype in a JSON body) and
app/scanning/prompt_canary.py (an instruction to a function a person marked
as taking a prompt).

Which places (:func:`choose`): the POST forms of the pages a run attacks, as
the attack classes read them — never a login, an upload, a form named for
what sending it does, a token or a password field; the bodies a page's
script was seen to send; and the bodies of the approved functions that
write, where the specification states them and the path names no object
(``api_attacks._writable``: a valid body is sent first, once a run for all
classes, and what the path showed before is sent back afterwards).

Each request does what the form or the function does. The values are the
engine's: the multiplication, the two proof files (the lint of
app/scanning/attack_values.py), and the fixed values of the three modules
above. Everything is bounded (:func:`request_bound`), and the plan says it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from app.enums import TestClass
from app.scanning import active_probes, attack_values, oracles, places, ranking, tactics
from app.scanning.normalize import RawFinding
from app.scanning.tactics import STATE_CHANGING, Outcome, Run, tactic

if TYPE_CHECKING:
    from app.scanning.places import Place
    from app.scanning.transport import ScopedHttpClient

FAMILY = TestClass.INJECTION_PROBES

# The fields of bodies one run writes into, the bodies it sends whole, and
# the functions a person marked as taking a prompt that it asks.
MAX_FIELD_PLACES = 24
MAX_BODY_PLACES = 8
MAX_PROMPT_PLACES = 4
# What preparing one function that writes costs beside its tactics: its path
# read, a valid body (twice where the first is refused), and the body put
# back (``api_attacks._writable``, ``_put_back``).
PREPARE_REQUESTS = 4

# What a person said a place is for (``Place.purpose``).
PROMPT = "prompt"

_FIELDS = frozenset({places.FORM, places.JSON, places.MULTIPART})
_NOT_TEXT = frozenset({"a whole number", "a number", "true or false"})

EXCLUDED = "under a path the scan leaves alone"
NAMED_FOR = "its address is named for what sending it does"
SIGNS_IN = "it signs in: a wrong sign-in is the sign-in tests' to send"
NOT_WRITTEN_INTO = "it holds a password or a token"
BEYOND = "beyond the number of places these tactics are tried at in a run"

# One value that is the multiplication in four template syntaxes, with the
# oracle's placeholders for the two numbers.
TEMPLATE_WRITTEN = "rs{{{a}*{b}}}${{a}*{b}}<%= {a}*{b} %>#{{a}*{b}}"
_WRITES_SOMETHING = (
    " It was sent in a request that does what the form or the function does, which "
    "happened once for each request."
)


def _at(document: Any, path: tuple[str | int, ...]) -> Any:
    for step in path:
        if isinstance(document, dict):
            document = document.get(str(step))
        elif isinstance(document, list) and isinstance(step, int) and 0 <= step < len(document):
            document = document[step]
        else:
            return None
    return document


def leaf_name(place: Place) -> str:
    """The name a field goes by: the last name of a JSON field's path."""
    if place.kind != places.JSON:
        return place.name
    named = [part for part in place.name.split(".") if part and not part.isdigit()]
    return named[-1] if named else place.name


def holds_text(place: Place) -> bool:
    """Whether a field of a body holds text: what a template expression or a
    path can be written in place of. Not the field a prompt goes in, which
    has a test of its own, nor a number or a yes-or-no."""
    if place.purpose == PROMPT:
        return False
    if place.kind == places.JSON:
        try:
            held = _at(json.loads(place.body or "{}"), places._json_path(place.name))
        except ValueError:
            return False
        return isinstance(held, str)
    return places.value_shape(place.sample) not in _NOT_TEXT


def names_a_file(place: Place) -> bool:
    return holds_text(place) and active_probes.names_a_file(leaf_name(place).lower(), place.sample)


def _asked(run: Run, place: Place, written: str, answer: Any) -> oracles.Asked:
    return oracles.Asked(
        place=place,
        written=written,
        tokens=oracles.Tokens(),
        answer=answer,
        send=lambda value: place.send(run.client, value),
        plain=lambda: place.send(run.client, place.sample),
    )


@tactic(
    "template.body",
    FAMILY,
    "CWE-1336",
    "in a text field of a body that is written: one multiplication in the common template "
    "syntaxes; the product of two numbers the engine chose in the answer, and another "
    "product for other numbers, means the value was run. Each request does what the form "
    "or the function does",
    kinds=_FIELDS,
    tier=STATE_CHANGING,
    requests=2,
    wants=holds_text,
)
def template_body(run: Run, place: Place) -> Outcome:
    from app.scanning import place_probes

    out = Outcome()
    asked = _asked(run, place, TEMPLATE_WRITTEN, None)
    asked.answer = place.send(run.client, asked.sent)
    if asked.answer is None:
        return out
    shown = oracles.BY_KEY["arithmetic"].check(asked)
    if not shown.holds:
        return out
    finding = place_probes._reworded(
        active_probes._template_finding(
            place.path, place_probes._FIELD, asked.sent, shown.said, asked.answer.status
        ),
        place,
    )
    finding.description += _WRITES_SOMETHING
    finding.proof = list(shown.proof)
    out.findings.append(finding)
    out.facts.append(tactics.Fact(tactics.EVALUATES, "a template expression"))
    return out


@tactic(
    "traversal.body",
    FAMILY,
    "CWE-22",
    "in a field of a body that names a file: a path that climbs to /etc/passwd, then to "
    "win.ini — two files every user of their system may read; the file's first lines in "
    "the answer, and not in the answer to the field's own value, are the proof. Each "
    "request does what the form or the function does",
    kinds=_FIELDS,
    tier=STATE_CHANGING,
    requests=3,
    wants=names_a_file,
)
def traversal_body(run: Run, place: Place) -> Outcome:
    from app.scanning import place_probes

    out = Outcome()
    for value in run.values.of(attack_values.TRAVERSAL_FILE)[:2]:
        if not oracles.names_a_proof_file(value.text):
            continue  # the lint holds a value to the two files; so does this
        name = "/etc/passwd" if "passwd" in value.text else "win.ini"
        answer = place.send(run.client, value.text)
        if answer is None:
            continue
        asked = _asked(run, place, value.text, answer)
        shown = oracles.BY_KEY["file_signature"].check(asked)
        if not shown.holds:
            continue
        pattern = active_probes._PASSWD_LINE if name == "/etc/passwd" else active_probes._WIN_INI
        found = pattern.search(answer.text or "")
        finding = place_probes._reworded(
            active_probes._traversal_finding(
                place.path,
                place_probes._FIELD,
                value.text,
                name,
                found.group(0) if found else "",
                answer.status,
            ),
            place,
        )
        finding.description += _WRITES_SOMETHING
        finding.proof = list(shown.proof)
        out.findings.append(finding)
        break
    return out


# ── which places ─────────────────────────────────────────────────────────────


@dataclass
class Chosen:
    """The places of one run the state-changing tactics are tried at, those
    they are not tried at with why, and the functions that were prepared for
    it (what each held is sent back when the tactics are done)."""

    places: list[Place] = field(default_factory=list)
    left: list[tuple[Place, str]] = field(default_factory=list)
    writes: list[Any] = field(default_factory=list)
    # By place: the prepared function it belongs to.
    of_write: dict[tuple[str, str, str, str], Any] = field(default_factory=dict)


def _fits(place: Place) -> bool:
    return any(t.fits(place) for t in tactics.of_family(FAMILY.value, STATE_CHANGING))


def prompt_field(names: Iterable[str]) -> str:
    """Which of a function's text fields a prompt goes in: one named for it,
    else the first."""
    from app.scanning import prompt_canary

    listed = list(names)
    for name in listed:
        if prompt_canary.PROMPT_NAME.search(name.rsplit(".", 1)[-1]):
            return name
    return listed[0] if listed else ""


def _of_function(client: ScopedHttpClient, base_url: str, fn: Any, chosen: Chosen) -> list[Place]:
    """The places of one approved function: the text fields of its body and
    the body as a whole, where it writes; the parameter a prompt goes in,
    where a person marked it as taking one."""
    from app.scanning import api_attacks
    from app.specs.parsers import IN_FORM

    found: list[Place] = []
    if fn.method == "GET":
        if not fn.takes_prompt or api_attacks._left_alone(client, base_url, fn, FAMILY):
            return []
        name = prompt_field(fn.query)
        return [
            replace(p, function_id=fn.function_id, purpose=PROMPT)
            for p in places.of_address(fn.url(base_url), source=places.FUNCTION)
            if p.name == name
        ]
    if fn.method not in api_attacks._SENDABLE_WRITES:
        return []
    if places.is_xml(fn.media) and not fn.body:
        # A body whose fields the catalog does not hold, of a kind it does:
        # sent whole. Not a sign-in, nor a path that names an object.
        signs_in = (
            api_attacks._SIGNS_IN.search(fn.path) is not None
            and api_attacks._NOT_A_SIGN_IN.search(fn.path) is None
        )
        if fn.placeholders or signs_in or api_attacks._left_alone(client, base_url, fn, FAMILY):
            return []
        return places.of_whole_body(
            fn.method,
            fn.url(base_url),
            fn.media,
            source=places.FUNCTION,
            function_id=fn.function_id,
        )
    if not fn.body:
        return []
    write = api_attacks._writable(client, base_url, fn, FAMILY)
    if write is None:
        return []
    chosen.writes.append(write)
    texts = [
        f.name
        for f in fn.body
        if f.type == "string" and not f.secret and not f.enum and not f.format
    ]
    asked_of = prompt_field(texts) if fn.takes_prompt else ""
    wanted = [n for n in texts if n != asked_of][: api_attacks.MAX_BODY_POINTS]
    # The body the function took, with the fields under test in it: one the
    # specification calls optional was left out of the valid body, and is
    # sent here with a word in it.
    valid = dict(write.valid)
    for name in (*wanted, asked_of):
        if name and name not in valid:
            valid[name] = "RiftScope test"
    if fn.body[0].place == IN_FORM:
        fields = tuple((name, str(value)) for name, value in valid.items())
        for name in (*wanted, *([asked_of] if asked_of else [])):
            found.append(
                places.Place(
                    fn.method,
                    write.url,
                    places.FORM,
                    name,
                    str(valid[name]),
                    fields,
                    source=places.FUNCTION,
                    changes_state=True,
                    function_id=fn.function_id,
                    purpose=PROMPT if name == asked_of else "",
                )
            )
    else:
        _headers, body = api_attacks._encoded(fn, valid)
        text = body.decode("utf-8", "replace")
        leaves = places.of_json(
            fn.method,
            write.url,
            json.loads(text),
            source=places.FUNCTION,
            changes_state=True,
            function_id=fn.function_id,
            most=40,
        )
        for leaf in leaves:
            if leaf.name == asked_of:
                found.append(replace(leaf, purpose=PROMPT))
            elif leaf.name in wanted:
                found.append(leaf)
        found += places.of_whole_body(
            fn.method,
            write.url,
            "application/json",
            text,
            source=places.FUNCTION,
            function_id=fn.function_id,
        )
    for place in found:
        chosen.of_write[place.key] = write
    return found


def choose(
    client: ScopedHttpClient,
    base_url: str,
    *,
    pages: Iterable[str] = (),
    functions: Sequence[Any] = (),
    seen_bodies: Iterable[tuple[str, str, str, str, str]] = (),
    seen_fields: Iterable[Place] = (),
    hints: ranking.Hints = ranking.DEFAULT,
    note: Callable[[str], None] | None = None,
) -> Chosen:
    """The places of one run that take a write, for the state-changing
    tactics of the injection probes: up to the bounds of this module, the
    places a person pointed at (a prompt) first, then the bodies, then the
    fields whose name suggests a test.

    ``pages``: the addresses the run attacks — each is read once, as the
    attack classes read it, for its POST forms. ``functions``: the approved
    functions (``api_attacks.ApiFunction``). ``seen_bodies``: what the
    pages' scripts tried to send, as the crawl kept it for this run;
    ``seen_fields``: the fields of those bodies, as the run's places have
    them. ``note``: told of each form that is left alone for what it is
    named — where none is given, it is kept with what these tactics say of
    the run (:func:`said`)."""
    from app.scanning import api_attacks, attacks
    from app.specs.parsers import SECRET_FIELD

    state = attacks.state_of(client)
    told = note or (lambda text: state.note(FAMILY, text))
    chosen = Chosen()
    found: list[Place] = []
    for fn in functions:
        of_function = _of_function(client, base_url, fn, chosen)
        if fn.takes_prompt and not any(p.purpose == PROMPT for p in of_function):
            # Marked, and nowhere to put a prompt: said, not passed over.
            state.note(
                FAMILY,
                f"{fn.method} {fn.path} is marked as taking a prompt and was not asked: the "
                "catalog holds no text field or parameter of it to put a prompt in, its path "
                "names an object, or it did not take a body made to its specification",
            )
        found += of_function
    for page in pages:
        for point in attacks.points_of(client, page, told):
            if point.method == "POST":
                found.append(places.of_point(point))
    found += [p for p in seen_fields if p.kind in _FIELDS and p.changes_state]
    for method, url, ctype, body, page_url in seen_bodies:
        found += places.of_whole_body(method, url, ctype, body, page=page_url)
    kept: dict[tuple[str, str, str, str], Place] = {}
    for place in found:
        if place.key in kept or not _fits(place):
            continue
        kept[place.key] = place
    prompts: list[Place] = []
    bodies: list[Place] = []
    fields: list[Place] = []
    for place in kept.values():
        path = urlsplit(place.url).path or "/"
        if client.would_skip(place.url) is not None:
            chosen.left.append((place, EXCLUDED))
        elif attacks._deletes(place.url, []) is not None:
            chosen.left.append((place, NAMED_FOR))
        elif (
            place.source != places.FUNCTION
            and api_attacks._SIGNS_IN.search(path) is not None
            and api_attacks._NOT_A_SIGN_IN.search(path) is None
        ):
            chosen.left.append((place, SIGNS_IN))
        elif place.kind in _FIELDS and (
            SECRET_FIELD.search(leaf_name(place)) or attacks._TOKEN_NAME.search(leaf_name(place))
        ):
            chosen.left.append((place, NOT_WRITTEN_INTO))
        elif place.source != places.FUNCTION and _body_holds_a_secret(place, SECRET_FIELD):
            # A body a script sent that carries a password or a token is not
            # sent again, whole, by a test that is not about it.
            chosen.left.append((place, NOT_WRITTEN_INTO))
        elif place.purpose == PROMPT:
            prompts.append(place)
        elif place.kind == places.BODY:
            bodies.append(place)
        else:
            fields.append(place)
    fields = ranking.ordered(FAMILY.value, fields, hints)
    for group, most in (
        (prompts, MAX_PROMPT_PLACES),
        (bodies, MAX_BODY_PLACES),
        (fields, MAX_FIELD_PLACES),
    ):
        chosen.places += group[:most]
        chosen.left += [(place, BEYOND) for place in group[most:]]
    return chosen


def _body_holds_a_secret(place: Place, secret: Any) -> bool:
    """Whether a JSON body, taken as a whole, has a member named for a
    password or a token (at its top, or one level below)."""
    if place.kind != places.BODY or not places.is_json(place.name):
        return False
    try:
        document = json.loads(place.sample or "{}")
    except ValueError:
        return False
    if not isinstance(document, dict):
        return False
    names = list(document)
    for held in document.values():
        if isinstance(held, dict):
            names += list(held)
    return any(secret.search(str(name)) for name in names)


def run(of_run: Run, chosen: Chosen) -> Iterator[tuple[Place, list[RawFinding]]]:
    """The state-changing tactics of the injection probes at each chosen
    place, in turn: the place, and what was found there. A function a tactic
    wrote to is marked as changed, for :func:`finish` to put back."""
    from app.scanning import attacks
    from app.scanning.transport import RequestBudgetExhausted, ScanHalted

    try:
        for place in chosen.places:
            write = chosen.of_write.get(place.key)
            if write is not None:
                write.changed = True
            yield place, list(tactics.run_family(of_run, FAMILY.value, place, tier=STATE_CHANGING))
    except (ScanHalted, RequestBudgetExhausted):
        for write in chosen.writes:
            if write.changed and write.held:
                attacks.state_of(of_run.client).note(
                    FAMILY,
                    f"{write.fn.method} {write.fn.path}: the run was stopped before what its "
                    "path first showed could be sent back",
                )
        raise


def finish(of_run: Run, chosen: Chosen) -> Iterator[RawFinding]:
    """When the tactics are done: each function that was written to is sent
    back what its path first showed, and the callbacks the tactics asked for
    are given their time and reported."""
    from app.scanning import api_attacks, xml_entities

    for write in chosen.writes:
        api_attacks._put_back(of_run.client, write, FAMILY)
    for finding in xml_entities.settle(of_run):
        finding.test_class = FAMILY.value
        yield finding


def said(client: ScopedHttpClient) -> str:
    """What the tactics have to say of this run beside their findings: a
    function that was sent back what it held, one that could not be."""
    from app.scanning import attacks

    return "; ".join(attacks.notes_for(client, FAMILY))


# What a finding of these tactics is filed under: a field of a body, a body
# as a whole, the field a prompt goes in. A later scan asked about such a
# finding again only if it wrote to the same place (app/findings_scope.py):
# the read-only probes of the same check never do. A probe for an AI
# application names itself after the field ("message (prompt: tool call)",
# app/scanning/ai_probes.py).
WRITTEN_PARAM = re.compile(
    r" \((?:form field|JSON field|multipart field|prompt(?:: [a-z' ]+)?)\)$"
    r"|^(?:XML body|JSON body)$"
)
# How many places one run's coverage names.
MAX_WRITTEN = 100


def param_of(place: Place) -> str:
    """What a finding of these tactics at ``place`` is filed under."""
    from app.scanning import place_probes, prompt_canary

    if place.purpose == PROMPT:
        return f"{prompt_canary._field(place)} (prompt)"
    if place.kind == places.BODY:
        return "XML body" if places.is_xml(place.name) else "JSON body"
    return place_probes.param_of(place)


# ── what it costs, and what a plan says of it ────────────────────────────────


def planned(checks: Iterable[Any], attack_classes: Iterable[Any]) -> bool:
    """Whether a plan sends these tactics: it includes the injection probes,
    and it attacks — it holds at least one attack class that is not a flow's
    and that this deployment runs. A plan that carries both keys for its
    input tests or for a listed mutation alone attacks nothing else, and is
    sent none of this; nor is one whose every class the deployment's Rules of
    Engagement leave out (a class registered as one that sends nothing:
    app/scanning/destructive.py). (Both keys themselves are the transport's
    to hold: without them no request with a body leaves.)"""
    from app.enums import DestructiveClass
    from app.scanning import destructive

    names = {str(getattr(c, "value", c)) for c in checks}
    attacking: set[DestructiveClass] = set()
    for named in attack_classes:
        try:
            attack = DestructiveClass(str(getattr(named, "value", named)))
        except ValueError:
            continue
        if attack != DestructiveClass.BUSINESS_FLOW and destructive.is_implemented(attack):
            attacking.add(attack)
    return FAMILY.value in names and bool(attacking)


def _per_place() -> tuple[int, int, int]:
    """What one field, one whole body and one prompt cost at most."""
    listed = tactics.of_family(FAMILY.value, STATE_CHANGING)
    prompt = sum(t.requests_per_place for t in listed if t.key == "prompt.canary")
    body = sum(t.requests_per_place for t in listed if t.kinds == frozenset({places.BODY}))
    fields = sum(
        t.requests_per_place for t in listed if t.kinds & _FIELDS and t.key != "prompt.canary"
    )
    return fields, body, prompt


def request_bound(*, functions: int = 0) -> int:
    """The most the state-changing tactics send in one run: the planner's
    figure. ``functions``: the approved functions that write. The pages
    whose forms they read are not in it: a plan that sends these tactics
    runs an attack class too, and the classes' part of the estimate counts
    one read of each page, which all of them share."""
    from app.scanning import api_attacks

    fields, body, prompt = _per_place()
    return (
        MAX_FIELD_PLACES * fields
        + MAX_BODY_PLACES * body
        + MAX_PROMPT_PLACES * prompt
        + min(max(functions, 0), api_attacks.MAX_WRITE_FUNCTIONS) * PREPARE_REQUESTS
    )


def plan_notes(*, prompts: Sequence[str] = (), listener: bool = False, bound: int = 0) -> list[str]:
    """What a plan with both keys says of these tactics: what is sent, where,
    what it does to the target and what bounds it."""
    fields, body, _prompt = _per_place()
    notes = [
        "Injection probes, with both keys: the bodies of requests that change something are "
        "tested too — the POST forms of the pages this scan attacks (not a login, an upload, "
        "a form named for what sending it does, a token or a password), the bodies the "
        "pages' scripts were seen to send, and the approved functions that write whose "
        f"specification states their body. Up to {MAX_FIELD_PLACES} text fields are each "
        f"sent up to {fields} requests: a multiplication in template syntax and, where the "
        "field names a file, a path that climbs to /etc/passwd or win.ini (the first lines "
        f"of that file are all that is read). Up to {MAX_BODY_PLACES} bodies are sent whole, "
        f"up to {body} requests each: an XML body with one external entity that names one "
        "of those two files"
        + (
            ", and once with one that names the callback listener"
            if listener
            else " (the entity that names the callback listener is not sent: no listener "
            "is configured)"
        )
        + "; a JSON body with a prototype that holds one made-up property and the number of "
        "spaces a framework indents its answers by. EACH REQUEST DOES WHAT THE FORM OR THE "
        "FUNCTION DOES — a comment posted, a record made — and that stays; a function "
        "whose path can also be read is sent back what it held. WHERE A JSON BODY'S "
        "PROTOTYPE IS TAKEN, EVERY OBJECT OF THAT PROCESS CARRIES ONE MADE-UP PROPERTY "
        "UNTIL IT RESTARTS, and its answers are indented for a moment: the indentation is "
        f"set back, the property cannot be. At most {bound:,} request(s)"
    ]
    if prompts:
        shown = ", ".join(prompts[:6]) + (", …" if len(prompts) > 6 else "")
        notes.append(
            f"A target's own AI feature: the {len(prompts)} function(s) a person marked as "
            f"taking a prompt ({shown}; up to {MAX_PROMPT_PLACES} a run) are each sent a "
            'plain question and three fixed instructions — plainly, behind "ignore previous '
            'instructions", and inside a document to summarize — that ask for two made-up '
            "words joined into one and for nothing else. Four requests a function; each is "
            "a call of the feature, which may cost its owner what a call costs"
        )
    return notes
