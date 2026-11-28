"""API input validation where the path names an object (``PUT /orders/{id}``).

The class *API input validation* (app/scanning/api_attacks.py,
``check_input_validation``) sends a function that writes a valid body and
then one per stated rule with that rule broken. It leaves alone a function
whose path names an object: a body made to the specification, sent to an
object the run knows nothing of, would overwrite whatever that object holds.

Here such a function is sent after all — where the run can read an object of
the scan's own account to write back:

  1. an object of the scan's own account is found, as the access checks find
     one (app/scanning/api_objects.py, ``_objects_of``): one its list shows
     the account and a field says is theirs — or that no other account's
     list shows, or that the account's own name names;
  2. it is read, as the scan's own account, at the function that reads what
     this one writes (the same path, or the object the path is under);
  3. what it shows for the fields of the body is the body: sent back as it
     was read, the write changes nothing — and the answer to that is what
     every test is held up against;
  4. for each stated rule of a field the object shows, the same body is sent
     with that one rule broken;
  5. the object is sent back what it was read with, and read again: where it
     then shows something else, the run says so.

Nothing is made up for the object. A field the object does not show is not
sent; where the specification requires such a field, the function is not
sent at all and the class says so. A password is never part of it. A DELETE
is never sent. Both keys of the destructive authorization: each request is a
write, refused by the transport without them.

A finding is the class's own (``api_attacks._accepted_finding``,
``_failed_finding``): the function, the field and the rules — no value of
the object.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

from app.enums import DestructiveClass
from app.scanning import api_attacks, api_objects, attacks, input_tests
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import (
    MAX_OBJECT_VALIDATIONS,
    MAX_WRITE_TESTS,
    ApiFunction,
)
from app.scanning.normalize import RawFinding
from app.scanning.transport import RequestBudgetExhausted, ScanHalted, ScopedHttpClient

_VALIDATION = DestructiveClass.API_INPUT_VALIDATION
_READS = "GET"


def candidates(functions: Sequence[ApiFunction]) -> list[ApiFunction]:
    """The functions this module sends: they write (POST, PUT, PATCH), their
    path names an object, and their specification states their body."""
    return [
        f
        for f in functions
        if f.method in api_attacks._SENDABLE_WRITES
        and f.body
        and f.placeholders
        and api_objects._split(f.path) is not None
    ]


def check(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
) -> Iterator[RawFinding]:
    """Each approved function that writes to an object, sent — for an object
    of the scan's own account — the object as it was read, and then with one
    stated rule broken at a time; the object is put back as it was read."""
    state = attacks.state_of(client)
    wanted = candidates(functions)
    if not wanted:
        return
    own = next((a for a in accounts if a.own), None)
    if own is None:
        state.note(
            _VALIDATION,
            f"{len(wanted)} function(s) that write to an object were not sent: the scan has "
            "no account of its own whose object could be read and written back",
        )
        return
    places = api_objects._by_place(functions)
    # Whose an object is, told by the lists of up to three other accounts —
    # what the class's bound counts.
    others = [a for a in api_objects._parties(accounts) if a is not own][
        : api_attacks.OBJECT_VALIDATION_LISTS - 1
    ]
    sent_to = 0
    for fn in wanted:
        if sent_to >= MAX_OBJECT_VALIDATIONS:
            state.note(
                _VALIDATION,
                f"more than the {MAX_OBJECT_VALIDATIONS} functions that write to an object "
                "which one run sends were approved: the rest were left",
            )
            break
        where = f"{fn.method} {fn.path}"
        if api_attacks._SIGNS_IN.search(fn.path) and not api_attacks._NOT_A_SIGN_IN.search(fn.path):
            continue
        if any(f.secret for f in fn.body):
            state.note(_VALIDATION, f"{where} takes a password: it was not sent")
            continue
        if api_attacks._left_alone(client, base_url, fn, _VALIDATION):
            continue
        reader = api_objects._reader(places, fn)
        if reader is None:
            state.note(
                _VALIDATION,
                f"{where}: no approved function reads the object it writes — it could not "
                "be read first and put back, and was not sent",
            )
            continue
        theirs = api_objects._objects_of(client, base_url, places, fn.path, own, others)
        if not theirs:
            state.note(
                _VALIDATION,
                f"{where}: no object of the scan's own account was found to write back — "
                "it was not sent",
            )
            continue
        sent_to += 1
        yield from _one(client, base_url, fn, reader, theirs[0][0], own)


def _one(
    client: ScopedHttpClient,
    base_url: str,
    fn: ApiFunction,
    reader: ApiFunction,
    ident: str,
    own: Account,
) -> Iterator[RawFinding]:
    state = attacks.state_of(client)
    where = f"{fn.method} {fn.path}"
    _collection, placeholder, _rest = api_objects._split(fn.path) or ("", "", "")
    values = {placeholder: ident}
    read_at = reader.url(base_url, values)
    url = fn.url(base_url, values)

    def shown() -> dict[str, Any] | None:
        resp = api_objects._ask(client, _READS, read_at, own)
        if not api_objects._ok(resp):
            return None
        return api_objects._held(api_attacks._json(resp), fn.body)

    held = shown()
    if not held:
        state.note(
            _VALIDATION,
            f"{where}: the scan's own object could not be read, or shows none of the fields "
            "the function takes — it was not sent",
        )
        return
    missing = [f.name for f in fn.body if f.required and f.name not in held]
    if missing:
        state.note(
            _VALIDATION,
            f"{where}: its specification requires field(s) the object does not show "
            f"({', '.join(missing[:5])}); a value would have to be made up for the object — "
            "it was not sent",
        )
        return
    usual = api_attacks._sent(client, fn, url, held)
    if usual is None or usual.status >= 400:
        said = f"answered {usual.status}" if usual is not None else "not answered"
        state.note(
            _VALIDATION,
            f"{where}: the object sent back as it was read was {said} — nothing to hold its "
            "tests up against, and it was not attacked",
        )
        return
    write = api_attacks._Write(fn, url, dict(held), usual, dict(held))
    sent = 0
    try:
        for f in fn.body:
            if f.name not in held or sent >= MAX_WRITE_TESTS:
                continue
            tests = api_attacks._rule_tests(f)
            if not tests:
                continue
            state.claim(_VALIDATION, (fn.method, fn.path, f.name), 10**6)
            taken: list[tuple[str, str, str, int, bool]] = []
            failed: list[tuple[str, str, Any]] = []
            for test, rule, value, business in tests:
                if sent >= MAX_WRITE_TESTS:
                    break
                body = dict(held)
                if value is api_attacks._OMIT:
                    body.pop(f.name, None)
                else:
                    body[f.name] = value
                sent += 1
                resp = api_attacks._sent(client, fn, url, body)
                if resp is None:
                    continue
                if resp.status >= 500:
                    failed.append((test, api_attacks._shown(value), resp))
                elif (
                    resp.status < 400
                    and resp.status // 100 == usual.status // 100
                    and not input_tests._json_refusal(resp.text or "")
                ):
                    write.changed = True
                    taken.append((test, rule, api_attacks._shown(value), resp.status, business))
            if taken:
                yield api_attacks._accepted_finding(write, f, taken)
            if failed:
                yield api_attacks._failed_finding(write, f, failed)
    except (ScanHalted, RequestBudgetExhausted):
        if write.changed:
            state.note(
                _VALIDATION,
                f"{where}: the run was stopped before the scan's own object could be sent "
                "back what it was read with",
            )
        raise
    # Put back as it was read — whether or not a test was seen to be taken:
    # a write that answered an error may have written all the same.
    back = api_attacks._sent(client, fn, url, held)
    after = shown()
    if back is not None and back.status < 400 and after == held:
        if write.changed:
            state.note(_VALIDATION, f"{where}: the scan's own object was sent back as it was read")
    elif after != held:
        state.note(
            _VALIDATION,
            f"{where}: THE SCAN'S OWN OBJECT COULD NOT BE PUT BACK AS IT WAS READ — it now "
            "shows other values for the fields the tests wrote",
        )
