"""A property a registration does not offer: is an account given what it
asks for?

A function that registers an account takes a body its specification states:
a name, a password, an address. An application that copies the whole body
into the new account takes more than that — ``"admin": true``, ``"role":
"admin"`` — and whoever registers decides what they are (CWE-915, mass
assignment). The property test of app/scanning/api_properties.py asks this
of a write to an object that exists, and puts back what it changed. A
registration cannot be put back: an account that was made stays. That is why
this is a test of its own, bounded tightly, and said in the plan in capitals.

Part of the class *API access control* — both keys — and run only where the
scan is scoped to a function that registers and the target signs in with a
login the scan sends itself:

  1. An account is registered as the specification says, with a made-up name
     and a password nobody keeps. It is signed in once, and the page that
     says who is signed in (the login's logged-in check) is read: what an
     account shows of itself.
  2. Up to two properties the registration does not offer are tried, one
     account each: those the first account's own page shows that are about
     what an account may do — ``admin`` off, a ``role`` — and failing those
     ``admin`` and ``role``. Each is sent set (true; ``"admin"``) beside a
     valid body.
  3. An account that then shows the property as it was sent, where the first
     account shows it otherwise, was given it: a finding. One that is
     refused, or shows it as the first does, was not.

Between the first two steps, one registration is sent with a password of
seven characters (OWASP WSTG v4.2, WSTG-ATHN-07, "Testing for Weak Password
Policy", asks "What are the minimum and maximum password lengths that can be
set"; OWASP ASVS 5.0.0 V6.2.1 reads "Verify that user set passwords are at
least 8 characters in length although a minimum of 15 characters is strongly
recommended"). The password holds an upper-case letter, a lower-case one, a
digit and a symbol, so that only a rule of length refuses it, and it is made
up for the run and not kept, so that nobody can guess it. A registration
that takes it, and an account that then signs in with it, is a finding
(CWE-521); an account is made only then. Where the scan cannot sign the
account in (no login of its own, or the first account could not be signed
in either), a registration answered as the first one was is a finding a
person confirms; where the first account was signed in and this one is not,
or the answer differs, it is taken for a refusal. What else a password policy
decides — a common password (``Password1``), the account's own name, reuse,
ageing, the longest password taken — is not tried: a registration with a
password anyone can guess would leave an account anyone could take until a
person removed it, and reuse and ageing need the account's own password
changed. Those are a person's to test.

Four accounts at most are made, and none is removed: the run has no way to.
Each is named in what the class says of the run, and nothing is done with
their sessions beyond reading that one page. An account that was given what
it asked for, or a password too short, is named in the finding, in capitals,
for a person to remove.
"""

from __future__ import annotations

import json
import re
import secrets
import string
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import api_attacks, attacks, exchanges, input_tests
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import ApiFunction, BodyField
from app.scanning.auth import AuthError, AuthSession, AuthSpec
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

_ACCESS = DestructiveClass.API_ACCESS_CONTROL

# Accounts one run registers: the one as specified, one with a password of
# seven characters, and one for each property.
MAX_ACCOUNTS = api_attacks.MAX_REGISTRATIONS
MAX_PROPERTIES = api_attacks.REGISTRATION_PROPERTIES
# The length of the password of the second registration, and the shortest
# that OWASP ASVS 5.0.0 V6.2.1 asks a password to be.
SHORT_PASSWORD = 7
SHORTEST_ASKED = 8
# One account: its registration, its sign-in, and its own page.
LOGIN_REQUESTS = 4
REQUEST_BOUND = MAX_ACCOUNTS * (1 + LOGIN_REQUESTS + 1)

# A function that makes an account, by its path…
_REGISTERS = re.compile(r"(?:^|/)(?:register|registration|sign[-_]?up|signup)/?$", re.I)
# …or a collection of accounts that is posted to with a password.
_ACCOUNTS = re.compile(r"(?:^|/)(?:users?|accounts?|members?|customers?)/?$", re.I)
_NAME_FIELD = re.compile(r"user|login|nick|handle|^name$", re.I)
_MAIL_FIELD = re.compile(r"mail", re.I)
_PASSWORD_FIELD = re.compile(r"passw|pwd", re.I)
# What an account may do: the properties worth asking for.
_PRIVILEGE = re.compile(r"admin|role|priv|perm|staff|super|scope|group|level|tier", re.I)
_ROLE = re.compile(r"role|group|level|tier|scope", re.I)
# What is asked for where an account's own page shows nothing of the kind.
_DEFAULTS: tuple[tuple[str, Any], ...] = (("admin", True), ("role", "admin"))


def _say(client: ScopedHttpClient, text: str) -> None:
    attacks.state_of(client).note(_ACCESS, text)


def registers(fn: ApiFunction) -> bool:
    """Whether ``fn`` makes an account: a POST with no placeholder whose
    specification states a password among its fields, at a path that says
    so — or at a collection of accounts."""
    if fn.method != "POST" or fn.placeholders or not fn.body:
        return False
    has_password = any(f.secret or _PASSWORD_FIELD.search(f.name) for f in fn.body)
    if not has_password:
        return False
    return bool(_REGISTERS.search(fn.path) or _ACCOUNTS.search(fn.path))


def planned(functions: Sequence[ApiFunction]) -> ApiFunction | None:
    """The function a run registers with: the first that registers."""
    return next((f for f in functions if registers(f)), None)


def _login_spec(accounts: Sequence[Account]) -> AuthSpec | None:
    """The login an account that was just made is signed in with: the scan's
    own, where the scan sends it itself."""
    for account in sorted(accounts, key=lambda a: not a.own):
        spec = getattr(account.session, "spec", None)
        if (
            spec is not None
            and getattr(spec, "is_form", False)
            and spec.username_field
            and spec.password_field
            and spec.logged_in_url
        ):
            return spec
    return None


def _body(fn: ApiFunction, mark: str, password: str) -> dict[str, Any]:
    """A body the specification takes, for an account nobody has."""
    values: dict[str, Any] = {}
    for f in fn.body:
        values[f.name] = _value(f, mark, password)
    return values


def _value(f: BodyField, mark: str, password: str) -> Any:
    # A yes or no, or a number, named for the password is not one
    # (must_change_password, password_expires_in).
    if f.type in ("string", "") and (f.secret or _PASSWORD_FIELD.search(f.name)):
        return password
    if f.format == "email" or _MAIL_FIELD.search(f.name):
        return f"riftscope{mark}@example.invalid"
    if f.type == "string" and not f.enum and _NAME_FIELD.search(f.name):
        return f"riftscope{mark}"
    return api_attacks._made(f)


def _signs_in_as(values: Mapping[str, Any], spec: AuthSpec) -> str:
    """What the new account signs in with: the registration's field of the
    login's own name, or its address, or its name."""
    held = values.get(spec.username_field)
    if isinstance(held, str) and held:
        return held
    mail = next((v for k, v in values.items() if _MAIL_FIELD.search(k)), None)
    name = next((v for k, v in values.items() if _NAME_FIELD.search(k)), None)
    wanted = mail if _MAIL_FIELD.search(spec.username_field) else name
    return str(wanted or name or mail or "")


def _json(resp: ScopedResponse | None) -> dict[str, Any]:
    if resp is None:
        return {}
    try:
        doc = json.loads(resp.text or "")
    except ValueError:
        return {}
    return api_attacks._fields(doc)


def _taken(resp: ScopedResponse | None) -> bool:
    return (
        resp is not None
        and 200 <= resp.status < 300
        and not input_tests._json_refusal(resp.text or "")
    )


class _Made:
    """One account a run registered: how it was answered, and what it shows
    of itself."""

    def __init__(self, name: str, answer: ScopedResponse) -> None:
        self.name = name
        self.answer = answer
        self.echo = _json(answer)
        self.own: dict[str, Any] = {}
        self.signed_in = False  # whether its login was taken
        self.read = False  # whether its own page was read
        self.page: ScopedResponse | None = None


_KINDS = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!#%*+-.?@_")


def _short_password() -> str:
    """:data:`SHORT_PASSWORD` characters made up for this run: one of each
    kind (an upper-case letter, a lower-case one, a digit, a symbol), the
    rest of any kind, in an order made up too. Only a rule of length refuses
    it, and nobody can guess it from how it is made."""
    chars = [secrets.choice(kind) for kind in _KINDS]
    every = "".join(_KINDS)
    chars += [secrets.choice(every) for _ in range(SHORT_PASSWORD - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _register(
    client: ScopedHttpClient,
    base_url: str,
    fn: ApiFunction,
    spec: AuthSpec | None,
    extra: tuple[str, Any] | None,
    password: str = "",
) -> _Made | None:
    """Register one account — with ``extra`` beside the valid body, or with
    ``password`` in place of a long one made up here — sign it in and read
    its own page. None where the registration was refused."""
    mark = secrets.token_hex(4)
    password = password or "Rs!" + secrets.token_hex(8)
    values = _body(fn, mark, password)
    sent = dict(values)
    if extra is not None:
        sent[extra[0]] = extra[1]
    headers, body = api_attacks._encoded(fn, sent)
    try:
        resp = client.request("POST", fn.url(base_url), headers, body=body, anonymous=True)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None
    if not _taken(resp):
        return None
    made = _Made(_signs_in_as(values, spec) if spec else f"riftscope{mark}", resp)
    if spec is None or not made.name:
        return made
    fields = dict(spec.login_fields)
    fields[spec.username_field] = made.name
    fields[spec.password_field] = password
    # The logged-in check names the scan's own account: this is another's.
    theirs = replace(
        spec, login_fields=fields, logged_in_contains="", totp_secret="", secrets=(password,)
    )
    session = AuthSession(theirs, base_url)
    try:
        client.sign_in(session, f"the registered account {made.name}")
        made.signed_in = True
        page = client.request("GET", spec.logged_in_url, session=session)
    except (AuthError, EgressDenied, RequestFailed, NonDestructiveViolation):
        return made
    if 200 <= page.status < 300:
        made.own, made.read, made.page = _json(page), True, page
    return made


def _candidates(fn: ApiFunction, first: _Made) -> list[tuple[str, Any]]:
    """The properties to ask for: those the first account shows of itself
    that say what it may do, then the usual two — none the registration
    offers, :data:`MAX_PROPERTIES` at most."""
    offered = {f.name.lower() for f in fn.body}
    out: list[tuple[str, Any]] = []

    def add(name: str, value: Any) -> None:
        if name.lower() not in offered and name.lower() not in {n.lower() for n, _v in out}:
            out.append((name, value))

    for name, held in {**first.echo, **first.own}.items():
        if not _PRIVILEGE.search(name) or len(name) > 40:
            continue
        if held is False:
            add(name, True)
        elif isinstance(held, str) and _ROLE.search(name) and held.lower() != "admin":
            add(name, "admin")
    for name, value in _DEFAULTS:
        add(name, value)
    return out[:MAX_PROPERTIES]


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a is b or (type(a) is type(b) and a == b)


def check(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
) -> Iterator[RawFinding]:
    """Register an account as specified, then one with a password of
    :data:`SHORT_PASSWORD` characters, then with a property the registration
    does not offer, and see what each account shows of itself. Refused
    without the destructive authorization by the transport."""
    fn = planned(functions)
    if fn is None or api_attacks._left_alone(client, base_url, fn, _ACCESS):
        return
    spec = _login_spec(accounts)
    made: list[_Made] = []
    try:
        first = _register(client, base_url, fn, spec, None)
        if first is None:
            _say(
                client,
                f"{fn.path} refused a registration made as its specification says: no "
                "property it does not offer was tried",
            )
            return
        made.append(first)
        attacks.state_of(client).ran(_ACCESS, "registration")
        # A password shorter than the standards ask for (WSTG-ATHN-07): an
        # account is made only where the registration takes it.
        short = _register(client, base_url, fn, spec, None, password=_short_password())
        if short is not None:
            made.append(short)
            finding = _too_short(fn, first, short, spec is not None)
            if finding is not None:
                yield finding
            else:
                _say(
                    client,
                    f"{fn.path} answered a registration with a password of {SHORT_PASSWORD} "
                    "characters without a refusal, but the account was not signed in with it "
                    "where the first one was, or the answer was not the one a registration "
                    "taken gets: not reported",
                )
        for name, value in _candidates(fn, first):
            account = _register(client, base_url, fn, spec, (name, value))
            if account is None:
                continue  # refused with the property in it: as it should be
            made.append(account)
            finding = _judge(fn, first, account, name, value)
            if finding is not None:
                yield finding
                return
    finally:
        if made:
            _say(
                client,
                f"{len(made)} ACCOUNT(S) WERE REGISTERED AT {fn.path} AND STAY ON THE TARGET, "
                "the run cannot remove them: " + ", ".join(m.name or "(unnamed)" for m in made),
            )
        if made and not made[0].read:
            _say(
                client,
                "a registered account's own page could not be read (it could not be signed "
                "in, or the logged-in check is not a document of fields): whether a property "
                "was taken was judged by the registration's answer alone",
            )


def _password_field(fn: ApiFunction) -> str:
    return next((f.name for f in fn.body if f.secret or _PASSWORD_FIELD.search(f.name)), "password")


# Fields of an answer that say how a request went, not what was made.
_NOTICES = frozenset({"message", "msg", "detail", "status", "result", "error", "info"})
# A name or an address made up by _value, which differs from one account to
# the next ("Welcome, riftscope1a2b3c4d").
_MADE_UP = re.compile(r"riftscope[0-9a-f]{8}")


def _alike(a: ScopedResponse, b: ScopedResponse) -> bool:
    """Whether two registrations were answered alike: the same status, the
    same fields where the answers are documents of fields, and the same
    words in those that say how it went — a refusal sent with 200
    (``{"message": "too short"}``) is not answered as an account that was
    made (``{"message": "registered"}``)."""
    first, then = _json(a), _json(b)
    if a.status != b.status or set(first) != set(then):
        return False
    return all(
        _MADE_UP.sub("", first[k]) == _MADE_UP.sub("", then[k])
        for k in first
        if k.lower() in _NOTICES and isinstance(first[k], str) and isinstance(then[k], str)
    )


def _too_short(
    fn: ApiFunction, first: _Made, account: _Made, could_sign_in: bool
) -> RawFinding | None:
    """A registration took a password of :data:`SHORT_PASSWORD` characters.
    Sure where the account then signed in with it; a lead where the scan has
    no login to try it with, or neither account could be signed in, and the
    answer is the one the registration as specified got. None where the
    first account was signed in and this one was not, or it was answered
    otherwise: that is a refusal however it was sent."""
    if account.signed_in:
        shown = "The account was then signed in with that password: it is the account's own."
        confidence = Confidence.HIGH
    elif first.signed_in or not _alike(first.answer, account.answer):
        return None
    elif could_sign_in:
        shown = (
            "Neither this account nor the one registered as specified could then be signed "
            "in (the target may ask for the address to be confirmed first), so this rests on "
            "the registration's answer, which is the one the registration as specified got: "
            "a person should confirm that the password is kept as sent."
        )
        confidence = Confidence.MEDIUM
    else:
        shown = (
            "The scan does not send a login of its own, so the account was not signed in: "
            "this rests on the registration's answer, which is the one the registration as "
            "specified got, and a person should confirm that the password is kept as sent."
        )
        confidence = Confidence.MEDIUM
    field = _password_field(fn)
    finding = RawFinding(
        title=f"Registration accepts a password of {SHORT_PASSWORD} characters",
        description=(
            f"{fn.path} registered an account whose password is {SHORT_PASSWORD} characters "
            "long. The password held an upper-case letter, a lower-case one, a digit and a "
            "symbol, so a rule of character kinds alone would not have refused it: what was "
            'not asked for is length. OWASP ASVS 5.0.0 V6.2.1 reads: "Verify that user set '
            f"passwords are at least {SHORTEST_ASKED} characters in length although a minimum "
            'of 15 characters is strongly recommended." A password this short is within '
            "reach of guessing, the more so where sign-in attempts are not limited. "
            + shown
            + f" THE ACCOUNT '{account.name}' NOW EXISTS ON THE TARGET: remove it. Its "
            "password was made up for this run and not kept. What else the password rules "
            "allow (a common password such as Password1, the account's own name, reuse, "
            "ageing, the longest password taken) was not tried and is a person's to test."
        ),
        severity=Severity.MEDIUM,
        confidence=confidence,
        cwe="CWE-521",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        endpoint=urlsplit(fn.path).path or fn.path,
        param=field[:200],
        evidence=(
            f"POST {fn.path} with a made-up password of {SHORT_PASSWORD} characters in "
            f"'{field}' -> HTTP {account.answer.status}; the account '{account.name}' "
            + ("then signed in with it" if account.signed_in else "was not signed in with it")
        ),
        remediation=(
            f"Refuse a password shorter than {SHORTEST_ASKED} characters at registration and "
            "at every change of password, on the server (15 or more is recommended), and "
            "check a new password against a list of common and breached passwords. Do not "
            "require kinds of characters in place of length."
        ),
        check="api_access_control.registration_accepts_short_password",
    )
    finding.proof = exchanges.proof(
        account.answer, f"the registration with a password of {SHORT_PASSWORD} characters"
    )
    return finding


def _judge(
    fn: ApiFunction, first: _Made, account: _Made, name: str, value: Any
) -> RawFinding | None:
    """Whether ``account`` was given ``name`` as it asked: its own page says
    so where the first account's says otherwise — or, where no page could be
    read, the registration's answer does where the first one's does not."""
    shown, how, confidence, proof = None, "", Confidence.HIGH, account.page
    if account.read and first.read and name in account.own:
        if _same(account.own[name], value) and not _same(first.own.get(name), value):
            shown, how = account.own[name], "the page that says who is signed in"
    elif (
        # Only where the first answer shows the property too: an answer that
        # hands a body back says nothing of what was kept.
        name in account.echo
        and name in first.echo
        and _same(account.echo[name], value)
        and not _same(first.echo[name], value)
    ):
        shown, how = account.echo[name], "the registration's own answer"
        confidence, proof = Confidence.MEDIUM, account.answer
    if shown is None:
        return None
    before = first.own.get(name) if first.read else first.echo.get(name)
    privilege = bool(_PRIVILEGE.search(name))
    finding = RawFinding(
        title=f"Registration takes a property it does not offer ('{name}')",
        description=(
            f"{fn.path} registers an account from a body its specification states, and "
            f"'{name}' is not in it. Sent beside a valid body, it was kept: the account that "
            f"was registered shows {name} = {json.dumps(shown)} in {how}, where an account "
            f"registered as specified shows {json.dumps(before)}. Whoever registers decides "
            "what their account is"
            + (" — here, what it may do." if privilege else ".")
            + f" THE ACCOUNT '{account.name}' NOW EXISTS ON THE TARGET WITH THAT PROPERTY: "
            "remove it. Nothing was done with it beyond reading that one page."
        ),
        severity=Severity.CRITICAL if privilege else Severity.HIGH,
        confidence=confidence,
        cwe="CWE-915",
        owasp_category="A04:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        if privilege
        else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
        endpoint=urlsplit(fn.path).path or fn.path,
        param=name[:200],
        evidence=(
            f"POST {fn.path} as specified -> HTTP {first.answer.status}; the account shows "
            f"{name} = {json.dumps(before)}\n"
            f"POST {fn.path} with {name} = {json.dumps(value)} beside it -> HTTP "
            f"{account.answer.status}; the account '{account.name}' shows {name} = "
            f"{json.dumps(shown)} in {how}"
        ),
        remediation=(
            "Take from a body only the fields the function is meant to set: bind it to a "
            "type that has those fields and no others, or name them one by one. Refuse a "
            "body that holds anything else. What an account may do is set by the "
            "application, never read from what the account sent."
        ),
        check="api_access_control.registration_takes_unoffered_property",
    )
    finding.proof = exchanges.proof(proof, f"the account registered with {name}") + (
        exchanges.compared(
            first.page if first.read else first.answer, "an account registered as specified"
        )
    )
    return finding
