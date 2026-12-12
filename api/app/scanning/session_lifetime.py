"""How long a session lasts, what stands beside it, and what names it.

Part of the session check (app/scanning/session_checks.py), which makes a
*spare* session of an account so that the scan's own is neither renewed nor
ended. With what that check already has, this asks five more things — each
read-only but the third, which rides on a test that holds both keys:

  - **Two sessions at once.** The spare sign-in is a second session of one
    account. Where the first still stands afterwards and no page the scan
    reads says that there is another, that is said — as information: many
    applications allow it on purpose. An application that ends the earlier
    session, or shows the other one, is told nothing.
  - **An idle session**, only where the target's scan settings name a wait
    (``idle_session_minutes``). A session is made when the run begins
    (:func:`note_idle`) and left alone; when the run has done everything
    else it is asked the logged-in check (:func:`ask_idle`). Still signed in
    after the stated wait is a finding that says how long. The run never
    waits for it: one that ends sooner says so and asks nothing.
  - **A session after a password change** (:func:`after_password_change`).
    The run changes a password in one place only — the object-write test of
    the class *API access control*, which sets it back
    (app/scanning/api_objects.py). Between the change and the restore the
    account's earlier session is asked the logged-in check.
  - **How an identifier is made** (:func:`identifiers`). Nobody signs in a
    hundred times for it. The identifiers of the sessions the run made
    anyway — the scan's own, the spare ones, the further accounts' — are
    looked at for the plain cases: they count upwards, they differ in a few
    characters, or they decode to the account's name or to the time.
    Nothing is sent.
  - **The "remember me" cookie** (:func:`remember_me`). Where the login form
    has such a box, an account signs in once more with it ticked, and the
    cookie that comes of it is read: one that carries the user name or the
    password in a readable form, or lacks a flag the session cookie has.

Evidence names cookies, flags and lengths. It never holds a cookie's value,
a token or a password.
"""

from __future__ import annotations

import base64
import binascii
import os.path
import re
import time
import weakref
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import unquote

from app.enums import Confidence, DestructiveClass, Severity, TestClass
from app.scanning import exchanges, markup, session_checks
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthError, AuthSession
from app.scanning.normalize import RawFinding
from app.scanning.target_settings import MAX_IDLE_MINUTES
from app.scanning.transport import (
    EgressDenied,
    RequestFailed,
    ScopedHttpClient,
)

# What each part sends beside its sign-in: the first session's logged-in
# check and the spare's (two sessions at once); the logged-in check without a
# session and with the idle one; the login page read for a box.
CONCURRENT_REQUESTS = 2
IDLE_REQUESTS = 2
REMEMBER_REQUESTS = 1
# After a password change: the logged-in check without a session, and with
# the session the account held before.
PASSWORD_CHANGE_REQUESTS = 2

_NO_IMPACT = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"
_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
_LOW_READ = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
_MEDIUM = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
_MEDIUM_HELD = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"
_HIGH = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"


# ── Two sessions at once ─────────────────────────────────────────────────────

# Words by which a page says that the account is signed in somewhere else
# too, or when it last was: what lets its owner notice a session not theirs.
_SAYS_OF_OTHERS = re.compile(
    r"(?:other|another|active|open|current|concurrent)\s+(?:session|sign[- ]?in|log[- ]?in|device)"
    r"|(?:signed|logged)\s+in\s+(?:elsewhere|on\s+another|from\s+another|on\s+\d+)"
    r"|last\s+(?:sign(?:ed)?|log(?:ged)?)[- ]?in"
    r"|new\s+(?:sign|log)[- ]?in"
    r"|sesi\s+(?:lain|aktif)|perangkat\s+lain|masuk\s+terakhir|login\s+terakhir",
    re.IGNORECASE,
)


def concurrent(
    client: ScopedHttpClient,
    account: Account,
    spare: AuthSession,
    tells: dict[str, bool],
) -> RawFinding | None:
    """``spare`` has just signed in as ``account``, which held a session
    already. Does that first session still stand — and does any page the
    scan reads say that there are two?"""
    first = account.session
    if first is None or first is spare:
        return None
    url = first.spec.logged_in_url
    if not url or not session_checks._check_tells(client, first, tells):
        return None  # nothing tells a signed-in page from a public one
    held = first.decorate(url, {})[1]
    if not held:
        return None
    # With what the first session holds, sent as it is: an answer that says
    # "signed out" must not make the client sign the scan in again.
    before = session_checks._get(client, url, headers=held)
    if not session_checks._signed_in(first, before, url) or before is None:
        return None  # ended by the second sign-in, or gone already: nothing to say
    theirs = session_checks._get(client, url, session=spare)
    said = [before.text or "", theirs.text if theirs is not None else ""]
    if spare.answered is not None:
        said.append(spare.answered[2] or "")
    if any(_SAYS_OF_OTHERS.search(text) for text in said):
        return None  # the application shows the other session
    path = session_checks._path(url)
    return RawFinding(
        title="Earlier session stays signed in after another sign-in, and no page says so",
        description=(
            f"The account '{account.label}' signed in a second time while a session of it "
            "was open. The first session is still answered as signed in, and neither the "
            "page the new sign-in was answered with nor the signed-in page of either "
            "session says that the account is signed in somewhere else. Many applications "
            "allow this on purpose. Where an account is one person's, a second session is "
            "how its owner would notice that somebody else holds the password — if anything "
            "told them. A message sent by mail cannot be seen from here; this is "
            "information, not a weakness shown."
        ),
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        cwe="CWE-613",
        owasp_category="A07:2021",
        cvss_vector=_NO_IMPACT,
        endpoint=path,
        param="concurrent-sessions",
        evidence=(
            f"'{account.label}' signed in a second time, with a session of its own\n"
            f"GET {path} with what the first session held -> HTTP {before.status}, the "
            "signed-in page\n"
            "No page read with either session, nor the answer to the sign-in, speaks of "
            "another session, another device or a last sign-in"
        ),
        proof=exchanges.proof(before, "the first session, after the second sign-in"),
        check="session_management.concurrent_sessions",
    )


# ── An idle session ──────────────────────────────────────────────────────────


@dataclass
class _Idle:
    account: Account
    session: AuthSession
    since: float
    minutes: int


_IDLE: weakref.WeakKeyDictionary[ScopedHttpClient, _Idle] = weakref.WeakKeyDictionary()


def _now() -> float:
    """The clock the idle time is measured by: one that does not jump."""
    return time.monotonic()


def idle_bound(login: int) -> int:
    """The most the idle test sends, given what one login of the account
    takes: a sign-in when the run begins, two requests when it ends."""
    return login + IDLE_REQUESTS


def note_idle(
    client: ScopedHttpClient,
    base_url: str,
    accounts: Sequence[Account],
    minutes: int,
    *,
    said: list[str],
    clock: Callable[[], float] | None = None,
) -> None:
    """Make the session that is then left alone, and note when. What cannot
    be done is said in ``said``; nothing is waited for."""
    minutes = max(0, min(int(minutes), MAX_IDLE_MINUTES))
    if not minutes:
        return
    account = session_checks._spare([a for a in accounts if a.session is not None])
    if account is None or account.session is None:
        said.append(
            "an idle session was not left: no account of this target signs in through a form"
        )
        return
    spec = account.session.spec
    if not spec.logged_in_url:
        said.append(
            f"an idle session of '{account.label}' was not left: the account has no "
            "logged-in check to ask it afterwards"
        )
        return
    idle = AuthSession(spec, base_url)
    try:
        client.sign_in(idle, f"{account.label} (left idle)")
    except AuthError as e:
        said.append(f"an idle session of '{account.label}' was not left ({str(e)[:120]})")
        return
    except (EgressDenied, RequestFailed):
        said.append(f"an idle session of '{account.label}' was not left: its sign-in got no answer")
        return
    _IDLE[client] = _Idle(account, idle, (clock or _now)(), minutes)


def idle_session(client: ScopedHttpClient) -> AuthSession | None:
    """The session this run left idle, if it left one."""
    held = _IDLE.get(client)
    return held.session if held is not None else None


def ask_idle(
    client: ScopedHttpClient,
    *,
    said: list[str],
    clock: Callable[[], float] | None = None,
) -> Iterator[RawFinding]:
    """The run has done everything else: ask the session that was left alone
    whether it is still signed in. Asked once; a run that ended before the
    stated wait asks nothing and says so."""
    held = _IDLE.pop(client, None)
    if held is None:
        return
    account, idle = held.account, held.session
    waited = int(((clock or _now)() - held.since) // 60)
    if waited < held.minutes:
        said.append(
            f"the idle session of '{account.label}' was not asked: the run ended "
            f"{waited} minute(s) after it was made, before the wait of {held.minutes} "
            "minute(s) the target's settings name. A run does not wait for it — a longer "
            "run, or a shorter wait, gets to it"
        )
        return
    url = idle.spec.logged_in_url
    if not session_checks._check_tells(client, idle, {}):
        said.append(session_checks._PUBLIC_CHECK.format(label=account.label))
        return
    resp = session_checks._get(client, url, session=idle)
    if not session_checks._signed_in(idle, resp, url) or resp is None:
        return  # it ended by itself, as it should
    path = session_checks._path(url)
    yield RawFinding(
        title="Session is still signed in after a stated time without a request",
        description=(
            f"A session of '{account.label}' was opened when the scan began and then left "
            f"alone: nothing was sent with it for {waited} minutes. Asked for the signed-in "
            f"page after that, it was still signed in. The target's scan settings name "
            f"{held.minutes} minutes as the time after which a session nobody uses should "
            "have ended. A session that does not end by itself is one more thing left "
            "behind on a shared computer, in a browser that was not closed, in a copied "
            "cookie."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH if idle.spec.logged_in_contains else Confidence.MEDIUM,
        cwe="CWE-613",
        owasp_category="A07:2021",
        cvss_vector=_LOW,
        endpoint=path,
        param="idle-session",
        evidence=(
            f"signed in as '{account.label}' with a session of its own; no request was "
            f"sent with it for {waited} minutes (the stated wait: {held.minutes})\n"
            f"GET {path} with that session -> HTTP {resp.status}, the signed-in page"
            + (" (its marker text is there)" if idle.spec.logged_in_contains else "")
        ),
        test_class=TestClass.SESSION_MANAGEMENT.value,
        proof=exchanges.proof(resp, f"the session, {waited} minutes after its last request"),
        check="session_management.no_idle_timeout",
    )


# ── A session after a password change ────────────────────────────────────────


def after_password_change(
    client: ScopedHttpClient, owner: Account, where: str, by: str
) -> RawFinding | None:
    """The password of ``owner`` has just been changed (by the test at
    ``where``, which puts it back) and its earlier session is still held:
    is that session still signed in? Asked with what the session holds, sent
    as it is — nobody is signed in again for the answer."""
    session = owner.session
    if session is None:
        return None
    url = session.spec.logged_in_url
    if not url or not session_checks._check_tells(client, session, {}):
        return None
    held = session.decorate(url, {})[1]
    if not held:
        return None
    resp = session_checks._get(client, url, headers=held)
    if not session_checks._signed_in(session, resp, url) or resp is None:
        return None  # the change ended it, as it should
    path = session_checks._path(url)
    return RawFinding(
        title="Session stays signed in after the account's password is changed",
        description=(
            f"The password of '{owner.label}' was changed ({by}) — the account no longer "
            "signed in with its old one — and the session it had opened before the change "
            "was still answered as signed in. Changing a password is what an account's "
            "owner does when they think somebody else has it: a session that survives the "
            "change leaves that somebody signed in. The password was set back by the test "
            "that changed it."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH if session.spec.logged_in_contains else Confidence.MEDIUM,
        cwe="CWE-613",
        owasp_category="A07:2021",
        cvss_vector=_MEDIUM_HELD,
        endpoint=path,
        param="password-change",
        evidence=(
            f"{where} changed the password of '{owner.label}': the account then did not "
            "sign in with its old one\n"
            f"GET {path} with the session opened before the change -> HTTP {resp.status}, "
            "the signed-in page"
            + (" (its marker text is there)" if session.spec.logged_in_contains else "")
        ),
        test_class=DestructiveClass.API_ACCESS_CONTROL.value,
        proof=exchanges.proof(resp, "the earlier session, after the password change"),
        check="api_access_control.session_after_password_change",
    )


# ── How an identifier is made ────────────────────────────────────────────────

# A cookie that is the session, by its name — and one that is not.
_SESSION_NAME = re.compile(r"sess|sid|auth|token|login|logged|identity|ticket|jwt", re.I)
_NOT_A_SESSION = re.compile(
    r"csrf|xsrf|lang|locale|theme|consent|^tz$|timezone|remember|pref|^_ga|^_gid|track|banner",
    re.I,
)
# Where no cookie is named as the session, the cookies whose values are at
# least this long stand for it: a visit counter or the time of the last
# visit is short, and is no session.
MIN_UNNAMED_LENGTH = 16
# How far apart identifiers that count may lie, and how alike two must be
# (the share of their characters that may differ) to be "nearly the same".
COUNT_SPAN = 1000
FEW_POSITIONS = 4  # a quarter
MIN_ALIKE_LENGTH = 12
# How far from now a time in an identifier may lie to be "the time it was made".
TIME_WINDOW = 2 * 86400
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_B64 = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_EPOCH = re.compile(r"(?<!\d)(\d{10})(?:\d{3})?(?!\d)")


@dataclass(frozen=True)
class Held:
    """One identifier the run holds: whose session, the account's user name,
    the cookie's name ("" for a bearer token) and its value."""

    label: str
    name: str
    cookie: str
    value: str


def held_by(label: str, name: str, session: AuthSession | None) -> list[Held]:
    """The identifiers one session holds. A signed token is not one: what it
    says of itself is the session check's to read."""
    if session is None:
        return []
    out = [Held(label, name, cookie, value) for cookie, value in session.cookies().items()]
    token = session.bearer_token()
    if token:
        out.append(Held(label, name, "", token))
    return [h for h in out if h.value and "." not in h.value and len(h.value) <= 512]


def _text(data: bytes) -> str:
    """``data`` as text where it reads as text; "" for bytes that do not."""
    if not data or sum(32 <= b < 127 for b in data) * 10 < len(data) * 9:
        return ""
    return data.decode("latin-1")


def _readings(value: str) -> list[tuple[str, str]]:
    """``value`` as it is, and as what it decodes to: (how, text)."""
    out = [("as it is", value)]
    plain = unquote(value)
    if plain != value:
        out.append(("URL-decoded", plain))
    if len(plain) >= 8 and len(plain) % 2 == 0 and _HEX.match(plain):
        text = _text(bytes.fromhex(plain))
        if text:
            out.append(("decoded from hex", text))
    if len(plain) >= 8 and _B64.match(plain):
        body = plain.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            text = _text(base64.b64decode(body + "=" * (-len(body) % 4)))
        except (ValueError, binascii.Error):
            text = ""
        if text:
            out.append(("decoded from base64", text))
    return out


def _names(text: str, name: str) -> bool:
    """Whether ``text`` holds the user name as a word of its own."""
    wanted = [n for n in {name, name.partition("@")[0]} if len(n) >= 3]
    low = text.lower()
    return any(re.search(rf"(?<![a-z0-9]){re.escape(n.lower())}(?![a-z0-9])", low) for n in wanted)


def _a_time(text: str, now: float) -> bool:
    """Whether ``text`` holds the time of about now, as the digits of the
    seconds since 1970."""
    return any(abs(int(found.group(1)) - now) <= TIME_WINDOW for found in _EPOCH.finditer(text))


def _begins_with_the_time(values: Sequence[str], now: float) -> bool:
    """Whether identifiers of hexadecimal digits each begin with the time of
    about now in their first eight. Asked of two or more together: one random
    value begins so once in some ten thousand, two together once in some
    hundred million."""
    return len(values) >= 2 and all(
        len(v) >= 16 and bool(_HEX.match(v)) and abs(int(v[:8], 16) - now) <= TIME_WINDOW
        for v in values
    )


def _counted(values: Sequence[str]) -> int | None:
    """How far apart ``values`` lie where they are numbers that count: the
    same text before a number, or hexadecimal of one length. None otherwise."""
    prefix = os.path.commonprefix(list(values))
    while prefix and prefix[-1].isdigit():
        prefix = prefix[:-1]
    tails = [v[len(prefix) :] for v in values]
    if all(t.isdigit() and len(t) <= 18 for t in tails):
        numbers = [int(t) for t in tails]
    elif (
        len({len(v) for v in values}) == 1
        and len(values[0]) <= 32
        and all(_HEX.match(v) for v in values)
    ):
        numbers = [int(v, 16) for v in values]
    else:
        return None
    span = max(numbers) - min(numbers)
    return span if span <= COUNT_SPAN else None


def _nearly_the_same(values: Sequence[str]) -> int | None:
    """The most characters by which two of ``values`` differ, where every two
    of them — of one length — differ in a quarter of their characters at
    most. None otherwise."""
    length = len(values[0])
    if length < MIN_ALIKE_LENGTH or any(len(v) != length for v in values):
        return None
    most = 0
    for at, one in enumerate(values):
        for other in values[at + 1 :]:
            most = max(most, sum(a != b for a, b in zip(one, other, strict=True)))
    return most if most * FEW_POSITIONS <= length else None


def identifiers(
    held: Sequence[Held], where: str, *, now: float | None = None
) -> Iterator[RawFinding]:
    """What the identifiers the run holds show of how they are made. Nothing
    is sent."""
    at = time.time() if now is None else now
    by_cookie: dict[str, list[Held]] = {}
    for h in held:
        if "." in h.value or (h.cookie and _NOT_A_SESSION.search(h.cookie)):
            continue  # a signed token, or a cookie that is no session
        by_cookie.setdefault(h.cookie, []).append(h)
    named = {c for c in by_cookie if not c or _SESSION_NAME.search(c)}
    unnamed = {
        c for c, hs in by_cookie.items() if all(len(h.value) >= MIN_UNNAMED_LENGTH for h in hs)
    }
    for cookie in sorted(named or unnamed):
        samples = by_cookie[cookie]
        shown = f"cookie '{cookie}'" if cookie else "the bearer token"
        param = cookie or "token"
        values = list(dict.fromkeys(s.value for s in samples))
        common: dict[str, Any] = {
            "cwe": "CWE-330",
            "owasp_category": "A07:2021",
            "endpoint": where,
        }
        if len(values) >= 2:
            span = _counted(values)
            alike = _nearly_the_same(values) if span is None else None
            if span is not None:
                yield RawFinding(
                    title="Session identifier counts upwards from one sign-in to the next",
                    description=(
                        f"The {len(values)} session identifiers this scan was handed in "
                        f"{shown} — for its own sign-ins, minutes apart — are numbers that "
                        f"lie within {span} of each other. An identifier that counts is "
                        "guessed by counting: whoever holds one session tries the numbers "
                        "around it and is somebody else. Nothing was guessed here."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH if len(values) >= 3 else Confidence.MEDIUM,
                    cvss_vector=_HIGH,
                    param=f"{param} (counts)",
                    evidence=(
                        f"{len(values)} identifiers in {shown}, from the sign-ins of "
                        f"{', '.join(sorted({s.label for s in samples}))}: each a number, "
                        f"the highest {span} above the lowest"
                    ),
                    **common,
                    check="session_management.identifier_counts",
                )
            elif alike is not None:
                yield RawFinding(
                    title="Session identifier differs in only a few characters between sign-ins",
                    description=(
                        f"The {len(values)} session identifiers this scan was handed in "
                        f"{shown} are {len(values[0])} characters long and differ from each "
                        f"other in {alike} of them at most. Most of the identifier is the "
                        "same for every session: what is left to guess is far less than "
                        "its length suggests. This is a lead — how the part that differs "
                        "is made a person must look at."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    cvss_vector=_MEDIUM,
                    param=f"{param} (alike)",
                    evidence=(
                        f"{len(values)} identifiers in {shown}, from the sign-ins of "
                        f"{', '.join(sorted({s.label for s in samples}))}: "
                        f"{len(values[0])} characters each, any two differing in {alike} "
                        "at most"
                    ),
                    **common,
                    check="session_management.identifier_nearly_same",
                )
        named_by = timed_by = ""
        for sample in samples:
            for how, text in _readings(sample.value):
                if not named_by and sample.name and _names(text, sample.name):
                    named_by = f"the identifier of '{sample.label}', {how}"
                if not timed_by and _a_time(text, at):
                    timed_by = f"the identifier of '{sample.label}', {how}"
        if not timed_by and _begins_with_the_time(values, at):
            timed_by = (
                f"each of the {len(values)} identifiers, in its first eight hexadecimal digits"
            )
        if named_by:
            yield RawFinding(
                title="Session identifier holds the account's name",
                description=(
                    f"The session identifier in {shown} is not a random value: read "
                    "plainly, or decoded as base64 or hex, it holds the user name of the "
                    "account it was issued to. Part of what should be unguessable is known "
                    "to anyone who knows the account — and where the rest is made from "
                    "things as knowable, the identifier of another account can be written "
                    "down. This is a lead: whether the rest is a signature a person must "
                    "look at."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                cvss_vector=_MEDIUM,
                param=f"{param} (names the account)",
                evidence=f"{named_by}, holds the account's user name. Its value is not shown",
                **common,
                check="session_management.identifier_names_account",
            )
        if timed_by:
            yield RawFinding(
                title="Session identifier holds the time it was made",
                description=(
                    f"The session identifier in {shown} holds the time of the sign-in it "
                    "was issued at. That part is known to whoever knows roughly when a "
                    "person signed in, and takes that much from what there is to guess. "
                    "This is a lead: how the rest is made a person must look at."
                ),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                cvss_vector=_LOW_READ,
                param=f"{param} (holds a time)",
                evidence=f"{timed_by}, holds the time of about now. Its value is not shown",
                **common,
                check="session_management.identifier_holds_time",
            )


# ── The "remember me" cookie ─────────────────────────────────────────────────

_REMEMBER = re.compile(
    r"remember|keep[\s_-]?(?:me|logged|signed)|stay[\s_-]?(?:logged|signed)|persist"
    r"|ingat\s?(?:saya|kan)?|tetap\s+masuk",
    re.I,
)
_FLAGS = ("httponly", "secure", "samesite")
_FLAG_NAME = {"httponly": "HttpOnly", "secure": "Secure", "samesite": "SameSite"}


@dataclass(frozen=True)
class _Set:
    """One cookie as a login set it."""

    name: str
    value: str
    attrs: frozenset[str]

    @property
    def kept(self) -> bool:
        return bool(self.attrs & {"max-age", "expires"})


def _set_cookies(headers: Sequence[str]) -> dict[str, _Set]:
    out: dict[str, _Set] = {}
    for raw in headers:
        first, *rest = raw.split(";")
        name, sep, value = first.strip().partition("=")
        if not sep or not name:
            continue
        attrs = frozenset(part.strip().partition("=")[0].lower() for part in rest if part.strip())
        if value and "max-age=0" not in raw.lower().replace(" ", ""):
            out[name] = _Set(name, value, attrs)
    return out


def _box(page_text: str, password_field: str) -> tuple[str, str] | None:
    """The "remember me" box of the login form on a page: (name, value)."""
    for form in markup.parse(page_text).forms:
        fields = {c.name for c in form.controls}
        if not (form.password or password_field in fields):
            continue
        for control in form.controls:
            if control.kind != "checkbox" or not control.name or control.disabled:
                continue
            if any(_REMEMBER.search(t) for t in (control.name, control.id, control.label)):
                return control.name, control.value or "on"
    return None


def remember_bound(login: int) -> int:
    """The most the remember-me test sends: the login page, and a sign-in."""
    return REMEMBER_REQUESTS + login


def remember_me(
    client: ScopedHttpClient,
    base_url: str,
    account: Account,
    plain: AuthSession,
    *,
    said: list[str],
    ran: set[str] | None = None,
) -> Iterator[RawFinding]:
    """Where the login form of ``account`` has a "remember me" box: sign in
    once more with it ticked, and read the cookie that comes of it beside
    what the sign-in without it (``plain``) set. ``ran`` is told
    ``remember_me`` once a sign-in with the box ticked went through."""
    if account.session is None:
        return
    spec = account.session.spec
    if not spec.is_form or spec.login_format == "json" or not spec.login_url:
        return  # no form to have a box
    page = session_checks._get(client, spec.login_url)
    box = _box(page.text or "", spec.password_field) if page is not None else None
    if box is None:
        return
    name, value = box
    remembering = AuthSession(
        replace(spec, login_fields={**spec.login_fields, name: value}), base_url
    )
    try:
        client.sign_in(remembering, f"{account.label} (remember me)")
    except AuthError as e:
        said.append(
            f"a sign-in as '{account.label}' with '{name}' ticked was refused "
            f"({str(e)[:120]}): the remember-me cookie was not read"
        )
        return
    except (EgressDenied, RequestFailed):
        return
    if ran is not None:
        ran.add("remember_me")
    without = _set_cookies(plain.login_set_cookies)
    ticked = _set_cookies(remembering.login_set_cookies)
    # What ticking the box adds: a cookie the plain sign-in did not set, or
    # the session's own cookie now kept past the browser's end.
    added = [
        c for c in ticked.values() if c.name not in without or (c.kept and not without[c.name].kept)
    ]
    if not added:
        return
    # The session's cookies: what the sign-in without the box set. (What the
    # spare session holds now is no guide: it has been signed out since.)
    session_cookies = list(without.values())
    where = session_checks._path(spec.login_url)
    user = str(spec.login_fields.get(spec.username_field) or "") if spec.username_field else ""
    password = str(spec.login_fields.get(spec.password_field) or "") if spec.password_field else ""
    for cookie in added[:4]:
        holds_password = holds_name = ""
        for how, text in _readings(cookie.value):
            if not holds_password and len(password) >= 4 and password in text:
                holds_password = how
            if not holds_name and user and _names(text, user):
                holds_name = how
        if holds_password:
            yield RawFinding(
                title="Remember-me cookie holds the account's password",
                description=(
                    f"Signing in with '{name}' ticked sets the cookie '{cookie.name}', and "
                    f"that cookie, {holds_password}, holds the password the account signed "
                    "in with. A cookie is kept on disk, sent with every request and read by "
                    "whatever reads the browser's files: the password of the account is in "
                    "each of those places for as long as the cookie lasts, and so is every "
                    "other place the person uses it."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                cwe="CWE-539",
                owasp_category="A07:2021",
                cvss_vector=_HIGH,
                endpoint=where,
                param=f"{cookie.name} (password)",
                evidence=(
                    f"signed in as '{account.label}' with '{name}' ticked: the login set "
                    f"'{cookie.name}', which the same login without the box does not set "
                    f"this way; {holds_password}, it holds the account's password. Neither "
                    "is shown"
                ),
                check="session_management.remember_me_holds_password",
            )
        elif holds_name:
            yield RawFinding(
                title="Remember-me cookie holds the account's name in a readable form",
                description=(
                    f"Signing in with '{name}' ticked sets the cookie '{cookie.name}', and "
                    f"that cookie, {holds_name}, holds the account's user name. A cookie "
                    "that signs its holder in for weeks should be a random value the server "
                    "looks up. One built around the user name tells whoever reads it whose "
                    "it is — and, where the rest of it is not a signature made with a key of "
                    "the server's, can be written for another account. This is a lead: what "
                    "the rest of the cookie is a person must look at."
                ),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                cwe="CWE-539",
                owasp_category="A07:2021",
                cvss_vector=_LOW_READ,
                endpoint=where,
                param=f"{cookie.name} (user name)",
                evidence=(
                    f"signed in as '{account.label}' with '{name}' ticked: the login set "
                    f"'{cookie.name}'; {holds_name}, it holds the account's user name. Its "
                    "value is not shown"
                ),
                check="session_management.remember_me_holds_user_name",
            )
        missing = [
            flag
            for flag in _FLAGS
            if flag not in cookie.attrs and any(flag in s.attrs for s in session_cookies)
        ]
        if missing:
            flags = ", ".join(_FLAG_NAME[f] for f in missing)
            yield RawFinding(
                title="Remember-me cookie is set without a flag the session cookie has",
                description=(
                    f"Signing in with '{name}' ticked sets the cookie '{cookie.name}', which "
                    "signs its holder in again when the session has ended — and lasts far "
                    f"longer than a session. It is set without {flags}, which the session "
                    "cookie of the same login carries. What the flag keeps from the session "
                    "cookie — a script reading it, a request over plain HTTP carrying it, "
                    "another site's request sending it — it does not keep from the cookie "
                    "that is worth more."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cwe="CWE-1004" if "httponly" in missing else "CWE-614",
                owasp_category="A05:2021",
                cvss_vector=_LOW,
                endpoint=where,
                param=f"{cookie.name} (flags)",
                evidence=(
                    f"signed in as '{account.label}' with '{name}' ticked: '{cookie.name}' "
                    f"is set without {flags}; the session cookie(s) "
                    f"{', '.join(sorted(s.name for s in session_cookies))} of the same login "
                    "carry it"
                ),
                check="session_management.remember_me_missing_flag",
            )
