"""What a sign-in gives away, and what it lets be tried: tests that send
wrong sign-ins on purpose.

Part of the class *brute force* — both keys — and bounded to a handful of
requests each. They use the logins the target was configured with (a form or
a JSON login the scan signs in to itself), not forms found on pages: the scan
knows how those are sent, and whose account each is.

  - **User-name enumeration** (CWE-204). The sign-in is sent a wrong password
    for a user name that does not exist and for one that does, three times
    each, turn about. Answered alike within each and differently between
    them — in its status, where it leads, or its text with what echoes the
    name taken out — it tells an attacker which names exist. Time alone is a
    lead, not a finding. The account that exists is the lowest-ranked further
    account, or the scan's own where there is none; afterwards it is signed
    in once, properly, which also shows that three wrong passwords did not
    lock it.

  - **No limit on wrong passwords** (CWE-307). A further account of the
    target — never the scan's own, and only where there is one — is sent ten
    wrong passwords in a row, and then signed in properly. Each answered the
    way the first was and the right password then still taken, nothing limits
    guessing at that account's password: not a lock, not a pause, not a
    challenge. A sign-in that begins to answer differently, or no longer
    takes the right password, has a limit — and where that limit is a lock,
    THE ACCOUNT IS LOCKED and the run says so; it cannot be unlocked from
    here.

  - **No limit on one-time codes** (CWE-307). For a login whose code goes on
    a step of its own: a session of the spare account signs in up to that
    step and sends ten codes that are not the right one. Each refused the
    same way and the right one then still taken, the code can be guessed at
    — a million tries for six digits. A step that stops taking codes, or
    ends the login, has a limit. A wrong code that is taken is its own
    finding.

  - **Password reset** (CWE-204), one test, and only where the target's
    settings name the reset form and an account whose mailbox the tester
    owns: the form is sent a name that does not exist and that account,
    once each, and the answers compared. One mail is sent, to that account.
    Everything else of a reset is in the mail, and a person's to test.

Nothing here guesses a password that could be right.

And one test of the class *SQL injection*, at the same sign-in
(:func:`check_sql`): a database query built from what a visitor types is
most often the one that signs them in.

  - **SQL injection at the sign-in** (CWE-89). The sign-in is sent as a user
    that does not exist, with the user name — and then the password —
    holding a quote, and holding a pause in each database's syntax. A
    database error the sign-in does not show otherwise is a lead; a pause
    taken twice, and not taken when it is zero, is proof. Every one of these
    is a failed sign-in for no account of the target. No condition is sent
    that could be true — nothing that could sign anyone in — and nothing is
    read from the database.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import statistics
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace
from html import unescape
from urllib.parse import urlencode, urljoin, urlsplit

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import attacks, auth, exchanges, totp
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthError, AuthSession, AuthSpec
from app.scanning.normalize import RawFinding
from app.scanning.target_settings import TargetScanSettings
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

_CLASS = DestructiveClass.BRUTE_FORCE

# Wrong sign-ins sent for each of the two user names.
ENUMERATION_PAIRS = attacks.SIGN_IN_WRONG_PASSWORDS
# Wrong one-time codes sent before the right one.
WRONG_CODES = attacks.SIGN_IN_WRONG_CODES
# Wrong passwords in a row for one further account.
PASSWORD_TRIES = attacks.SIGN_IN_PASSWORD_TRIES
# What one run sends at most, for the plan: the wrong sign-ins (each may take
# a login's requests), the sign-in that follows, the wrong passwords in a row
# and the sign-in after them, the code step, the reset.
LOGIN_REQUESTS = 4
REQUEST_BOUND = (
    2 * ENUMERATION_PAIRS * LOGIN_REQUESTS
    + LOGIN_REQUESTS
    + PASSWORD_TRIES * LOGIN_REQUESTS
    + LOGIN_REQUESTS
    + LOGIN_REQUESTS
    + WRONG_CODES
    + 2
    + 4
)
# The SQL injection test of the sign-in: for each of two fields, the sign-in
# unattacked twice, a quote and its control, and each pause up to three times.
SQL_FIELDS = 2
SQL_SIGN_INS_PER_FIELD = 2 + 2 + len({d for d, _t, k in attacks._SQL_PAUSES if k == "text"}) + 4
SQL_REQUEST_BOUND = SQL_FIELDS * SQL_SIGN_INS_PER_FIELD * LOGIN_REQUESTS
# A sign-in that takes this much longer for a name that exists, and this many
# times as long, is worth a person's look.
SLOWER_BY_SECONDS = 0.4
SLOWER_BY_FACTOR = 3.0


@dataclass(frozen=True)
class ResetTest:
    """The one reset test a target's settings ask for: the form's address,
    the field the account goes in, how it is sent, and the account."""

    url: str
    field: str
    account: str
    as_json: bool = False


def reset_of(settings: TargetScanSettings) -> ResetTest | None:
    """The reset test a target's settings ask for, or None: unasked, no
    reset form is sent."""
    if not settings.has_reset_test:
        return None
    return ResetTest(
        settings.reset_url, settings.reset_field, settings.reset_account, settings.reset_json
    )


@dataclass(frozen=True)
class _Answer:
    status: int
    led_to: str
    shape: str
    said: str
    seconds: float


def _say(client: ScopedHttpClient, text: str) -> None:
    attacks.state_of(client).note(_CLASS, text)


def _words(text: str) -> str:
    """What a person reads of an answer: its text without markup or script."""
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return " ".join(unescape(text).split())


def _shape_of(text: str, names: Sequence[str]) -> str:
    """An answer's text with what changes from one asking to the next taken
    out — the names that were sent, tokens, numbers — as a digest."""
    out = text
    for name in sorted({n for n in names if n}, key=len, reverse=True):
        out = re.sub(re.escape(name), "<name>", out, flags=re.IGNORECASE)
    out = re.sub(r"[0-9A-Fa-f]{16,}|[A-Za-z0-9_\-]{32,}", "<token>", out)
    out = re.sub(r"\d{3,}", "<n>", out)
    return hashlib.sha256(" ".join(out.split()).encode()).hexdigest()


def _said(text: str, names: Sequence[str]) -> str:
    """The sentence of an answer that speaks of signing in, for the evidence:
    the application's own words, with the names that were sent taken out."""
    words = _words(text) if "<" in text else text
    if text.lstrip().startswith(("{", "[")):
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            for key in ("message", "error", "detail", "msg", "status"):
                if isinstance(doc.get(key), str):
                    words = doc[key]
                    break
    for name in names:
        if name:
            words = re.sub(re.escape(name), "<name>", words, flags=re.IGNORECASE)
    hit = re.search(
        r"[^.!?]{0,80}(?:user|account|e-?mail|password|incorrect|invalid|exist|found|"
        r"wrong|unknown|sent|reset)[^.!?]{0,80}",
        words,
        re.IGNORECASE,
    )
    return (hit.group(0) if hit else words)[:160].strip()


def _made_up(like: str) -> str:
    """A user name nobody has, of the kind the real one is."""
    mark = secrets.token_hex(5)
    return f"riftscope-{mark}@example.invalid" if "@" in like else f"riftscope{mark}"


def _wrong_sign_in(
    client: ScopedHttpClient, spec: AuthSpec, base_url: str, user: str, label: str
) -> _Answer | None:
    """One sign-in as ``user`` with a password nobody has, and how it was
    answered. None where it could not be sent."""
    fields = dict(spec.login_fields)
    fields[spec.username_field] = user
    fields[spec.password_field] = "Rs!" + secrets.token_hex(8)
    # No code is sent with a password that is wrong: the question is asked
    # of the step that takes the name and the password.
    wrong = replace(spec, login_fields=fields, totp_secret="", secrets=())
    session = AuthSession(wrong, base_url)
    began = time.monotonic()
    try:
        client.sign_in(session, label)
    except AuthError:
        pass
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None
    else:
        # Signed in with a password made up a moment ago: nothing can be
        # told from an answer like that, and it is its own trouble.
        _say(
            client,
            "a sign-in with a made-up password was not refused — the logged-in check may "
            "not tell signed in from not; enumeration was not judged",
        )
        return None
    took = time.monotonic() - began
    if session.answered is None:
        return None
    status, led_to, text = session.answered
    names = (user,)
    return _Answer(status, urlsplit(led_to).path, _shape_of(text, names), _said(text, names), took)


def _alike(answers: Sequence[_Answer]) -> bool:
    return len({(a.status, a.led_to, a.shape) for a in answers}) == 1


def _signs_in(client: ScopedHttpClient, account: Account, base_url: str) -> bool | None:
    spec = getattr(account.session, "spec", None)
    if spec is None or not spec.is_form:
        return None
    fresh = AuthSession(spec, base_url)
    try:
        client.sign_in(fresh, f"{account.label} (signing in again)")
    except AuthError:
        return False
    except (EgressDenied, RequestFailed):
        return None
    return True


def _form_accounts(accounts: Sequence[Account]) -> list[Account]:
    """The accounts the scan signs in itself with a form or a JSON login,
    the lowest-ranked first and the scan's own last."""
    usable = [
        a
        for a in accounts
        if getattr(getattr(a.session, "spec", None), "is_form", False)
        and a.session is not None
        and a.session.spec.username_field
        and a.session.spec.password_field
        and a.name
        # A sign-in that needs a code a person types is not signed in again
        # and again by a class: each time would wait for a person, and one
        # that nobody answered would read as an account that was locked.
        and not getattr(a.session.spec, "code_from_person", False)
    ]
    return sorted(usable, key=lambda a: (a.own, a.rank))


# How the titles of this module's findings begin (held to the code by
# tests/test_retest_plans.py). A retest plan is aimed at one place, and these
# tests take the sign-in as a whole: none is made for one of these
# (app/scanning/retest_plans.py).
_TITLES = (
    "Sign-in tells an existing user name",
    "Sign-in takes longer for a user name",
    "Sign-in does not limit wrong passwords",
    "One-time code is not checked",
    "One-time code can be tried again",
    "Password reset tells an existing account",
    "SQL injection in the sign-in's field",
    "Sign-in field '",
)


def files(title: str) -> bool:
    """Whether a finding of that title is one of this module's."""
    return title.startswith(_TITLES)


def check(
    client: ScopedHttpClient,
    base_url: str,
    accounts: Sequence[Account],
    *,
    reset: ResetTest | None = None,
) -> Iterator[RawFinding]:
    """Every sign-in test this target can be given. Refused without the
    destructive authorization by the transport."""
    for rf in _check(client, base_url, accounts, reset):
        rf.test_class = _CLASS.value
        yield rf


def _check(
    client: ScopedHttpClient,
    base_url: str,
    accounts: Sequence[Account],
    reset: ResetTest | None,
) -> Iterator[RawFinding]:
    usable = _form_accounts(accounts)
    if usable:
        yield from _enumeration(client, base_url, usable[0])
    else:
        _say(
            client,
            "the sign-in was not tested for telling user names apart: no account of the "
            "target signs in with a form or a JSON login the scan sends itself",
        )
    further = [a for a in usable if not a.own]
    if further:
        yield from _password_limit(client, base_url, further[0])
    elif usable:
        _say(
            client,
            "whether the sign-in limits wrong passwords for one account was not tested: the "
            "target has no further account that signs in with a form, and the scan's own is "
            "not sent wrong passwords in a row",
        )
    coded = [
        a
        for a in usable
        if a.session is not None
        and a.session.spec.totp_secret
        and a.session.spec.totp_step == "next"
    ]
    if coded:
        yield from _code_limit(client, base_url, coded[0])
    if reset is not None:
        yield from _reset(client, base_url, reset)


# ── User names ───────────────────────────────────────────────────────────────


def _enumeration(client: ScopedHttpClient, base_url: str, account: Account) -> Iterator[RawFinding]:
    assert account.session is not None  # noqa: S101 — _form_accounts
    spec = account.session.spec
    real = str(spec.login_fields.get(spec.username_field) or account.name)
    nobody = _made_up(real)
    unknown: list[_Answer] = []
    known: list[_Answer] = []
    for _pair in range(ENUMERATION_PAIRS):
        for user, into in ((nobody, unknown), (real, known)):
            answer = _wrong_sign_in(client, spec, base_url, user, "a wrong sign-in")
            if answer is None:
                _say(client, "a wrong sign-in could not be sent: user names were not judged")
                return
            into.append(answer)
    attacks.state_of(client).ran(_CLASS, "wrong_passwords")
    # The account that was sent wrong passwords is signed in once, properly.
    still = _signs_in(client, account, base_url)
    locked = ""
    if still is False:
        locked = (
            f" AFTER {ENUMERATION_PAIRS} WRONG PASSWORDS THE ACCOUNT '{account.label}' NO "
            "LONGER SIGNS IN: it may be locked."
        )
        _say(client, locked.strip())
    path = urlsplit(spec.login_url).path or "/"
    if _alike(unknown) and _alike(known) and not _alike([unknown[0], known[0]]):
        a, b = unknown[0], known[0]
        how = (
            f"HTTP {a.status} against HTTP {b.status}"
            if a.status != b.status
            else f"it leads to {a.led_to} against {b.led_to}"
            if a.led_to != b.led_to
            else "the text of the answer differs"
        )
        yield RawFinding(
            title="Sign-in tells an existing user name from one that does not exist",
            description=(
                f"The sign-in at {path} answers a wrong password differently for a user name "
                f"that exists than for one that does not ({how}), {ENUMERATION_PAIRS} times "
                "out of as many. Whoever asks learns which names are accounts: a list to "
                "guess passwords for, to send phishing to, or to lock out. A sign-in should "
                "answer every failure alike, in what it says, where it leads and how long it "
                "takes." + locked
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cwe="CWE-204",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param=spec.username_field,
            evidence=(
                f"A wrong password for a user name that does not exist -> HTTP {a.status}"
                f", leading to {a.led_to or '/'}: “{a.said}”\n"
                f"A wrong password for the account '{account.label}' -> HTTP {b.status}"
                f", leading to {b.led_to or '/'}: “{b.said}”\n"
                f"Each {ENUMERATION_PAIRS} times, turn about, and each time the same."
            ),
            check="brute_force.user_enumeration",
        )
        return
    slow = statistics.median(k.seconds for k in known)
    fast = statistics.median(u.seconds for u in unknown)
    if (
        _alike([*unknown, *known])
        and slow - fast >= SLOWER_BY_SECONDS
        and slow >= fast * SLOWER_BY_FACTOR
    ):
        yield RawFinding(
            title="Sign-in takes longer for a user name that exists",
            description=(
                f"The sign-in at {path} answers a wrong password alike for a user name that "
                "exists and one that does not, but took about "
                f"{slow:.1f} s for the first and {fast:.1f} s for the second, "
                f"{ENUMERATION_PAIRS} times each. A password is usually only hashed for an "
                "account that exists, and the time shows. Three measurements over a network "
                "are a lead for a person to confirm, not a finding." + locked
            ),
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            cwe="CWE-208",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param=spec.username_field,
            evidence=(
                f"Median of {ENUMERATION_PAIRS} wrong sign-ins: {fast:.2f} s for a user name "
                f"that does not exist, {slow:.2f} s for the account '{account.label}'."
            ),
            check="brute_force.user_enumeration_by_timing",
        )


# ── Wrong passwords in a row ─────────────────────────────────────────────────


def _password_limit(
    client: ScopedHttpClient, base_url: str, account: Account
) -> Iterator[RawFinding]:
    """Ten wrong passwords for one further account, then the right one."""
    assert account.session is not None  # noqa: S101 — _form_accounts
    spec = account.session.spec
    real = str(spec.login_fields.get(spec.username_field) or account.name)
    path = urlsplit(spec.login_url).path or "/"
    answers: list[_Answer] = []
    for tried in range(1, PASSWORD_TRIES + 1):
        answer = _wrong_sign_in(client, spec, base_url, real, "a wrong password in a row")
        if answer is None:
            _say(
                client,
                f"a wrong password for '{account.label}' could not be sent after "
                f"{tried - 1}: whether the sign-in limits them was not judged",
            )
            return
        answers.append(answer)
        attacks.state_of(client).ran(_CLASS, "lockout")
        refusing = answer.status == 429 or bool(attacks._REFUSING.search(answer.said))
        if refusing or not _alike([answers[0], answer]):
            # It answers differently now: a limit, of whatever kind. Whether
            # the account is locked by it is what the sign-in below shows.
            still = _signs_in(client, account, base_url)
            _say(
                client,
                f"the sign-in at {path} began to answer differently after {tried} wrong "
                f"password(s) for '{account.label}' (HTTP {answer.status}): it limits them"
                + (
                    f". THE ACCOUNT '{account.label}' NO LONGER SIGNS IN: it may be locked, "
                    "and the run cannot unlock it"
                    if still is False
                    else ""
                ),
            )
            return
    still = _signs_in(client, account, base_url)
    if still is None:
        _say(client, f"'{account.label}' could not be signed in again: the limit was not judged")
        return
    if still is False:
        _say(
            client,
            f"AFTER {PASSWORD_TRIES} WRONG PASSWORDS THE ACCOUNT '{account.label}' NO LONGER "
            "SIGNS IN, though each was answered like the first: the sign-in limits them "
            "without saying so, and the account may be locked. The run cannot unlock it",
        )
        return
    first = answers[0]
    yield RawFinding(
        title="Sign-in does not limit wrong passwords for one account",
        description=(
            f"The sign-in at {path} was sent {PASSWORD_TRIES} wrong passwords in a row for "
            f"the account '{account.label}'. Each was answered the way the first was — none "
            "slowed, refused or met with a challenge — and the right password was then "
            "taken as before. Nothing limits guessing at an account's password: not a lock, "
            "not a pause that grows, not a limit per address. Whoever knows a user name can "
            "try passwords at whatever rate the server answers. More attempts than these "
            "may still trip a limit; these ten did not."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-307",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        endpoint=path,
        param=spec.username_field,
        evidence=(
            f"{PASSWORD_TRIES} wrong passwords for the account '{account.label}' -> each "
            f"HTTP {first.status}"
            + (f", leading to {first.led_to}" if first.led_to else "")
            + f": “{first.said}”\nThe right password after them -> signed in."
        ),
        remediation=(
            "Limit failed sign-ins per account and per address: a pause that grows with "
            "each failure, a challenge after a few, and an alert to the account's owner. "
            "Prefer a pause to a hard lock, which lets anyone lock an account out."
        ),
        check="brute_force.no_limit_for_one_account",
    )


# ── One-time codes ───────────────────────────────────────────────────────────


def _wrong_codes(secret: str, digits: int, count: int) -> list[str]:
    """Codes that are not the right one now, a moment ago or a moment on."""
    now = time.time()
    right = {totp.code(secret, now + shift, digits) for shift in (-60, -30, 0, 30, 60)}
    out: list[str] = []
    while len(out) < count:
        code = "".join(secrets.choice("0123456789") for _ in range(digits))
        if code not in right and code not in out:
            out.append(code)
    return out


def _code_limit(client: ScopedHttpClient, base_url: str, account: Account) -> Iterator[RawFinding]:
    assert account.session is not None  # noqa: S101 — check()
    spec = account.session.spec
    path = urlsplit(spec.totp_url or spec.login_url).path or "/"
    half = AuthSession(spec, base_url)
    try:
        client.sign_in(half, f"{account.label} (at its code step)", without_code=True)
    except (AuthError, EgressDenied, RequestFailed):
        _say(client, f"'{account.label}' could not be signed in up to its one-time code")
        return
    if not half.at_code_step:
        _say(client, f"the login of '{account.label}' did not stop at a code step")
        return
    attacks.state_of(client).ran(_CLASS, "code_step")
    wrong = _wrong_codes(spec.totp_secret, spec.totp_digits, WRONG_CODES)
    for refused, code in enumerate(wrong, start=1):
        try:
            taken, _why = client.send_code(half, code)
        except (EgressDenied, RequestFailed):
            _say(client, "a wrong one-time code could not be sent: the limit was not judged")
            return
        if taken:
            yield RawFinding(
                title="One-time code is not checked",
                description=(
                    f"The login of '{account.label}' asks for a one-time code at {path}, and "
                    "took one that was made up. The second factor adds nothing: the password "
                    "alone signs in."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.MEDIUM,
                cwe="CWE-304",
                owasp_category="A07:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                endpoint=path,
                param=spec.totp_field,
                evidence=(
                    f"After {refused - 1} wrong code(s) were refused, a code that is not the "
                    "account's was taken by the code step."
                ),
                check="brute_force.one_time_code_not_checked",
            )
            return
        status, _led, text = half.answered or (0, "", "")
        if status == 429 or attacks._REFUSING.search(_words(text)) or not half.at_code_step:
            _say(
                client,
                f"the code step of '{account.label}' stopped taking codes after {refused} "
                "wrong one(s): it limits attempts",
            )
            return
    # Ten were refused alike. Is the right one still taken?
    try:
        taken, _why = client.send_code(half, None)
    except (EgressDenied, RequestFailed):
        return
    if not taken:
        _say(
            client,
            f"after {WRONG_CODES} wrong codes the code step of '{account.label}' did not take "
            "the right one either: it limits attempts (or a code is good once and had been used)",
        )
        return
    yield RawFinding(
        title="One-time code can be tried again without limit",
        description=(
            f"The login of '{account.label}' asks for a one-time code at {path}. In one "
            f"login, {WRONG_CODES} wrong codes were each refused and the right one was then "
            "still taken: nothing counts the attempts. A six-digit code has a million "
            "values; with the password in hand the code can be guessed within its login. "
            "The step should end the login after a few wrong codes and slow the account "
            "down after a few such logins."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-307",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        endpoint=path,
        param=spec.totp_field,
        evidence=(
            f"{WRONG_CODES} wrong codes in one login, each refused; then the account's own "
            "code, taken."
        ),
        check="brute_force.one_time_code_no_limit",
    )


# ── Password reset ───────────────────────────────────────────────────────────


def _ask(
    client: ScopedHttpClient,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> ScopedResponse | None:
    try:
        return client.request(method, url, headers, body=body, anonymous=True)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _reset_once(
    client: ScopedHttpClient, test: ResetTest, url: str, name: str
) -> tuple[_Answer, ScopedResponse] | None:
    """The reset form sent for one name, as a visitor sends it: its page read
    first for what it carries hidden (a token), then the form."""
    post_url, fields = url, {test.field: name}
    if not test.as_json:
        page = _ask(client, "GET", url)
        if page is not None and page.status < 400:
            form = auth._form_with(auth._read_forms(page.text or ""), test.field)
            if form is not None:
                fields = {**auth._submitted_fields(form.inputs), **fields}
                post_url = auth._form_action(form, url, url) or url
    if test.as_json:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        body = json.dumps(fields).encode()
    else:
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        body = urlencode(fields).encode()
    began = time.monotonic()
    resp = _ask(client, "POST", post_url, headers, body)
    if resp is None:
        return None
    led_to = urlsplit(resp.headers.get("location", "")).path
    text = resp.text or ""
    return (
        _Answer(
            resp.status,
            led_to,
            _shape_of(text, (name,)),
            _said(text, (name,)),
            time.monotonic() - began,
        ),
        resp,
    )


def _reset(client: ScopedHttpClient, base_url: str, test: ResetTest) -> Iterator[RawFinding]:
    url = urljoin(base_url.rstrip("/") + "/", test.url.lstrip("/"))
    path = urlsplit(url).path or "/"
    unknown = _reset_once(client, test, url, _made_up(test.account))
    known = _reset_once(client, test, url, test.account) if unknown is not None else None
    if unknown is None or known is None:
        _say(client, f"the reset form at {path} could not be sent: it was not judged")
        return
    attacks.state_of(client).ran(_CLASS, "reset_form")
    _say(
        client,
        f"the reset form at {path} was sent once for the account the target's settings "
        "name: one mail was asked for, to that account",
    )
    (a, a_resp), (b, b_resp) = unknown, known
    if (a.status, a.led_to, a.shape) == (b.status, b.led_to, b.shape):
        return
    yield RawFinding(
        title="Password reset tells an existing account from one that does not exist",
        description=(
            f"The reset form at {path} answers differently for an account that exists than "
            "for a name that does not. Whoever asks learns which names are accounts, without "
            "signing in and without the account's owner doing anything. A reset should "
            "answer alike whoever is named — “if that account exists, a mail was sent” — and "
            "say the rest in the mail. This was asked once for each: a person confirms it."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-204",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        endpoint=path,
        param=test.field,
        evidence=(
            f"For a name that does not exist -> HTTP {a.status}: “{a.said}”\n"
            f"For the account the target's settings name -> HTTP {b.status}: “{b.said}”"
        ),
        proof=exchanges.proof(b_resp, "for the account that exists")
        + exchanges.compared(a_resp, "for a name that does not exist"),
        check="brute_force.reset_enumeration",
    )


# ── SQL injection at the sign-in ─────────────────────────────────────────────


@dataclass(frozen=True)
class _Raw:
    status: int
    text: str
    ms: int


def _attempt(
    client: ScopedHttpClient, spec: AuthSpec, base_url: str, user: str, password: str
) -> _Raw | None:
    """One sign-in with ``user`` and ``password`` as they are given, and what
    the sign-in answered. None where it could not be sent — or was taken."""
    fields = dict(spec.login_fields)
    fields[spec.username_field] = user
    fields[spec.password_field] = password
    wrong = replace(spec, login_fields=fields, totp_secret="", secrets=())
    session = AuthSession(wrong, base_url)
    began = time.monotonic()
    try:
        client.sign_in(session, "a sign-in as a user that does not exist")
    except AuthError:
        pass
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None
    else:
        return None  # signed in: not a sign-in to write anything into
    took = int((time.monotonic() - began) * 1000)
    if session.answered is None:
        return None
    status, _led_to, text = session.answered
    return _Raw(status, text, took)


def check_sql(
    client: ScopedHttpClient, base_url: str, accounts: Sequence[Account]
) -> Iterator[RawFinding]:
    """The SQL injection class, at the target's own sign-in. Refused without
    the destructive authorization by the transport."""
    cls = DestructiveClass.ACTIVE_SQL_INJECTION
    usable = _form_accounts(accounts)
    if not usable:
        attacks.state_of(client).note(
            cls,
            "the target's own sign-in was not tested: no account of the target signs in "
            "with a form or a JSON login the scan sends itself",
        )
        return
    # Any of them will do: it is the login that is asked, not the account.
    holder = usable[-1]
    assert holder.session is not None  # noqa: S101 — _form_accounts
    spec = holder.session.spec
    real = str(spec.login_fields.get(spec.username_field) or holder.name)
    for field in (spec.username_field, spec.password_field):
        finding = _sql_field(client, spec, base_url, field, real)
        if finding is not None:
            finding.test_class = cls.value
            yield finding
            return  # one is enough: the query is the same one


def _sql_field(
    client: ScopedHttpClient, spec: AuthSpec, base_url: str, field: str, real: str
) -> RawFinding | None:
    cls = DestructiveClass.ACTIVE_SQL_INJECTION
    path = urlsplit(spec.login_url).path or "/"
    nobody = _made_up(real)
    secret = "Rs!" + secrets.token_hex(8)
    in_name = field == spec.username_field

    def send(written: str) -> _Raw | None:
        return _attempt(
            client,
            spec,
            base_url,
            nobody + written if in_name else nobody,
            secret if in_name else secret + written,
        )

    first = send("")
    second = send("") if first is not None else None
    if first is None or second is None:
        attacks.state_of(client).note(
            cls, f"a sign-in as a user that does not exist could not be sent to {path}"
        )
        return None
    from app.scanning import reflection

    def finding(how: str, evidence: str, *, proven: bool) -> RawFinding:
        return RawFinding(
            title=f"SQL injection in the sign-in's field '{field}'"
            if proven
            else f"Sign-in field '{field}' causes a database error (possible SQL injection)",
            description=(
                f"What is typed into '{field}' at the sign-in {path} is placed into the text "
                "of a database query. " + how + " A sign-in whose query can be written into "
                "is commonly one that signs in without a password. That was not tried: every "
                "request here was a failed sign-in for a user that does not exist."
            ),
            severity=Severity.CRITICAL if proven else Severity.HIGH,
            confidence=Confidence.HIGH if proven else Confidence.MEDIUM,
            cwe="CWE-89",
            owasp_category="A03:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            if proven
            else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            endpoint=path,
            param=field,
            evidence=evidence,
            check="active_sql_injection.in_sign_in_field",
        )

    # A quote, and two: a value with two is a text value again, and a query
    # that broke on one and holds with two was broken by the quote.
    suspected: RawFinding | None = None
    broken = send("'")
    if broken is not None and reflection.database_error(first.text) is None:
        error = reflection.database_error(broken.text)
        whole = send("''") if error is not None else None
        if (
            error is not None
            and whole is not None
            and reflection.database_error(whole.text) is None
        ):
            suspected = finding(
                f"A quote in it made the sign-in answer with a syntax error from {error[0]}, "
                "which it does not answer with otherwise — nor with two quotes, which a "
                "database reads as one inside the value. A pause written into the value was "
                "not taken, so what can be done with it was not shown: a human must confirm.",
                f"A sign-in at {path} with a quote after the {field} -> HTTP {broken.status}"
                f"\n{error[1]}\nwith two quotes -> HTTP {whole.status}, and no such error",
                proven=False,
            )

    if attacks._can_wait(client):
        usual_ms = max(first.ms, second.ms)
        wait = attacks.DELAY_SECONDS

        def took(resp: _Raw | None) -> bool:
            return resp is not None and resp.ms >= usual_ms + wait * 900

        for database, tail, kind in attacks._SQL_PAUSES:
            if kind != "text":
                continue
            slow = send(tail.format(d=wait))
            if not took(slow):
                continue
            quick = send(tail.format(d=0))
            again = send(tail.format(d=wait))
            if quick is not None and quick.ms < usual_ms + wait * 500 and took(again):
                assert slow is not None and again is not None  # noqa: S101 — took()
                return finding(
                    f"A pause written into it in {database}'s syntax is taken by the "
                    "database: the sign-in answered that much later, twice, and at once when "
                    "the pause asked for was zero. Whoever can make the database wait can "
                    "ask it anything, one answer at a time. Nothing was read from it.",
                    f"A sign-in at {path} with a pause of {wait} s after the {field} -> "
                    f"answered after {slow.ms} ms and {again.ms} ms; with a pause of 0 after "
                    f"{quick.ms} ms; unattacked after {usual_ms} ms",
                    proven=True,
                )
    return suspected
