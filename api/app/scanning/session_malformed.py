"""A session that cannot be read: is it refused as no session is?

OWASP Top 10:2025 A10, "Mishandling of Exceptional Conditions", names the
weakness: CWE-636, "Not Failing Securely ('Failing Open')" — "When the
product encounters an error condition or failure, its design requires it to
fall back to a state that is less secure than other options that are
available, such as [...] using the most permissive access control
restrictions." A server reads a session from what a request carries: a
cookie, a bearer token, a header its settings name. Code that meets an error
while it reads one — a token that is not base64, a value longer than it
expects, nothing where something should be — and goes on as if the check had
passed serves whoever sent it as a signed-in account.

Part of the session check (app/scanning/session_checks.py), for one account
of the run whose logged-in check tells a session from none: its address,
asked with no session, is not the signed-in page. That address is asked once
with the account's session, then three times without it, with every
credential the session carries to that address — each cookie, the bearer
token, each header the target's settings name — replaced by:

  - nothing (``sid=``, ``Authorization: Bearer``);
  - a value no session holds (``riftscope-not-a-session``; for a token of
    three parts, three parts that are not base64);
  - :data:`OVERSIZED` characters.

An answer that is the signed-in page — with the account's marker text where
its login names one, and the very answer the session gets where it names
none — is a finding, once the address has been asked again with no session
and refused: a page that no longer tells a session from none says nothing of
a malformed one. A server that refuses the malformed request (401, a
redirect to the login, 400 or 431 for a header too long) shows nothing.

Nothing is sent but these GETs, and nothing is changed. Evidence names the
cookies and headers that were replaced and says in words what replaced them;
it holds no value of the session's.
"""

from __future__ import annotations

from collections.abc import Iterator

from app.enums import Confidence, Severity
from app.scanning import api_attacks, exchanges, session_checks
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthSession
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient, ScopedResponse

TITLE = "Signed-in page is served for a malformed session"
# The length of the longest value put in place of a credential.
OVERSIZED = 8192
# What replaces every credential, in the order sent, and how evidence says it.
_KINDS: tuple[tuple[str, str], ...] = (
    ("empty", "nothing"),
    ("foreign", "a value no session holds"),
    ("oversized", f"{OVERSIZED:,} characters"),
)
# The logged-in check with the session; each malformed request; the address
# asked again with no session where one was served; and the address asked
# with no session first, where no other part of the check asked it.
REQUEST_BOUND = 1 + len(_KINDS) + 1 + 1

_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"


def _value(kind: str, like: str) -> str:
    if kind == "empty":
        return ""
    if kind == "oversized":
        return "A" * OVERSIZED
    # Shaped like what it replaces where that is a token of three parts, so
    # that what reads it gets as far as decoding them.
    return "riftscope.not-a.token" if like.count(".") == 2 else "riftscope-not-a-session"


def carried(session: AuthSession, url: str) -> dict[str, str] | None:
    """The headers that carry ``session``'s credentials to ``url``. None
    where it carries none there, or carries one in the address itself (a key
    in the query), which this test does not replace."""
    sent_url, headers = session.decorate(url, {})
    if sent_url != url or not headers:
        return None
    return headers


def malformed(headers: dict[str, str], kind: str) -> dict[str, str]:
    """``headers`` with every credential they carry replaced by a value of
    ``kind``: each cookie by name, a bearer token after its scheme, any
    other header whole."""
    out: dict[str, str] = {}
    for name, value in headers.items():
        if name.lower() == "cookie":
            pairs = [p.split("=", 1) for p in value.split(";") if "=" in p]
            out[name] = "; ".join(
                f"{n.strip()}={_value(kind, v.strip())}" for n, v in pairs if n.strip()
            )
        elif name.lower() == "authorization" and " " in value.strip():
            scheme, _, token = value.strip().partition(" ")
            out[name] = f"{scheme} {_value(kind, token.strip())}".rstrip()
        else:
            out[name] = _value(kind, value)
    return out


def _named(headers: dict[str, str]) -> str:
    """What the credentials are called, for a finding: the cookies' names
    and the headers' — never a value."""
    names: list[str] = []
    for name, value in headers.items():
        if name.lower() == "cookie":
            cookies = [p.split("=", 1)[0].strip() for p in value.split(";") if "=" in p]
            names += [f"the cookie {c}" for c in cookies if c]
        elif name.lower() == "authorization":
            names.append(f"the {value.strip().partition(' ')[0] or 'Authorization'} token")
        else:
            names.append(f"the header {name}")
    return ", ".join(names)


def _served(
    session: AuthSession, resp: ScopedResponse | None, mine: ScopedResponse, url: str
) -> bool:
    """Whether ``resp`` is the account's signed-in page: as the session
    check judges one, and, where the login names no marker text, the very
    answer the session got."""
    if not session_checks._signed_in(session, resp, url) or resp is None:
        return False
    return bool(session.spec.logged_in_contains) or api_attacks._same_answer(resp, mine)


def check(
    client: ScopedHttpClient,
    signed: list[tuple[Account, AuthSession]],
    tells: dict[str, bool],
    setup: list[str],
) -> Iterator[RawFinding]:
    """For the first account of ``signed`` with a logged-in check that tells
    a session from none: whether that check serves the signed-in page to a
    request whose credentials are malformed."""
    usable = [(a, s) for a, s in signed if s.spec.logged_in_url]
    if not usable:
        setup.append(
            "whether a malformed session is refused was not tested: no account has a "
            "logged-in check, so nothing tells a signed-in page from a public one"
        )
        return
    for account, session in usable:
        url = session.spec.logged_in_url
        headers = carried(session, url)
        if headers is None:
            continue
        if not session_checks._check_tells(client, session, tells):
            public = session_checks._PUBLIC_CHECK.format(label=account.label)
            if public not in setup:  # the logout part may have said so already
                setup.append(public)
            return
        mine = session_checks._get(client, url, session=session)
        if mine is None or not session_checks._signed_in(session, mine, url):
            return
        for kind, said in _KINDS:
            sent = malformed(headers, kind)
            resp = session_checks._get(client, url, headers=sent)
            if resp is None or not _served(session, resp, mine, url):
                continue
            nobody = session_checks._get(client, url)
            if nobody is None or session_checks._signed_in(session, nobody, url):
                setup.append(
                    f"the logged-in check of '{account.label}' served the signed-in page to "
                    "a request with no session as well, at the end: whether a malformed "
                    "session is refused could not be told"
                )
                return
            yield _finding(account, session, url, headers, said, mine, resp, nobody)
            return
        return
    setup.append(
        "whether a malformed session is refused was not tested: the accounts' sessions "
        "carry nothing to their logged-in check that this test replaces (a key in the "
        "address is left alone)"
    )


def _finding(
    account: Account,
    session: AuthSession,
    url: str,
    headers: dict[str, str],
    said: str,
    mine: ScopedResponse,
    resp: ScopedResponse,
    nobody: ScopedResponse,
) -> RawFinding:
    path = session_checks._path(url)
    carriers = _named(headers)
    marker = session.spec.logged_in_contains
    how = (
        "the account's marker text is in it" if marker else "the answer is the one the session gets"
    )
    finding = RawFinding(
        title=TITLE,
        description=(
            f"The page that says who is signed in ({path}) refuses a request with no session, "
            f"and served the signed-in page of '{account.label}' to a request that carried "
            f"{said} in place of each of the session's credentials ({carriers}) — {how}. "
            "A server that cannot read a session and goes on as if it had passed its check "
            "fails open: whoever sends that request is taken for a signed-in account, without "
            "knowing anything of it. OWASP Top 10:2025 files this under A10, Mishandling of "
            "Exceptional Conditions (CWE-636, Not Failing Securely). The request carried "
            "nothing of the account's: only the scan's own made-up values."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe="CWE-636",
        owasp_category="A07:2021",
        cvss_vector=_CVSS,
        endpoint=path,
        param=carriers[:200],
        evidence=(
            f"GET {path} with the session -> HTTP {mine.status}, signed in; with no session "
            f"-> HTTP {nobody.status}, not signed in; with {said} in place of {carriers} -> "
            f"HTTP {resp.status}, signed in ({how})"
        ),
        remediation=(
            "Treat a session that cannot be read as no session: where decoding or checking a "
            "cookie or token fails for any reason — empty, malformed, too long, an exception "
            "in the library — refuse the request (401, or the login page) and log the error. "
            "Make the check deny by default: a request is let through only where a session "
            "was read and found valid, never because the code that reads it did not finish."
        ),
        check="session_management.malformed_session_accepted",
    )
    finding.proof = exchanges.proof(resp, f"the page asked with {said} as the session") + (
        exchanges.compared(mine, "the same page with the session")
        + exchanges.compared(nobody, "the same page with no session")
    )
    return finding
