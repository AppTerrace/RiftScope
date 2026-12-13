"""The sign-in as the scan's browser saw it: an authorization request read,
and — with both keys, at the target's own endpoint — asked again with
another return address.

A login the scan's browser signs in to (app/scanning/auth.py,
``_browser_login``) often passes through a single sign-on: the application
sends the browser to an authorization endpoint (OAuth 2, OpenID Connect) and
is sent back with a code. Every request of that passes the scan's client
(app/scanning/render.py, ``_answer``), which is where its **trace** is
written — for requests to the target's own host and to the sign-in hosts
its login names, and to nothing else: the address without its query, the
*names* of the query's parameters, and never a value. One value is kept as a
word from a fixed list: what ``response_type`` asks for (``code``,
``token``, ``id_token``), which is the protocol's, not anyone's secret.

**Read, nothing sent** (:func:`read`; part of the session check). An
authorization request — one that carries ``response_type`` and
``client_id`` — is a lead where

  - it carries neither ``state`` nor ``code_challenge``: nothing ties the
    answer to the browser that asked, so a sign-in can be started by
    somebody else and finished by the victim;
  - its ``response_type`` asks for a token (the implicit flow): the access
    token comes back in the address;
  - it asks for a code without ``code_challenge`` and the page's own script
    then redeems the code at a token endpoint: a client that runs in the
    browser keeps no secret, and nothing else ties the code to it.

**Asked again** (:func:`ask_again`; both keys, and only where the
authorization endpoint is on the target's own host). The request the
browser made is sent twice more by GET, *with no session* and with
``prompt=none`` — so that no code can be issued for it — once with
``redirect_uri`` at another host (the callback listener's where one is
configured, else a name that cannot exist) and once at a path beside the
client's own. An endpoint that holds ``redirect_uri`` to what the client
registered answers with an error page of its own. One that answers with a
redirect that leaves for the address it was handed would send a signed-in
visitor's code there. Judged by where the redirect leads, never by a status
alone; the redirect is not followed.

A finding names the endpoint and the parameters by name. It holds no value
of a parameter but the address the scan itself wrote.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator, Sequence
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.enums import Confidence, Severity
from app.scanning import exchanges
from app.scanning.access_matrix import Account
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

# How much of a sign-in is traced, and of one request's parameter names.
MAX_TRACE = 60
MAX_NAMES = 24
MAX_NAME_LENGTH = 40
# Authorization requests of one sign-in that are kept to be asked again, and
# what asking one again takes: another host, and a path beside the client's.
MAX_KEPT_REQUESTS = 2
REQUESTS_PER_ENDPOINT = 2
REQUEST_BOUND = MAX_KEPT_REQUESTS * REQUESTS_PER_ENDPOINT

# What ``response_type`` may say: the words of the protocol.
_RESPONSE_WORDS = frozenset({"code", "token", "id_token", "none"})
_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,40}$")
# A host that cannot exist: where no callback listener is configured.
ELSEWHERE = "riftscope-oob.example"

_LOW_FORGED = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"
_LOW_READ = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
_MEDIUM = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"
_HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"


# ── The trace ────────────────────────────────────────────────────────────────


def traced(method: str, url: str, kind: str = "", nav: bool = False) -> dict[str, Any] | None:
    """One request of a sign-in as the trace keeps it: where it went, without
    its query, and the names of the query's parameters. No value is kept but
    ``response_type``'s, and that only as words of the protocol."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    pairs = parse_qsl(parts.query, keep_blank_values=True)[:200]
    names = sorted({name for name, _value in pairs if _NAME.match(name)})[:MAX_NAMES]
    asks = ""
    for name, value in pairs:
        words = value.lower().split()
        if name == "response_type" and words and all(w in _RESPONSE_WORDS for w in words):
            asks = " ".join(sorted(set(words)))
    return {
        "method": str(method).upper()[:10],
        "at": f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"[:300],
        "names": names,
        "kind": str(kind)[:20],
        "nav": bool(nav),
        "response_type": asks,
    }


def is_authorization(entry: dict[str, Any]) -> bool:
    names = entry.get("names") or ()
    return entry.get("method") == "GET" and "response_type" in names and "client_id" in names


def clean(trace: Any) -> list[dict[str, Any]]:
    """A trace as it was handed over, held again to its shape: nothing but
    what :func:`traced` writes is kept."""
    out: list[dict[str, Any]] = []
    for entry in trace if isinstance(trace, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("at"), str):
            continue
        names = entry.get("names")
        asks = str(entry.get("response_type") or "")
        out.append(
            {
                "method": str(entry.get("method") or "")[:10],
                "at": entry["at"].split("?", 1)[0].split("#", 1)[0][:300],
                "names": sorted(
                    {
                        str(n)
                        for n in (names if isinstance(names, list) else [])
                        if _NAME.match(str(n))
                    }
                )[:MAX_NAMES],
                "kind": str(entry.get("kind") or "")[:20],
                "nav": entry.get("nav") is True,
                "response_type": asks if all(w in _RESPONSE_WORDS for w in asks.split()) else "",
            }
        )
        if len(out) >= MAX_TRACE:
            break
    return out


# ── Read, nothing sent ───────────────────────────────────────────────────────


def _redeemed_by_the_page(trace: Sequence[dict[str, Any]], after: int) -> str:
    """The token endpoint the page's own script asked after the
    authorization request ("" where it asked none): a request a script made
    (fetch, XHR) by POST to an address whose last part is ``token``."""
    for entry in trace[after + 1 :]:
        path = urlsplit(str(entry.get("at") or "")).path.rstrip("/").lower()
        if (
            entry.get("method") == "POST"
            and entry.get("kind") in ("fetch", "xhr")
            and (path.endswith("/token") or path.endswith("/oauth2/token"))
        ):
            return str(entry["at"])
    return ""


def _where(at: str, base_url: str) -> str:
    """An endpoint as a finding names it: its path on the target's own host,
    its whole address elsewhere."""
    parts, own = urlsplit(at), urlsplit(base_url)
    if (parts.scheme, parts.netloc) == (own.scheme, own.netloc):
        return parts.path or "/"
    return at[:200]


def read(account: Account, base_url: str) -> Iterator[RawFinding]:
    """What the trace of ``account``'s browser sign-in shows of its
    authorization request. Nothing is sent."""
    session = account.session
    trace = list(getattr(session, "sign_in_trace", None) or [])
    seen: set[str] = set()
    for index, entry in enumerate(trace):
        if not is_authorization(entry) or entry["at"] in seen:
            continue
        seen.add(entry["at"])
        names = list(entry.get("names") or [])
        asks = str(entry.get("response_type") or "").split()
        where = _where(entry["at"], base_url)
        shown = (
            f"the sign-in of '{account.label}' in the scan's browser asked GET {entry['at']} "
            f"with the parameters: {', '.join(names)}"
        )
        common: dict[str, Any] = {
            "confidence": Confidence.MEDIUM,
            "owasp_category": "A07:2021",
            "endpoint": where,
        }
        if "state" not in names and "code_challenge" not in names:
            yield RawFinding(
                title="Sign-in's authorization request carries neither state nor a code challenge",
                description=(
                    "The application starts its single sign-on with an authorization request "
                    "that carries no state parameter and no code_challenge. Nothing ties the "
                    "answer that comes back to the browser that asked: somebody else can "
                    "start a sign-in with their own account and have a victim's browser "
                    "finish it, so that the victim works in the attacker's account without "
                    "knowing. This is a lead, read off the requests the scan's browser made "
                    "— nothing was sent to test it."
                ),
                severity=Severity.LOW,
                cwe="CWE-352",
                cvss_vector=_LOW_FORGED,
                param="state",
                evidence=shown + "\nneither state nor code_challenge is among them",
                **common,
                check="session_management.sso_no_state_or_challenge",
            )
        if "token" in asks:
            yield RawFinding(
                title="Sign-in uses the implicit flow: the access token comes back in the address",
                description=(
                    "The application's authorization request asks for a token directly "
                    f"(response_type: {' '.join(asks)}). The access token then comes back in "
                    "the address the browser is sent to, where the browser's history, a "
                    "script on the page and whatever the page links to can read it, and "
                    "nothing ties it to the client that asked. Current guidance (RFC 9700) "
                    "is to ask for a code, with a code challenge. This is a lead, read off "
                    "the requests the scan's browser made."
                ),
                severity=Severity.LOW,
                cwe="CWE-522",
                cvss_vector=_LOW_READ,
                param="response_type",
                evidence=shown + f"\nresponse_type asks for: {' '.join(asks)}",
                **common,
                check="session_management.sso_implicit_flow",
            )
        redeemed = _redeemed_by_the_page(trace, index)
        if "code" in asks and "token" not in asks and "code_challenge" not in names and redeemed:
            yield RawFinding(
                title="Sign-in redeems its code in the browser without a code challenge (PKCE)",
                description=(
                    "The application asks for an authorization code without a code_challenge, "
                    "and the page's own script then redeems that code at the token endpoint. "
                    "A client that runs in the browser can keep no secret, so nothing but "
                    "the code itself is needed to redeem it: whoever sees the code — in a "
                    "redirect, a log, a referrer — signs in as the person it was issued for. "
                    "A code challenge (PKCE) ties the code to the browser that asked. This "
                    "is a lead, read off the requests the scan's browser made."
                ),
                severity=Severity.MEDIUM,
                cwe="CWE-294",
                cvss_vector=_MEDIUM,
                param="code_challenge",
                evidence=(
                    shown + "\ncode_challenge is not among them; afterwards the page's script sent "
                    f"POST {redeemed}"
                ),
                **common,
                check="session_management.sso_code_without_pkce",
            )


# ── Asked again, with both keys ──────────────────────────────────────────────


def _with(url: str, **changed: str) -> str:
    """``url`` with some of its parameters set — and a state and a nonce of
    this request's own, so that nothing of the sign-in it was read from is
    sent again."""
    parts = urlsplit(url)
    pairs = [(n, v) for n, v in parse_qsl(parts.query, keep_blank_values=True) if n not in changed]
    fresh = {"state": secrets.token_hex(8), "nonce": secrets.token_hex(8)}
    pairs = [(n, fresh.get(n, v)) for n, v in pairs]
    return urlunsplit(parts._replace(query=urlencode([*pairs, *changed.items()]), fragment=""))


def _leads_to(resp: ScopedResponse | None, wanted: str) -> str:
    """The address a redirect leaves for where that is ``wanted`` — its host
    and, where ``wanted`` names one, its path. "" otherwise. The address is
    given without its query."""
    if resp is None or not 300 <= resp.status < 400:
        return ""
    location = (resp.headers.get("location") or "").strip().replace("\\", "/")
    if location.startswith("//"):
        location = "https:" + location
    try:
        got, want = urlsplit(location), urlsplit(wanted)
    except ValueError:
        return ""
    if (got.hostname or "").lower() != (want.hostname or "").lower() or not got.hostname:
        return ""
    if want.path not in ("", "/") and got.path != want.path:
        return ""
    return f"{got.scheme}://{got.netloc}{got.path}"


def _names_in(resp: ScopedResponse) -> str:
    location = resp.headers.get("location") or ""
    parts = urlsplit(location)
    pairs = parse_qsl(parts.query) + parse_qsl(parts.fragment)
    return ", ".join(sorted({n for n, _v in pairs if _NAME.match(n)})[:8])


def _send(client: ScopedHttpClient, url: str) -> ScopedResponse | None:
    try:
        return client.request("GET", url, anonymous=True)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _proof(resp: ScopedResponse) -> list[exchanges.Proof]:
    return exchanges.proof(resp, "asked with no session, and where it was sent", around="ocation")


def ask_again(
    client: ScopedHttpClient,
    base_url: str,
    account: Account,
    *,
    listener: str = "",
    said: list[str] | None = None,
) -> Iterator[RawFinding]:
    """The authorization request of ``account``'s sign-in, where its endpoint
    is the target's own, sent with ``redirect_uri`` at another host and at a
    path beside the client's. ``listener`` is the callback listener's public
    address ("" where none is configured). Only for a scan that holds both
    keys: the caller's to see to, and asked here once more."""
    if not getattr(getattr(client, "ctx", None), "allow_destructive", False):
        return
    session = account.session
    own = urlsplit(base_url)
    kept = [
        url
        for url in list(getattr(session, "authorization_requests", None) or [])[:MAX_KEPT_REQUESTS]
        if (urlsplit(url).scheme, urlsplit(url).netloc) == (own.scheme, own.netloc)
    ]
    for url in kept:
        parts = urlsplit(url)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        registered = params.get("redirect_uri", "")
        names = ", ".join(sorted(n for n in params if _NAME.match(n))[:MAX_NAMES])
        path = parts.path or "/"
        if not registered:
            if said is not None:
                said.append(
                    f"the authorization request at {path} names no redirect_uri: it was not "
                    "asked again with another"
                )
            continue
        host = (urlsplit(listener).hostname or "") if listener else ""
        elsewhere = f"https://{host or ELSEWHERE}/riftscope-{secrets.token_hex(4)}"
        resp = _send(client, _with(url, redirect_uri=elsewhere, prompt="none"))
        led = _leads_to(resp, elsewhere)
        if led and resp is not None:
            yield RawFinding(
                title="Authorization endpoint redirects to an address that is not the client's",
                description=(
                    f"The authorization endpoint at {path} was asked as the application's "
                    "own sign-in asks it, with redirect_uri changed to an address at another "
                    "host. It answered with a redirect to that address. The endpoint does "
                    "not hold redirect_uri to what the client registered: a link to it sends "
                    "a signed-in visitor's authorization code — or token — to whoever wrote "
                    "the link, who then signs in as them. The request carried no session and "
                    "asked for no prompt, so no code was issued for it: what the redirect "
                    "carried was the endpoint's own error."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                cwe="CWE-601",
                owasp_category="A01:2021",
                cvss_vector=_HIGH,
                endpoint=path,
                param="redirect_uri",
                evidence=(
                    f"GET {path} with the sign-in's own parameters ({names}), redirect_uri "
                    f"set to {elsewhere} and no session -> HTTP {resp.status}, Location: "
                    f"{led} (parameters: {_names_in(resp) or 'none'})"
                ),
                proof=_proof(resp),
                check="session_management.sso_redirect_to_other_site",
            )
            continue  # any address is taken: a path beside the client's says nothing more
        try:
            was = urlsplit(registered)
        except ValueError:
            continue
        if not was.hostname:
            continue
        beside = was.path.rsplit("/", 1)[0] + f"/riftscope-{secrets.token_hex(4)}"
        sibling = urlunsplit(was._replace(path=beside, query="", fragment=""))
        resp = _send(client, _with(url, redirect_uri=sibling, prompt="none"))
        led = _leads_to(resp, sibling)
        if led and resp is not None:
            yield RawFinding(
                title="Authorization endpoint redirects to a path beside the client's own",
                description=(
                    f"The authorization endpoint at {path} was asked as the application's "
                    "own sign-in asks it, with redirect_uri changed to another path of the "
                    "client's host. It answered with a redirect to that path. The endpoint "
                    "compares the host, or the start of the address, and not the address the "
                    "client registered: any page of that host that passes its address on — "
                    "an open redirect, a page that loads what its address names — can be "
                    "made to receive a visitor's authorization code. This is a lead: such a "
                    "page has to be found. No session was sent and no code was issued."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                cwe="CWE-601",
                owasp_category="A01:2021",
                cvss_vector=_MEDIUM,
                endpoint=path,
                param="redirect_uri (path)",
                evidence=(
                    f"GET {path} with the sign-in's own parameters ({names}), redirect_uri "
                    f"set to a path beside the client's ({beside}) and no session -> HTTP "
                    f"{resp.status}, Location: {led} (parameters: {_names_in(resp) or 'none'})"
                ),
                proof=_proof(resp),
                check="session_management.sso_redirect_to_other_path",
            )
