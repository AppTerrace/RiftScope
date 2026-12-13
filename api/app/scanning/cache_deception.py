"""A page of an account, asked for under a name a cache would keep.

Part of the access matrix (app/scanning/access_matrix.py), with what that
check already has: the pages each account is shown, and what makes a page
that page. A cache in front of an application — a CDN, a reverse proxy —
keeps what looks static: an address that ends in ``.css``. An application
that ignores what follows a page's own path answers
``/account/anything.css`` with the account page. Put together, the page of
whoever follows such a link is kept by the cache and handed to the next
visitor who asks for the same address: web cache deception.

For a few pages of an account (GET only):

  1. the page is read once more as its owner, to know what of it stays put
     — and asked for as nobody, who must not be given it (a page nobody is
     refused is the access matrix's own finding, not this one);
  2. it is asked for, as its owner, under two names a cache would keep:
     ``<path>/riftscope-<random>.css`` and ``<path>;.css``;
  3. where one of them is answered with the owner's page (the matrix's own
     rule: it holds four fifths of what is the page's own) and nothing in
     the answer forbids a shared cache to keep it, the same address is asked
     again as nobody.

Served to nobody is the finding: a visitor without a session was handed an
account's page. Answered to the owner alone, with headers that tell a cache
to keep it — or that show a cache answered — is a lead.

What this leaves behind: where a cache is there, it now keeps the page of
the scan's own account under an address with a random name that nobody else
knows, for as long as the cache keeps anything. Nothing of another account
is ever asked under such a name.

Evidence names addresses, statuses and headers, never what a page held.
"""

from __future__ import annotations

import re
import secrets
from collections import Counter
from collections.abc import Iterator, Sequence
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.enums import Confidence, Severity
from app.scanning import exchanges
from app.scanning.answers import Usual, pieces
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient, ScopedResponse

# Pages of an account that are asked under such a name in one run, and what
# one of them takes: the owner's page once more, the page as nobody, each
# name as its owner and — where it is answered with the page — as nobody.
MAX_PAGES = 4
NAMES = 2
REQUESTS_PER_PAGE = 2 + NAMES * 2

_MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"

_FORBIDS = re.compile(r"\b(?:no-store|private|no-cache)\b|\b(?:s-)?max-?age\s*=\s*0\b", re.I)
_KEEPS = re.compile(r"\bpublic\b|\b(?:s-)?max-?age\s*=\s*[1-9]", re.I)
# Headers a cache in front of an application adds to what it answers.
_CACHE_HEADERS = ("age", "x-cache", "cf-cache-status", "x-cache-status", "x-served-by")


def request_bound(accounts: int) -> int:
    """The most this sends, for a plan: nothing without an account."""
    return MAX_PAGES * REQUESTS_PER_PAGE if accounts >= 1 else 0


def names_for(url: str) -> list[tuple[str, str]]:
    """The addresses ``url`` is asked under, each with how it is written:
    its path with a made-up style sheet under it, and with ``;.css`` after
    it. The query stays: it is part of which page this is."""
    parts = urlsplit(url)
    path = parts.path.rstrip("/") or ""
    made_up = f"riftscope-{secrets.token_hex(4)}.css"
    return [
        (urlunsplit(parts._replace(path=f"{path}/{made_up}", fragment="")), "/<random>.css"),
        (urlunsplit(parts._replace(path=f"{path or '/'};.css", fragment="")), ";.css"),
    ]


def lets_a_cache_keep(resp: ScopedResponse) -> bool:
    """Whether nothing in the answer forbids a shared cache to keep it: no
    ``no-store``, ``private`` or ``no-cache``, no cookie set with it, and no
    ``Vary`` on the cookie — a cache that keeps by the look of an address
    asks for no more than that."""
    headers = resp.headers
    if _FORBIDS.search(headers.get("cache-control", "")) or "no-cache" in headers.get("pragma", ""):
        return False
    if headers.get("set-cookie"):
        return False
    vary = headers.get("vary", "").lower()
    return "*" not in vary and "cookie" not in vary and "authorization" not in vary


def says_keep(resp: ScopedResponse) -> str:
    """What in the answer tells a shared cache to keep it, or shows that one
    answered ("" for neither): for the evidence."""
    control = resp.headers.get("cache-control", "")
    if _KEEPS.search(control):
        return f"Cache-Control: {control[:80]}"
    if resp.headers.get("expires") and not _FORBIDS.search(control):
        return f"Expires: {resp.headers['expires'][:40]}"
    for name in _CACHE_HEADERS:
        if resp.headers.get(name):
            return f"{name}: {resp.headers[name][:40]}"
    return ""


def _address(url: str) -> str:
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def check(
    client: ScopedHttpClient,
    base_url: str,
    parties: Sequence[Any],
    shown: dict[str, dict[str, Any]],
    public: set[str],
) -> Iterator[RawFinding]:
    """``parties`` are the accounts with a session, ``shown`` what each (and
    nobody) was served when it followed the site's own links, ``public`` the
    pages a visitor without a session is served: all the access matrix's."""
    from app.scanning.access_matrix import MIN_OWN_PIECES, NOBODY, _ask, _is_the_page, _key, _own

    base_key = _key(base_url)
    left = MAX_PAGES
    done: set[str] = set()
    # The pages of the highest account first: they are worth the most.
    for owner in sorted(parties, key=lambda a: -a.rank):
        home = shown[owner.label].get(base_key)
        template = pieces(home.response.text or "") if home is not None else Counter()
        for key, seen in shown[owner.label].items():
            if left <= 0:
                return
            if key in public or key == base_key or key in done:
                continue
            done.add(key)
            left -= 1
            again = _ask(client, seen.url, owner, None)
            usual = Usual.of(seen.response, again) if again is not None else None
            if usual is None:
                continue  # not the same twice for its own owner: nothing to compare with
            own = _own(usual, template)
            if sum(own.values()) < MIN_OWN_PIECES:
                continue  # nothing of its own: every address is this page
            if _is_the_page(own, _ask(client, seen.url, NOBODY, None)):
                continue  # served to nobody as it is: the access matrix's own finding
            lead: tuple[str, str, ScopedResponse] | None = None
            for named, how in names_for(seen.url):
                got = _ask(client, named, owner, None)
                if got is None or not _is_the_page(own, got) or not lets_a_cache_keep(got):
                    continue
                nobody = _ask(client, named, NOBODY, None)
                if nobody is not None and _is_the_page(own, nobody):
                    yield _served(owner.label, seen.url, named, how, got, nobody)
                    lead = None
                    break
                if lead is None and says_keep(got):
                    lead = (named, how, got)
            if lead is not None:
                yield _kept(owner.label, seen.url, *lead)


def _served(
    label: str, url: str, named: str, how: str, got: ScopedResponse, nobody: ScopedResponse
) -> RawFinding:
    page, asked = _address(url), _address(named)
    kept = says_keep(nobody) or says_keep(got)
    return RawFinding(
        title="Page of an account is served to a visitor under a name a cache keeps",
        description=(
            f"{page} is a page of '{label}' that a visitor without a session is refused. "
            f"Asked for as '{label}' under a name that looks like a style sheet ({how}), "
            "the application answered with that page and with nothing that forbids a shared "
            "cache to keep it — and the same address, asked a moment later with no session "
            "at all, was answered with the page of that account. Either a cache in front of "
            "the application kept it, or the application does not ask for a session at an "
            "address of this shape. Both mean the same for an account's owner: whoever gets "
            "them to open such a link — in a message, in an image tag — can then read their "
            "page from the same address (web cache deception)."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        cwe="CWE-524",
        owasp_category="A05:2021",
        cvss_vector=_MEDIUM,
        endpoint=urlsplit(url).path or "/",
        param="cache-deception",
        evidence=(
            f"GET {page} with no session -> not the page\n"
            f"GET {asked} as '{label}' -> HTTP {got.status}, the page's own content; "
            f"Cache-Control: {got.headers.get('cache-control', '(none)')[:80]}\n"
            f"GET {asked} with no session -> HTTP {nobody.status}, the page's own content"
            + (f" ({kept})" if kept else "")
        ),
        proof=exchanges.proof(nobody, "the same address, asked with no session")
        + exchanges.compared(got, f"asked as '{label}', whose page it is"),
        check="access_matrix.cache_deception_served",
    )


def _kept(label: str, url: str, named: str, how: str, got: ScopedResponse) -> RawFinding:
    page, asked = _address(url), _address(named)
    return RawFinding(
        title="Page of an account is served under a name a cache keeps, with headers that allow it",
        description=(
            f"{page} is a page of '{label}'. Asked for as '{label}' under a name that looks "
            f"like a style sheet ({how}), the application answered with that page, and the "
            f"answer tells a shared cache to keep it ({says_keep(got)}). Asked again with no "
            "session, the address was not answered with the page: no cache kept it between "
            "the two requests. This is a lead — a cache that keeps by the look of an "
            "address, put in front of this application or already there for other visitors, "
            "would hand an account's page to whoever asks for the same address. Answer an "
            "address the application does not have with 404, and mark pages of an account "
            "private, no-store."
        ),
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        cwe="CWE-524",
        owasp_category="A05:2021",
        cvss_vector=_LOW,
        endpoint=urlsplit(url).path or "/",
        param="cache-deception",
        evidence=(
            f"GET {asked} as '{label}' -> HTTP {got.status}, the page's own content; "
            f"{says_keep(got)}\n"
            f"GET {asked} with no session -> not the page"
        ),
        proof=exchanges.proof(got, f"asked as '{label}', under a name a cache keeps"),
        check="access_matrix.cache_deception_allowed",
    )
