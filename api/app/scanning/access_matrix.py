"""Who is answered: the pages one account is shown, asked for as another.

A scan with one session cannot show the weakness a manual test finds most:
a page that checks whether the visitor is signed in, and not who they are.
With several accounts of a target (app/target_identities.py) this check
asks, with GET only:

  - **as nobody**, for the pages an account was shown and a visitor without a
    session was not — a page behind the login that answers without one;
  - **as a lower account**, for the pages only a higher one was shown — the
    administration a customer can open by typing its address;
  - **as another account of the same rank**, for the pages only one of them
    was shown — one customer's order, read by another.

What an account "is shown" is what a crawl as that account comes across:
each account, and nobody, crawls the site once (bounded like any crawl).
A page counts as another's only when the asker's own crawl did not come
across it and a visitor without a session did not either.

An answer is a leak when it holds what makes the page that page. The owner's
page is read twice, to know what of it stays put
(:class:`~app.scanning.answers.Usual`); what the owner's home page has too —
navigation, header, footer, which a site writes differently for each visitor
— is taken off, and what is left is the page's own. The asker's answer must
be served (2xx) and hold four fifths of that. A page with nothing of its own
— the shell of a single-page application, which answers every address alike
— tells nothing and is left out; so is a page whose own content the asker is
also given at an address that does not exist.

How sure a finding is depends on whether anything says whose the page is:
its address names an object or an administration, or its own text names the
account that owns it — by a name that is a name, not a word any page might
hold ("admin", "user", "test"). Where nothing says so, the page may as well
be meant for everyone: a help page linked only from inside. Asked as nobody,
such pages are one finding together, a question for a person, not one each.

Pages are told apart by path and query: ``/orders?id=7`` shown to one account
and ``/orders?id=8`` to another are two pages.

A few pages of an account are also asked for under a name a cache in front
of the application would keep — as their owner, and then as nobody
(app/scanning/cache_deception.py, by the same rule of what makes a page that
page).

Nothing is changed on the target: every request is a GET, sent through the
scan's one client (its scope, rate, budget and log), with the session of the
account it is asked as. Evidence names pages and statuses, never what a page
held.
"""

from __future__ import annotations

import re
import secrets
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from app.enums import Confidence, Severity
from app.scanning import exchanges
from app.scanning.answers import Usual, pieces
from app.scanning.auth import AuthSession
from app.scanning.crawl import SEED_REQUESTS, Crawler
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

# Pages another account is asked for in one run, whatever the crawls found.
MAX_ASKED = 60
# A page needs this much of its own before an answer can be told to be it…
MIN_OWN_PIECES = 2
# …and an answer has to hold this share of it (in fifths).
SHARE_OF_OWN = 4
# Each costs: the owner's page once more, and the asker's answer.
REQUESTS_PER_ASKED = 2
# The crawl of one account, when the plan says nothing else.
DEFAULT_PAGES = 30
DEFAULT_DEPTH = 2

NOBODY_LABEL = "nobody"
# How the scan's own account is called where it was given no label.
PRIMARY_LABEL = "primary"


@dataclass(frozen=True)
class Account:
    """One party the target can be asked as: an account with its session, or
    — ``session`` None — a visitor without one. ``own`` is the session the
    scan itself runs with; ``name`` the user name the account signs in with,
    lower-cased, where it has one."""

    label: str
    rank: int = 0
    session: AuthSession | None = None
    own: bool = False
    name: str = ""


NOBODY = Account(NOBODY_LABEL, -1)


def request_bound(accounts: int, pages: int = DEFAULT_PAGES) -> int:
    """The most the check sends for ``accounts`` accounts (the scan's own
    among them): a crawl as each and as nobody, a made-up address for each
    asker, and the pages that are asked."""
    if accounts < 1:
        return 0
    parties = accounts + 1
    return (
        parties * (pages + SEED_REQUESTS)
        + parties
        + MAX_ASKED * REQUESTS_PER_ASKED
        + MAX_METHOD_TRIES  # a refused page asked once more, by HEAD
    )


@dataclass
class _Seen:
    url: str
    response: ScopedResponse


@dataclass
class Asked:
    """What the check did, for its coverage entry: per page, who it was asked
    as; and what it could not judge."""

    pages: dict[str, list[str]] = field(default_factory=dict)
    unclear: int = 0
    shells: int = 0
    left_out: int = 0


def _ask(
    client: ScopedHttpClient,
    url: str,
    account: Account,
    pages: dict[str, Any] | None = None,
    *,
    method: str = "GET",
) -> ScopedResponse | None:
    """``url`` as ``account``. The scan's own account reads through the run's
    page cache: what the crawl already fetched is not fetched again.
    ``method``: GET, or HEAD for the one question a HEAD answers (is a page
    that is refused, refused for a GET alone?) — never as the scan's own."""
    try:
        if account.session is None:
            return client.request(method, url, anonymous=True)
        if not account.own:
            return client.request(method, url, session=account.session)
        if pages is not None and pages.get(url) is not None:
            cached: ScopedResponse = pages[url]
            return cached
        resp = client.get(url)
        if pages is not None:
            pages[url] = resp
        return resp
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _shown(
    client: ScopedHttpClient,
    base_url: str,
    account: Account,
    max_pages: int,
    max_depth: int,
    cache: dict[str, Any] | None,
    logout_links: list[str] | None = None,
) -> dict[str, _Seen]:
    """The pages ``account`` is served when it follows the site's own links
    from the base address: by path, each with its answer."""
    if max_pages <= 0:
        # No crawl was asked for (a Focus scan that stays on its functions).
        return {}
    answers: dict[str, ScopedResponse] = {}

    def fetch(url: str) -> ScopedResponse | None:
        resp = _ask(client, url, account, cache)
        if resp is not None:
            answers[url] = resp
        return resp

    crawler = Crawler(
        base_url,
        fetch,
        max_pages=max_pages,
        max_depth=max_depth,
        skip=client.would_skip,
        # Every address this asks counts against its page cap: the bound of
        # the check (:func:`request_bound`) is that cap.
        max_others=0,
    )
    crawler.run()
    if logout_links is not None:
        # The logout links it left alone: where a session is signed out.
        logout_links.extend(u for u in crawler.logout_links if u not in logout_links)
    return {
        _key(page.url): _Seen(page.url, answers[page.url])
        for page in crawler.pages.values()
        if page.answered_ok and page.url in answers
    }


def _key(url: str) -> str:
    """What tells one page from another: its path and its query."""
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def _own(usual: Usual, template: Counter[str]) -> Counter[str]:
    """What of a page is the page's own: what stays put when its owner reads
    it twice, less what the owner's home page has too."""
    return usual.steady - template


def _is_the_page(own: Counter[str], resp: ScopedResponse | None) -> bool:
    """Whether ``resp`` holds what makes the page that page."""
    if resp is None or not 200 <= resp.status < 300:
        return False
    total = sum(own.values())
    held = sum((own & pieces(resp.text or "")).values())
    return total >= MIN_OWN_PIECES and held * 5 >= total * SHARE_OF_OWN


# A page that is somebody's by its address: a number or an identifier in the
# path, or a parameter that names whose it is.
_NAMES_AN_OBJECT = re.compile(
    r"/\d+(?:/|$)"
    r"|/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/|$)"
    r"|[?&](?:id|uid|user|user_?id|account|account_?id|order|order_?id|invoice|customer)[a-z_]*=",
    re.IGNORECASE,
)


# …or that is for those who run the site, by a segment of its path.
_NAMES_AN_ADMINISTRATION = re.compile(
    r"/(?:admin|administrator|administration|manage|management|backoffice|back-office|"
    r"staff|internal|console|superuser|sysadmin)(?:[/._-]|$)",
    re.IGNORECASE,
)

# User names that are words: a page that holds one says nothing about whose
# it is. (An account called "admin" was taken to own every page whose text
# said "admin" — a README, an About page.)
COMMON_NAMES = frozenset(
    {"admin", "administrator", "root", "user", "users", "test", "tester", "testing", "guest"}
    | {"demo", "support", "manager", "operator", "staff", "info", "system", "owner", "customer"}
    | {"member", "default", "account", "client", "student", "developer", "service", "api"}
)


def _names_its_owner(owner: Account, own: Counter[str]) -> bool:
    """Whether what is the page's own holds its owner's user name, as a word
    of its own and not as part of another."""
    name = owner.name
    if len(name) < 3 or name in COMMON_NAMES:
        return False
    word = re.compile(rf"(?<![\w@.-]){re.escape(name)}(?![\w-])")
    return any(word.search(piece.lower()) for piece in own)


def _confidence(owner: Account, seen: _Seen, own: Counter[str]) -> Confidence:
    """How sure it is that the page is the owner's and nobody else's: its
    address names an object or an administration, or what is the page's own
    names its owner (the navigation naming them says nothing: it is on every
    page)."""
    path = urlsplit(seen.url).path
    if (
        _NAMES_AN_OBJECT.search(seen.url)
        or _NAMES_AN_ADMINISTRATION.search(path)
        or _names_its_owner(owner, own)
    ):
        return Confidence.MEDIUM
    return Confidence.LOW


# The pages nothing says are somebody's, served to a visitor without a
# session: one finding for all of them, listed.
OPEN_PAGES_TITLE = "Pages linked only after signing in are served without a session"
OPEN_PAGES_PARAM = "linked-after-sign-in"
MAX_LISTED = 40


def _open_pages(pages: list[tuple[Account, _Seen, ScopedResponse]]) -> RawFinding:
    listed = sorted({_key(seen.url) for _owner, seen, _got in pages})
    more = len(listed) - MAX_LISTED
    return RawFinding(
        title=OPEN_PAGES_TITLE,
        description=(
            f"{len(listed)} page(s) are linked for a signed-in account and not for a visitor "
            "who is not. Asked for by their address with no session at all, each is answered "
            "with the same page. Nothing in their addresses or their text says whose they "
            "are: they may be meant for everyone — a help page, documentation — and only "
            "linked from inside. A person must confirm each. One that is not meant to be "
            "public is readable by whoever knows or guesses its address."
        ),
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        cwe="CWE-306",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        endpoint="/",
        param=OPEN_PAGES_PARAM,
        evidence=(
            "Each was served to its account twice with the same content, and to a request "
            "with no session with that content (HTTP 2xx); an address that does not exist "
            "is not answered with it:\n"
            + "\n".join(f"GET {address}" for address in listed[:MAX_LISTED])
            + (f"\n… and {more} more" if more > 0 else "")
        ),
        check="access_matrix.linked_pages_without_session",
    )


def _finding(
    owner: Account, viewer: Account, seen: _Seen, got: ScopedResponse, own: Counter[str]
) -> RawFinding:
    path = urlsplit(seen.url).path or "/"
    address = _key(seen.url)
    confidence = _confidence(owner, seen, own)
    sure = confidence != Confidence.LOW
    evidence = (
        f"GET {address} as '{owner.label}' -> HTTP {seen.response.status}, twice with the "
        "same content\n"
        f"GET {address} as '{viewer.label}' -> HTTP {got.status}, with the page's own "
        "content (what it has beyond the site's navigation)\n"
        f"'{viewer.label}' was not shown this address when following the site's own links, "
        "and neither was a visitor without a session; an address that does not exist is "
        "not answered with it"
    )
    unsure = (
        " Whether the page is meant for everyone who is signed in a person must confirm: "
        "nothing in its address or its text says whose it is."
        if confidence == Confidence.LOW
        else ""
    )
    if viewer.session is None:
        return RawFinding(
            title="Page behind the login is served without a session",
            description=(
                f"{path} is shown to '{owner.label}' when signed in, and is not linked for "
                "a visitor who is not. Asked for by its address with no session at all, it "
                "is answered with the same page. The application hides the link and does "
                "not check the visitor: whoever knows or guesses the address reads the page."
                + unsure
            ),
            # What it holds is somebody's when its address or its text says
            # so; otherwise how much is given away is not known.
            severity=Severity.HIGH if sure else Severity.LOW,
            confidence=confidence,
            cwe="CWE-306",
            owasp_category="A01:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            if sure
            else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param="",
            evidence=evidence,
            check="access_matrix.page_without_session",
        )
    if viewer.rank < owner.rank:
        return RawFinding(
            title="Page of a higher account is served to a lower one",
            description=(
                f"{path} is shown to '{owner.label}' and is not linked for "
                f"'{viewer.label}', an account with fewer rights. Asked for by its address "
                f"as '{viewer.label}', it is answered with the same page. The application "
                "checks that the visitor is signed in, not what they may see: any account "
                "reaches what is meant for a higher one." + unsure
            ),
            severity=Severity.MEDIUM if sure else Severity.LOW,
            confidence=confidence,
            cwe="CWE-862",
            owasp_category="A01:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
            if sure
            else "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param="",
            evidence=evidence,
            check="access_matrix.page_of_higher_account",
        )
    return RawFinding(
        title="Page of one account is served to another",
        description=(
            f"{path} is shown to '{owner.label}' and is not linked for '{viewer.label}', "
            f"an account of the same kind. Asked for by its address as '{viewer.label}', "
            "it is answered with the same page. The application checks that the visitor "
            "is signed in, not that the page is theirs: one account reads another's by "
            "changing an address." + unsure
        ),
        severity=Severity.MEDIUM if sure else Severity.LOW,
        confidence=confidence,
        cwe="CWE-639",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
        if sure
        else "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
        endpoint=path,
        param="",
        evidence=evidence,
        check="access_matrix.page_of_another_account",
    )


# What an application answers a page it will not show: the two refusals.
_REFUSED = frozenset({401, 403})
# How many refused pages a run asks again by HEAD.
MAX_METHOD_TRIES = 10


def _guarded_by_method(
    owner: Account, viewer: Account, seen: _Seen, refused: ScopedResponse, head: ScopedResponse
) -> RawFinding:
    """A page refused to ``viewer`` for a GET and answered 200 for a HEAD. A
    lead, not a proof: a HEAD has no body to compare with the page. But a
    framework that routes a HEAD to the handler of the GET runs that handler
    — and what a rule written for GET alone lets through for HEAD, it lets
    through for whatever else is not GET."""
    path = urlsplit(seen.url).path or "/"
    finding = RawFinding(
        title="Access to a page is refused for GET and not for HEAD",
        description=(
            f"{path} is a page of '{owner.label}'. Asked for as '{viewer.label}' it is "
            f"refused (HTTP {refused.status}) — and the same address, asked by HEAD, is "
            "answered 200. The rule that guards the page seems to be written for the GET "
            "method alone. A HEAD returns no page, so nothing was read; but where the "
            "server runs the page's code for a HEAD, or the rule also leaves out other "
            "methods, the guard can be walked around. Check the access rule: it should "
            "hold for every method, and refuse by default."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-650",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        endpoint=path,
        param="method",
        evidence=(
            f"GET {path} as '{viewer.label}' -> HTTP {refused.status}\n"
            f"HEAD {path} as '{viewer.label}' -> HTTP {head.status}"
        ),
        check="access_matrix.guarded_by_method",
    )
    finding.proof = exchanges.proof(
        head, f"asked by HEAD as '{viewer.label}'"
    ) + exchanges.compared(refused, "the same address by GET, refused")
    return finding


def _made_up(base_url: str) -> str:
    return urljoin(base_url, f"/riftscope-{secrets.token_hex(6)}")


def check(
    client: ScopedHttpClient,
    base_url: str,
    accounts: list[Account],
    *,
    max_pages: int = DEFAULT_PAGES,
    max_depth: int = DEFAULT_DEPTH,
    cache: dict[str, Any] | None = None,
    asked: Asked | None = None,
    gaps: list[str] | None = None,
    logout_links: list[str] | None = None,
    limits: list[str] | None = None,
) -> Iterator[RawFinding]:
    """Ask for each account's pages as the accounts below it, as those beside
    it, and as nobody. ``accounts`` are the accounts with a session, the
    scan's own among them; ``cache`` the run's page cache; ``asked`` and
    ``gaps`` are filled in for the run's coverage, and ``logout_links`` with
    the logout links the crawls came across and left alone."""
    record = asked if asked is not None else Asked()
    parties = [a for a in accounts if a.session is not None]
    if not parties:
        return
    # What each is shown. Nobody first: what a visitor without a session is
    # served is public, and is nobody's page.
    shown: dict[str, dict[str, _Seen]] = {
        NOBODY.label: _shown(client, base_url, NOBODY, max_pages, max_depth, None)
    }
    for account in parties:
        shown[account.label] = _shown(
            client, base_url, account, max_pages, max_depth, cache, logout_links
        )
    public = set(shown[NOBODY.label])
    base_key = _key(base_url)
    # One made-up address per asker, asked when it is first needed.
    nowhere: dict[str, ScopedResponse | None] = {}
    budget = MAX_ASKED
    # Pages a finding was filed for: several accounts are shown the same
    # page, and it is one page.
    settled: set[str] = set()
    # Served to nobody, with nothing to say whose they are: filed together.
    open_pages: list[tuple[Account, _Seen, ScopedResponse]] = []
    # Pages refused to another account for a GET and answered for a HEAD.
    by_head: dict[str, tuple[Account, Account, _Seen, ScopedResponse, ScopedResponse]] = {}
    tampered = 0
    first_open: tuple[ScopedResponse, ScopedResponse | None] | None = None
    # The pages of the highest accounts first: they are what matters most,
    # and the bound is for the whole run.
    for owner in sorted(parties, key=lambda a: -a.rank):
        viewers = [NOBODY] + sorted(
            (a for a in parties if a is not owner and a.rank <= owner.rank),
            key=lambda a: a.rank,
        )
        home = shown[owner.label].get(base_key)
        template = pieces(home.response.text or "") if home is not None else Counter()
        for key, seen in shown[owner.label].items():
            if key in public or key == base_key or key in settled:
                continue
            own: Counter[str] | None = None
            for viewer in viewers:
                if viewer.session is not None and key in shown[viewer.label]:
                    continue  # shown to it by the site itself: not another's page
                if viewer.label in record.pages.get(key, ()):
                    continue  # asked as this one already, for another owner
                if budget <= 0:
                    record.left_out += 1
                    continue
                if own is None:
                    again = _ask(client, seen.url, owner, None)
                    usual = Usual.of(seen.response, again) if again is not None else None
                    if usual is None:
                        # A page that is not the same twice for its own owner
                        # cannot be told from another's answer.
                        record.unclear += 1
                        break
                    own = _own(usual, template)
                    if sum(own.values()) < MIN_OWN_PIECES:
                        record.shells += 1
                        break  # nothing of its own: every address is this page
                budget -= 1
                record.pages.setdefault(key, []).append(viewer.label)
                got = _ask(client, seen.url, viewer, None)
                if (
                    got is not None
                    and got.status in _REFUSED
                    and tampered < MAX_METHOD_TRIES
                    and key not in by_head
                ):
                    # Refused, as it should be. Is it refused for a GET alone?
                    tampered += 1
                    head = _ask(client, seen.url, viewer, None, method="HEAD")
                    if head is not None and head.status == 200:
                        by_head[key] = (owner, viewer, seen, got, head)
                if not _is_the_page(own, got) or got is None:
                    continue
                if viewer.label not in nowhere:
                    nowhere[viewer.label] = _ask(client, _made_up(base_url), viewer, None)
                if _is_the_page(own, nowhere[viewer.label]):
                    record.shells += 1
                    break  # an address that does not exist is answered with it too
                settled.add(key)
                if viewer.session is None and _confidence(owner, seen, own) == Confidence.LOW:
                    open_pages.append((owner, seen, got))
                    first_open = first_open or (got, again)
                    break
                finding = _finding(owner, viewer, seen, got, own)
                # What the other was answered, and the owner's own page.
                finding.proof = exchanges.proof(
                    got, f"asked as '{viewer.label}'"
                ) + exchanges.compared(again, f"the same address as '{owner.label}', whose it is")
                yield finding
                break  # the lowest asker it answers is the finding
    for owner, viewer, seen, refused, head in by_head.values():
        yield _guarded_by_method(owner, viewer, seen, refused, head)
    if open_pages and first_open is not None:
        together = _open_pages(open_pages)
        # The first of them stands for the rest: what nobody was answered,
        # and the page as its account reads it.
        together.proof = exchanges.proof(
            first_open[0], f"asked as '{NOBODY.label}'"
        ) + exchanges.compared(first_open[1], "the same address as a signed-in account")
        yield together
    if gaps is not None:
        if record.left_out:
            gaps.append(
                f"{record.left_out} page(s) were not asked as another account: the check "
                f"asks {MAX_ASKED} a run"
            )
        if record.unclear:
            # How those pages are, not something this run was refused.
            (limits if limits is not None else gaps).append(
                f"{record.unclear} page(s) differ each time their own account reads them, "
                "and could not be compared with another account's answer"
            )
    # Last: a few pages of an account asked for under a name a cache would
    # keep, as their owner and then as nobody (app/scanning/cache_deception.py).
    from app.scanning import cache_deception

    yield from cache_deception.check(client, base_url, parties, shown, public)


# ── One finding, asked again ─────────────────────────────────────────────────
#
# A retest of one finding of this check (app/scanning/retest_accounts.py)
# asks what the finding was filed for and nothing else: the page as its owner
# and as the account it was served to, judged by the rule above. No crawl.

# What one page asked again costs: its owner twice, the owner's home page,
# the asker, and an address that does not exist.
AGAIN_REQUESTS = 5
# Of the pages one finding lists (``_open_pages``), how many are compared with
# their account's own page when they are still answered without a session.
AGAIN_OPEN_PAGES = 5


def _party(accounts: list[Account], label: str) -> Account | None:
    if label == NOBODY_LABEL:
        return NOBODY
    return next((a for a in accounts if a.label == label and a.session is not None), None)


def _own_of(
    client: ScopedHttpClient, base_url: str, url: str, owner: Account
) -> tuple[_Seen, ScopedResponse, Counter[str]] | str:
    """The page as its owner reads it, twice, and what of it is its own — or
    why that cannot be said."""
    first = _ask(client, url, owner, None)
    if first is None or not 200 <= first.status < 300:
        status = f"HTTP {first.status}" if first is not None else "no answer"
        return (
            f"{_key(url)} is not served to '{owner.label}', whose page it was ({status}): "
            "there is nothing to compare another's answer with"
        )
    again = _ask(client, url, owner, None)
    usual = Usual.of(first, again) if again is not None else None
    if usual is None:
        return (
            f"{_key(url)} differs each time '{owner.label}' reads it, and cannot be "
            "compared with another's answer"
        )
    home = _ask(client, base_url, owner, None)
    template = pieces(home.text or "") if home is not None else Counter()
    own = _own(usual, template)
    if sum(own.values()) < MIN_OWN_PIECES:
        return f"{_key(url)} holds nothing of its own beyond the site's navigation"
    return _Seen(url, first), again or first, own


def ask_again(
    client: ScopedHttpClient,
    base_url: str,
    accounts: list[Account],
    address: str,
    owner_label: str,
    viewer_label: str,
) -> tuple[RawFinding | None, str]:
    """One page of ``owner_label``, asked again as ``viewer_label``: the
    finding where it is still served, else None — with "" where the page was
    refused or answered with something else (the fix), or with why nothing
    could be judged."""
    owner = _party(accounts, owner_label)
    viewer = _party(accounts, viewer_label)
    for label, party in ((owner_label, owner), (viewer_label, viewer)):
        if party is None:
            return None, f"account '{label}' is not among the accounts that signed in"
    if owner is None or viewer is None or owner.session is None:
        return None, "the finding names no account that owns the page"
    url = urljoin(base_url, address)
    read = _own_of(client, base_url, url, owner)
    if isinstance(read, str):
        return None, read
    seen, again, own = read
    got = _ask(client, url, viewer, None)
    if got is None:
        return None, f"{_key(url)} asked as '{viewer.label}' got no answer"
    if not _is_the_page(own, got):
        return None, ""
    if _is_the_page(own, _ask(client, _made_up(base_url), viewer, None)):
        return None, (
            f"an address that does not exist is answered to '{viewer.label}' with the same "
            "content: nothing tells the page from any other"
        )
    finding = _finding(owner, viewer, seen, got, own)
    finding.proof = exchanges.proof(got, f"asked as '{viewer.label}'") + exchanges.compared(
        again, f"the same address as '{owner.label}', whose it is"
    )
    return finding, ""


def ask_again_by_method(
    client: ScopedHttpClient,
    base_url: str,
    accounts: list[Account],
    address: str,
    owner_label: str,
    viewer_label: str,
) -> tuple[RawFinding | None, str]:
    """A page refused for a GET and answered for a HEAD, asked again both
    ways as the same account."""
    viewer = _party(accounts, viewer_label)
    if viewer is None:
        return None, f"account '{viewer_label}' is not among the accounts that signed in"
    url = urljoin(base_url, address)
    refused = _ask(client, url, viewer, None)
    if refused is None:
        return None, f"{_key(url)} asked as '{viewer.label}' got no answer"
    if refused.status not in _REFUSED:
        return None, (
            f"{_key(url)} is no longer refused to '{viewer.label}' for a GET (HTTP "
            f"{refused.status}): whether it is served to them a scan with the access check says"
        )
    head = _ask(client, url, viewer, None, method="HEAD")
    if head is None:
        return None, f"{_key(url)} asked by HEAD as '{viewer.label}' got no answer"
    if head.status != 200:
        return None, ""
    owner = _party(accounts, owner_label) or Account(owner_label or "its account")
    return _guarded_by_method(owner, viewer, _Seen(url, refused), refused, head), ""


def ask_again_open_pages(
    client: ScopedHttpClient, base_url: str, accounts: list[Account], addresses: list[str]
) -> tuple[RawFinding | None, str]:
    """The pages one finding lists as served without a session, each asked
    again with none. One still served is compared with the page of an account
    that is served it; a few of them, since each costs its account's page
    twice."""
    parties = sorted((a for a in accounts if a.session is not None), key=lambda a: -a.rank)
    if not parties:
        return None, "no account of the target signed in"
    served: list[tuple[str, ScopedResponse]] = []
    unanswered = 0
    for address in addresses[:MAX_LISTED]:
        url = urljoin(base_url, address)
        got = _ask(client, url, NOBODY, None)
        if got is None:
            unanswered += 1
        elif 200 <= got.status < 300:
            served.append((url, got))
    if not served:
        if unanswered:
            return None, f"{unanswered} of the listed page(s) got no answer"
        return None, ""
    nowhere = _ask(client, _made_up(base_url), NOBODY, None)
    still: list[tuple[Account, _Seen, ScopedResponse]] = []
    proof: tuple[ScopedResponse, ScopedResponse] | None = None
    unclear = 0
    for url, got in served[:AGAIN_OPEN_PAGES]:
        read: tuple[_Seen, ScopedResponse, Counter[str]] | str = "not served to any account"
        owner = parties[0]
        for owner in parties:
            read = _own_of(client, base_url, url, owner)
            if not isinstance(read, str):
                break
        if isinstance(read, str):
            unclear += 1
            continue
        seen, again, own = read
        if not _is_the_page(own, got):
            continue
        if _is_the_page(own, nowhere):
            unclear += 1
            continue
        still.append((owner, seen, got))
        proof = proof or (got, again)
    if still and proof is not None:
        together = _open_pages(still)
        together.proof = exchanges.proof(
            proof[0], f"asked as '{NOBODY.label}'"
        ) + exchanges.compared(proof[1], "the same address as a signed-in account")
        return together, ""
    left = len(served) - AGAIN_OPEN_PAGES
    if unclear or left > 0:
        return None, (
            f"{len(served)} of the listed page(s) still answer without a session, and "
            f"{unclear + max(left, 0)} of them could not be compared with their account's "
            "page within what a retest sends"
        )
    return None, ""
