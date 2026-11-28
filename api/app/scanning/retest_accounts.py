"""One finding of a check that asks as an account, asked again.

The access matrix and the session check find what they find by signing in
several accounts of a target and comparing what each is answered. A retest of
one of their findings does the same, for that finding alone: it signs in the
accounts the finding names, asks exactly what the finding was filed for, and
judges the answers by the check's own rule —

  - a **page** served to another account, or to nobody: the page as its owner
    (twice, and the owner's home page) and as the account it was served to
    (``access_matrix.ask_again``);
  - a page **refused for GET and not for HEAD**: both, as the same account;
  - the **pages linked only after signing in** that one finding lists: each
    without a session, and a few of those still served compared with their
    account's page;
  - an **object** of an API served to another account: its function, by the
    routine that found it (``api_objects.check_reads``), given that function
    and the one that lists its collection;
  - a **rule of the design** the finding quotes: that rule, by the check that
    asks rules (``design_checks.check``);
  - a finding of the **session check**: the part of the check it came from —
    what is read off a session, how one is renewed, whether it ends at
    logout, whether the one-time code is waited for.

No crawl, and nothing a scan of the check would not send. Whoever calls this
has built the client (scope, rate, budget, kill switch) and signed the
accounts in (app/scanning/retest.py).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import urljoin

from app.enums import TestClass
from app.scanning import access_matrix, api_objects, design_checks, session_checks
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import ApiFunction
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient

PAGE, METHOD, OPEN_PAGES, OBJECT, RULE, SESSION = (
    "page",
    "method",
    "open_pages",
    "object",
    "rule",
    "session",
)

# The titles the checks file under (held to their code by
# tests/test_retest_accounts.py).
PAGE_TITLES = frozenset(
    {
        "Page behind the login is served without a session",
        "Page of a higher account is served to a lower one",
        "Page of one account is served to another",
    }
)
METHOD_TITLE = "Access to a page is refused for GET and not for HEAD"
IDLE_TITLE = "Session is still signed in after a stated time without a request"
OBJECT_TITLES = frozenset(
    {
        "Object of an account is served by the API without a session",
        "Object of a higher account is served to a lower one by the API",
        "Object of one account is served to another by the API",
    }
)

# How a finding's evidence names who was asked as (access_matrix._finding,
# _guarded_by_method, _open_pages).
_ASKED_AS = re.compile(r"(?m)^(?:GET|HEAD) (\S+) as '([^'\n]+)' -> HTTP")
_LISTED = re.compile(r"(?m)^GET (\S+)$")
_PAGE_OF = re.compile(r"is a page of '([^'\n]+)'")
_RULE_NUMBER = re.compile(r"^Design rule ([^:\n]+): ")
_QUOTED = re.compile(r"'([^'\n]{1,60})'")
_MASKED = "[REDACTED"


class CouldNotLook(Exception):
    """The question could not be asked, or its answers say nothing either way."""


def kind_of(finding: Any) -> str:
    """Which question a finding of an account check is ("" where this build
    has none to ask again for it)."""
    if finding.test_class == TestClass.SESSION_MANAGEMENT.value:
        # A session left idle is asked when a run ends, after the time the
        # target's settings state: a retest cannot wait that out.
        if (finding.title or "") == IDLE_TITLE:
            return ""
        return SESSION
    if finding.test_class != TestClass.ACCESS_MATRIX.value:
        return ""
    title = finding.title or ""
    if (finding.evidence or "").startswith(design_checks.QUOTES):
        return RULE
    if title == access_matrix.OPEN_PAGES_TITLE:
        return OPEN_PAGES
    if title == METHOD_TITLE:
        return METHOD
    if title in PAGE_TITLES:
        return PAGE
    if title in OBJECT_TITLES:
        return OBJECT
    return ""


def named_in(finding: Any, labels: Iterable[str]) -> list[str]:
    """Of ``labels``, the accounts the finding names: in its evidence and
    its description, between quotes."""
    said = set(_QUOTED.findall(f"{finding.evidence or ''}\n{finding.description or ''}"))
    return [label for label in labels if label in said]


def signs_in_all(finding: Any) -> bool:
    """Whether the question is put to every account of the target (a rule, an
    object, a session), and not only to the ones the finding names."""
    return kind_of(finding) in (OBJECT, RULE, SESSION, OPEN_PAGES)


def request_bound(finding: Any, parties: int, login: int) -> int:
    """The most the question sends, beside signing the accounts in:
    ``parties`` accounts carry a session, and one login takes ``login``."""
    kind = kind_of(finding)
    if kind == PAGE:
        return access_matrix.AGAIN_REQUESTS
    if kind == METHOD:
        return 2
    if kind == OPEN_PAGES:
        listed = min(len(_LISTED.findall(finding.evidence or "")), access_matrix.MAX_LISTED)
        return (
            listed + 1 + access_matrix.AGAIN_OPEN_PAGES * (access_matrix.AGAIN_REQUESTS - 2)
        ) + parties
    if kind == OBJECT:
        # Its list as each account, the object twice as its owner, and once
        # as each asker (with that asker's list), for two owners at most.
        return api_objects.MAX_OWNERS * (2 + 3 * (parties + 1))
    if kind == RULE:
        return (2 + (parties + 1) * 2 + 6) * design_checks.MAX_FUNCTIONS_A_RULE
    if kind == SESSION:
        return session_checks.request_bound(login)
    return 0


def _address(address: str, observed: str) -> str:
    """Where a page finding is asked: the address its evidence names, unless
    a value in it was masked — then the one the scan's request log holds."""
    return observed if not address or _MASKED in address else address


def ask(
    client: ScopedHttpClient,
    base_url: str,
    finding: Any,
    accounts: Sequence[Account],
    *,
    observed: str = "",
    rules: Sequence[Mapping[str, Any]] = (),
    functions: Sequence[ApiFunction] = (),
) -> list[RawFinding]:
    """Ask what ``finding`` was filed for. Returns what the question found
    now — the finding again, where it is still there. Raises
    :class:`CouldNotLook` with the reason where nothing can be said.

    ``observed`` is the finding's address as a scan's request log has it
    (query included); ``rules`` and ``functions`` are the target's approved
    design rules and functions, as a run is handed them."""
    kind = kind_of(finding)
    parties = list(accounts)
    evidence = finding.evidence or ""
    if kind == PAGE:
        asked = _ASKED_AS.findall(evidence)
        if len(asked) < 2:
            raise CouldNotLook(
                "the finding's evidence does not say which account the page is of and "
                "which it was served to"
            )
        (address, owner), (_same, viewer) = asked[0], asked[1]
        found, why = access_matrix.ask_again(
            client, base_url, parties, _address(address, observed), owner, viewer
        )
        return _one(found, why)
    if kind == METHOD:
        asked = _ASKED_AS.findall(evidence)
        if not asked:
            raise CouldNotLook("the finding's evidence does not say which account was refused")
        owner_named = _PAGE_OF.search(finding.description or "")
        found, why = access_matrix.ask_again_by_method(
            client,
            base_url,
            parties,
            _address(asked[0][0], observed or urljoin(base_url, finding.endpoint)),
            owner_named.group(1) if owner_named else "",
            asked[0][1],
        )
        return _one(found, why)
    if kind == OPEN_PAGES:
        listed = [a for a in _LISTED.findall(evidence) if _MASKED not in a]
        if not listed:
            raise CouldNotLook("the finding's evidence lists no page to ask for again")
        found, why = access_matrix.ask_again_open_pages(client, base_url, parties, listed)
        return _one(found, why)
    if kind == OBJECT:
        return _object(client, base_url, finding, parties, functions)
    if kind == RULE:
        return _rule(client, base_url, finding, parties, rules, functions)
    if kind == SESSION:
        return _session(client, base_url, finding, parties)
    raise CouldNotLook("this kind of finding has no question to ask again")


def _one(found: RawFinding | None, why: str) -> list[RawFinding]:
    if found is not None:
        found.test_class = found.test_class or TestClass.ACCESS_MATRIX.value
        return [found]
    if why:
        raise CouldNotLook(why)
    return []


def _object(
    client: ScopedHttpClient,
    base_url: str,
    finding: Any,
    accounts: list[Account],
    functions: Sequence[ApiFunction],
) -> list[RawFinding]:
    fn = next((f for f in functions if f.method == "GET" and f.path == finding.endpoint), None)
    if fn is None:
        raise CouldNotLook(
            f"GET {finding.endpoint} is no longer an approved function of this target, so "
            "nothing says how it is asked"
        )
    if client.would_skip(fn.url(base_url)) is not None:
        raise CouldNotLook(f"{finding.endpoint} is under a path this target's scans leave alone")
    # The function itself, and the ones that list a collection: what the
    # check reads to find an object of an account.
    given = [fn, *(f for f in functions if f.method == "GET" and not f.placeholders)]
    limits: list[str] = []
    found = list(api_objects.check_reads(client, base_url, given, accounts, limits=limits))
    for one in found:
        one.test_class = TestClass.ACCESS_MATRIX.value
    if not found and limits:
        raise CouldNotLook(limits[0])
    return found


def _rule(
    client: ScopedHttpClient,
    base_url: str,
    finding: Any,
    accounts: list[Account],
    rules: Sequence[Mapping[str, Any]],
    functions: Sequence[ApiFunction],
) -> list[RawFinding]:
    named = _RULE_NUMBER.match(finding.evidence or "")
    number = named.group(1).strip() if named else ""
    rule = next((r for r in rules if str(r.get("number")) == number), None)
    if rule is None:
        raise CouldNotLook(
            f"design rule {number or '(not named)'} is no longer among the rules approved "
            "for this target"
        )
    # The rule's functions at the finding's address first: three a rule are asked.
    entries = [e for e in rule.get("functions") or [] if isinstance(e, Mapping)]
    here = [e for e in entries if str(e.get("path") or "") == finding.endpoint]
    if here:
        rule = {**rule, "functions": here}
    verdicts: dict[str, dict[str, str]] = {}
    limits: list[str] = []
    found = list(
        design_checks.check(
            client, base_url, [rule], accounts, functions, verdicts=verdicts, limits=limits
        )
    )
    for one in found:
        one.test_class = TestClass.ACCESS_MATRIX.value
    if found:
        return found
    said = verdicts.get(str(rule.get("id"))) or {}
    if said.get("verdict") == design_checks.HELD:
        return []
    raise CouldNotLook(
        f"design rule {number} was not tested: "
        + (said.get("why") or "no function it is about could be asked")
    )


def _session(
    client: ScopedHttpClient, base_url: str, finding: Any, accounts: list[Account]
) -> list[RawFinding]:
    part = session_checks.part_of(finding.title or "")
    gaps: list[str] = []
    limits: list[str] = []
    # A logout the finding was seen at is where the session is ended again.
    logout = (
        [urljoin(base_url, finding.endpoint)]
        if part == session_checks.LOGOUT and finding.endpoint.startswith("/")
        else []
    )
    found = list(
        session_checks.check(
            client,
            base_url,
            accounts,
            logout_links=logout,
            gaps=gaps,
            limits=limits,
            parts=frozenset({part}),
        )
    )
    for one in found:
        one.test_class = TestClass.SESSION_MANAGEMENT.value
    if not found and (gaps or limits):
        raise CouldNotLook((gaps or limits)[0])
    return found
