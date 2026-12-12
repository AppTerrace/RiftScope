"""Older versions of an API left running (OWASP API Security Top 10 2023,
API9:2023 "Improper Inventory Management").

The list's own words for what goes wrong: "Threat agents usually get
unauthorized access through old API versions or endpoints left running
unpatched and using weaker security requirements", and an API has the blind
spot when "There is no retirement plan for each API version."

What a scan can see of that from outside is narrow, and this check stays
inside it:

  - It starts from addresses of the API the run already knows that carry a
    version in their path (``/api/v2/orders``): functions of the target's
    own description, and pages it read that answered in JSON. No list of
    usual paths is guessed, and a page of the site (``/docs/v2/guide``) is
    not taken for the API.
  - For each, the same address is asked one version down, and at version 1
    (``/api/v1/orders``) — only on the host under test, only by GET.
  - A made-up version (``/api/v41/orders``) is asked first, and asked again
    with the session before anything seen only with the session is said.
    Where it is answered, the version in the path decides nothing at this
    target, and the address is left alone.
  - Only an answer in JSON with something in it counts as served: a list
    with an item, or an object that is more than an error or a notice. An
    empty list, a page of HTML (a notice that the version was retired, a
    single-page application's shell) and a redirect say nothing of data.

Two things are then told apart. An older version that answers is reported
as what it is: a fact for whoever keeps the inventory, with no weakness
claimed (it may be supported on purpose). An older version that answers a
request with no session, where the current version refuses the same
request, is a finding: the sign-in the current version asks for can be
walked around.

Not seen from here, and a person's: other hosts of the same API (a beta or
staging name), versions selected by a header or a parameter, whether an
older version runs unpatched code, and what data flows to third parties.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.enums import Confidence, Severity
from app.scanning import exchanges
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

# Addresses one run asks about, and the most requests each takes: the
# current version without and with the session, the made-up version without
# and with the session, and each of two older versions without and with it.
MAX_PATHS = 4
MAX_OLDER = 2
REQUESTS_PER_PATH = 4 + 2 * MAX_OLDER
REQUEST_BOUND = MAX_PATHS * REQUESTS_PER_PATH
# A version nobody has released: asked to learn whether the version in the
# path is read at all.
_MADE_UP_STEP = 39

_VERSION = re.compile(r"/v([1-9]\d?)(?=/|$)", re.I)
_REFUSED = (401, 403)
# A body that says no in its own words, whatever the status says.
_SAYS_NO = re.compile(
    r"unauthori[sz]ed|forbidden|not (?:logged|signed) in|log ?in required|sign ?in required"
    r"|authentication (?:is )?required|access denied|deprecated|retired|no longer (?:supported|"
    r"available)|not supported|unsupported|upgrade to|not found",
    re.I,
)
_ERROR_KEYS = frozenset({"error", "errors", "fault", "exception"})

_NO_IMPACT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
_BYPASS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


@dataclass(frozen=True)
class Versioned:
    """An address with a version in its path: the address, the version, and
    where in the path the number stands."""

    url: str
    version: int
    start: int
    end: int

    def at(self, version: int) -> str:
        parts = urlsplit(self.url)
        path = f"{parts.path[: self.start]}{version}{parts.path[self.end :]}"
        return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))

    @property
    def prefix(self) -> str:
        return urlsplit(self.url).path[: self.end]


def versioned(url: str) -> Versioned | None:
    """``url`` as an address of version 2 or later, or None. The first
    version in the path is the API's; a later one belongs to something the
    path names."""
    found = _VERSION.search(urlsplit(url).path)
    if found is None or int(found.group(1)) < 2:
        return None
    return Versioned(url, int(found.group(1)), found.start(1), found.end(1))


def known(base_url: str, ctx: Any) -> list[Versioned]:
    """The versioned addresses of the API this run already knows on the host
    under test — functions of the target's description, and pages that
    answered in JSON — each path once, the shortest first: a collection is a
    better witness than one of its items. At most :data:`MAX_PATHS`, spread
    over the version prefixes there are."""
    base = urlsplit(base_url)
    origin = f"{base.scheme}://{base.netloc}"
    urls: list[str] = [
        url
        for url, page in list(getattr(ctx, "pages", {}).items())
        if page is not None
        and (urlsplit(url).hostname or "").lower() == (base.hostname or "")
        and _shape(page.text or "") is not None
    ]
    for fn in list(getattr(ctx, "functions", [])):
        path = str(getattr(fn, "path", ""))
        reads = str(getattr(fn, "method", "")).upper() == "GET"
        if reads and path.startswith("/") and "{" not in path and ":" not in path:
            urls.append(origin + path)
    by_path: dict[str, Versioned] = {}
    for url in urls:
        one = versioned(url)
        if one is not None:
            by_path.setdefault(urlsplit(url).path, one)
    ordered = sorted(by_path.values(), key=lambda v: (urlsplit(v.url).path.count("/"), v.url))
    out: list[Versioned] = []
    prefixes: set[str] = set()
    for one in ordered:  # one of each version prefix first
        if one.prefix not in prefixes and len(out) < MAX_PATHS:
            prefixes.add(one.prefix)
            out.append(one)
    for one in ordered:
        if one not in out and len(out) < MAX_PATHS:
            out.append(one)
    return out


def _ask(client: ScopedHttpClient, url: str, *, anonymous: bool) -> ScopedResponse | None:
    try:
        return client.request(
            "GET", url, {"Accept": "application/json, */*;q=0.5"}, anonymous=anonymous
        )
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _shape(text: str) -> tuple[str, frozenset[str]] | None:
    """What a JSON body is: a list (named by whether it holds an item), or
    an object with these names."""
    try:
        held = json.loads(text)
    except ValueError:
        return None
    if isinstance(held, list):
        return ("list" if held else "empty"), frozenset()
    if isinstance(held, dict):
        return "object", frozenset(str(k) for k in held)
    return None


_NOTICE_KEYS = frozenset({"message", "detail", "status", "code", "success"})


def _serves(resp: ScopedResponse | None) -> bool:
    """Whether ``resp`` is an answer of the API with something in it: a 200
    in JSON that holds a list with an item, or an object that is neither an
    error nor a notice. A refusal written into a 200, an empty list and a
    page of HTML are not."""
    if resp is None or resp.status != 200:
        return False
    text = (resp.text or "").strip()
    shape = _shape(text)
    if shape is None or shape[0] == "empty":
        return False
    if shape[0] == "object":
        names = {n.lower() for n in shape[1]}
        if names & _ERROR_KEYS or names <= _NOTICE_KEYS:
            return False
    return not (len(text) < 400 and _SAYS_NO.search(text))


def _alike(a: ScopedResponse, b: ScopedResponse) -> bool:
    """Whether two answers are the same kind of thing: both a JSON list, or
    both an object that shares half its names."""
    one, other = _shape(a.text or ""), _shape(b.text or "")
    if one is None or other is None or one[0] != other[0]:
        return False
    if one[0] == "list":
        return True
    shared = one[1] & other[1]
    return bool(shared) and len(shared) * 2 >= min(len(one[1]), len(other[1]))


def check(client: ScopedHttpClient, base_url: str, ctx: Any) -> Iterator[RawFinding]:
    """Ask the older versions of the versioned addresses the run knows."""
    signed_in = getattr(client, "auth", None) is not None
    # older version prefix -> (each path that answered there, whether with
    # the session), and the first answer, kept as the finding's proof
    served: dict[str, list[tuple[str, bool]]] = {}
    proof_of: dict[str, ScopedResponse] = {}
    for one in known(base_url, ctx):
        key = f"api-version:{urlsplit(one.url).path}"
        if key in ctx.once:
            continue
        ctx.once.add(key)
        now_anon = _ask(client, one.url, anonymous=True)
        if now_anon is None:
            continue
        now_auth = (
            _ask(client, one.url, anonymous=False) if signed_in and now_anon.status != 200 else None
        )
        current = now_anon if now_anon.status == 200 else now_auth
        if not (_serves(current) or now_anon.status in _REFUSED):
            continue  # nothing is there now: no older version of it to ask about
        made_up = one.at(one.version + _MADE_UP_STEP)
        absent = _ask(client, made_up, anonymous=True)
        if absent is None or absent.status == 200:
            continue  # every version is answered: the number decides nothing here
        # The made-up version with the session, asked once and only when an
        # older version answered the session alone: a gate that refuses
        # every path to a visitor may answer every path to a signed-in user.
        absent_signed_in: list[ScopedResponse | None] = []
        older = [v for v in dict.fromkeys((one.version - 1, 1)) if 1 <= v < one.version]
        for version in older[:MAX_OLDER]:
            url = one.at(version)
            path = urlsplit(url).path
            old_anon = _ask(client, url, anonymous=True)
            if old_anon is None:
                continue
            if _serves(old_anon):
                if now_anon.status in _REFUSED:
                    yield _bypass(one, version, path, now_anon, old_anon, now_auth)
                else:
                    served.setdefault(_prefix_at(one, version), []).append((path, False))
                    proof_of.setdefault(_prefix_at(one, version), old_anon)
                continue
            if not (old_anon.status in _REFUSED and signed_in):
                continue
            old_auth = _ask(client, url, anonymous=False)
            if old_auth is None or not _serves(old_auth):
                continue
            if not absent_signed_in:
                absent_signed_in.append(_ask(client, made_up, anonymous=False))
            gate = absent_signed_in[0]
            if gate is None or gate.status == 200:
                continue  # with the session every version is answered
            served.setdefault(_prefix_at(one, version), []).append((path, True))
            proof_of.setdefault(_prefix_at(one, version), old_auth)
    for prefix, paths in served.items():
        yield _served(prefix, paths, proof_of[prefix])


def _prefix_at(one: Versioned, version: int) -> str:
    """The path of ``one`` up to its version, with ``version`` in its place."""
    path = urlsplit(one.url).path
    return f"{path[: one.start]}{version}"


def _served(prefix: str, paths: list[tuple[str, bool]], answer: ScopedResponse) -> RawFinding:
    finding = RawFinding(
        title=f"An older version of the API still answers: {prefix}",
        description=(
            f"The run knows this API at a later version, and the same address one or more "
            f"versions down ({prefix}) still answers with content, on the same terms as the "
            "current one: nothing was served there that the current version refuses. That is "
            "no weakness by itself, and an older version may be kept on purpose. It is "
            "reported because an older version is part of what has to be kept, patched and "
            "tested: the scan tested the addresses it was given, and whoever owns the API "
            "should say whether this version is still meant to be reachable and until when. "
            "A made-up version at the same address was not answered, so the version in the "
            "path is read by the server."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        cwe="CWE-0",  # an inventory fact, not a weakness class
        owasp_category="A05:2021",
        cvss_vector=_NO_IMPACT,
        endpoint=prefix,
        param="older-version",
        evidence="\n".join(
            f"GET {p}"
            + (" with the scan's session" if session else "")
            + " -> HTTP 200 with content"
            for p, session in paths[:8]
        )
        + (f"\n… and {len(paths) - 8} more" if len(paths) > 8 else ""),
        remediation=(
            "Decide for each version whether it is supported. Retire the ones that are not "
            "(answer 410 Gone), and keep the ones that are in the inventory, with the same "
            "protections and the same testing as the current version."
        ),
        check="api_exposure.old_version_served",
    )
    finding.proof = exchanges.proof(answer, "the older version's answer")
    return finding


def _bypass(
    one: Versioned,
    version: int,
    path: str,
    now_anon: ScopedResponse,
    old_anon: ScopedResponse,
    now_auth: ScopedResponse | None,
) -> RawFinding:
    current = urlsplit(one.url).path
    sure = now_auth is not None and now_auth.status == 200 and _alike(now_auth, old_anon)
    if sure:
        basis = (
            "With the scan's session the current version answers, and what the older "
            "version hands out without one is the same kind of answer (the same structure)."
        )
    else:
        basis = (
            "This is a lead in one respect: the scan could not hold the older version's "
            "answer against the current version's, so whether it is the same data is for a "
            "person to confirm."
        )
    finding = RawFinding(
        title=f"Older API version answers without the sign-in the current one asks for: {path}",
        description=(
            f"{current} refuses a request that carries no session (HTTP {now_anon.status}). "
            f"The same address at version {version} ({path}) answers the same request with "
            "content (HTTP 200). The sign-in the current version asks for can be walked "
            "around by asking the older version, which was left running with weaker "
            "requirements. A made-up version at the same address was not answered, so this "
            "is the older version's own answer and not a page served for every path. " + basis
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH if sure else Confidence.MEDIUM,
        cwe="CWE-288",
        owasp_category="A07:2021",
        cvss_vector=_BYPASS,
        endpoint=path,
        param="older-version",
        evidence=(
            f"GET {current} with no session -> HTTP {now_anon.status}\n"
            f"GET {path} with no session -> HTTP {old_anon.status}, "
            f"{len(old_anon.text or '')} characters of {_kind(old_anon)}"
        ),
        remediation=(
            "Retire the older version (answer 410 Gone), or put it behind the same "
            "authentication and authorization as the current one. Keep an inventory of every "
            "version that is deployed, and apply each security change to all of them."
        ),
        check="api_exposure.old_version_skips_sign_in",
    )
    finding.proof = exchanges.proof(old_anon, "the older version, asked with no session")
    return finding


def _kind(resp: ScopedResponse) -> str:
    shape = _shape(resp.text or "")
    if shape is None:
        return "text"
    return "a JSON object" if shape[0] == "object" else "a JSON list"
