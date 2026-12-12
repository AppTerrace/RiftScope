"""What a check's requests can do to a target, declared for every check.

A scan is approved for what it may do, and "it sends GET only" is not that:
a GET can carry a string made to break a query, and a POST can be a sign-in.
So everything that sends a request for a scan declares an **impact class**
here, the scan's plan lists the classes it carries, the scan's client
refuses a request under a class the plan does not carry
(app/scanning/transport.py), and the run counts what it sent under each
(``Scan.timeline``). docs/adr/0010 has the decision;
``docs/impact-classes.md`` is this table written out (``python -m
app.scanning.impact``), and a test holds the two together.

The classes, from least to most:

  ``reads``          A request a visitor's browser could send: an address the
                     site links or publishes, by GET, HEAD or OPTIONS, with
                     headers a browser sends. Nothing made to break anything.
  ``signs_in``       Signing the test accounts in and out: the one kind of
                     request a scan without the destructive authorization
                     sends that changes state on the target (a session).
  ``probes``         A request that reads, carrying input made to provoke:
                     an injection string, a forged header, a guessed path, an
                     address asked as another account. By GET, HEAD or
                     OPTIONS — or a POST to a function a person marked as one
                     that only reads.
  ``changes_state``  The target's own functions that write, used as built: a
                     form sent, an object changed. What it makes stays.
  ``destructive``    Requests made to break in or break: attack payloads in
                     writes, guessed passwords, uploaded files, commands. May
                     damage data, lock accounts or load the target.

**Safe mode** is a scan that carries the first three and nothing else: no
request that changes state, except signing the test accounts in and out.
The last two need both keys of the destructive authorization (the project's
record permits it, and the scan asked for it): a class cannot be carried
without them whatever a plan says.

A declaration has two parts. ``impact`` is the class of the check's requests
in safe mode. ``with_keys`` is the class it rises to in a scan that holds
both keys, where it does more there (the crawl follows links named for an
action; a probe of a page's parameters is sent to such links too). A check
that never rises is refused a write even in a scan that holds both keys.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum

from app.enums import DestructiveClass, TestClass


class Impact(StrEnum):
    READS = "reads"
    SIGNS_IN = "signs_in"
    PROBES = "probes"
    CHANGES_STATE = "changes_state"
    DESTRUCTIVE = "destructive"


# From least to most, as a plan, a scan's page and a report list them.
ORDER: tuple[Impact, ...] = tuple(Impact)
# What safe mode carries.
SAFE: frozenset[Impact] = frozenset({Impact.READS, Impact.SIGNS_IN, Impact.PROBES})
# What only a scan that holds both keys of the destructive authorization carries.
WRITES: frozenset[Impact] = frozenset({Impact.CHANGES_STATE, Impact.DESTRUCTIVE})


@dataclass(frozen=True)
class Declared:
    impact: Impact
    # The class it rises to in a scan that holds both keys; None: the same.
    with_keys: Impact | None = None
    # What it sends, in a line: for the written-out table.
    sends: str = ""

    def in_scan(self, keys: bool) -> Impact:
        """Its class in a scan that holds both keys (``keys``) or does not."""
        return self.with_keys if keys and self.with_keys is not None else self.impact


# The names the request log files a run's requests under (a stage's key): the
# sign-in, the crawl, each check, each engine, each destructive class, and the
# requests a model writes.
LOGIN = "auth.login"
CRAWL = "crawl"
MODEL_REQUESTS = "model_requests"

_R, _S, _P, _C, _D = (
    Impact.READS,
    Impact.SIGNS_IN,
    Impact.PROBES,
    Impact.CHANGES_STATE,
    Impact.DESTRUCTIVE,
)

DECLARED: dict[str, Declared] = {
    LOGIN: Declared(_S, sends="the sign-in of the scan's own account, as its settings describe it"),
    CRAWL: Declared(
        _R,
        _C,
        "the pages the site links, and forms sent by GET with ordinary values; with both "
        "keys also links named for an action (add, delete). In a plan that looks for "
        "parameter names (Thorough) its class is probes: the pages are asked about a "
        "list of names",
    ),
    # ── what Passive runs ────────────────────────────────────────────────────
    TestClass.SECURITY_HEADERS: Declared(_R, sends="the pages already read"),
    TestClass.BANNER_DISCLOSURE: Declared(_R, sends="the pages already read"),
    TestClass.INSECURE_COOKIES: Declared(_R, sends="the pages already read"),
    TestClass.CORS_MISCONFIG: Declared(
        _P, sends="a page asked with an Origin header of another site, and of sites named like it"
    ),
    TestClass.TRANSPORT_SECURITY: Declared(_R, sends="the base address over the other scheme"),
    TestClass.TLS_CERTIFICATE: Declared(
        _R,
        sends="TLS handshakes, one for each protocol version; and to a server that speaks "
        "TLS 1.3 two ClientHellos that name key-exchange groups and offer a key share for "
        "none, to read which group it picks: no handshake is completed",
    ),
    TestClass.WELL_KNOWN_FILES: Declared(
        _R, sends="security.txt, robots.txt and the cross-domain policy files"
    ),
    TestClass.PAGE_CONTENT: Declared(_R, sends="the pages already read"),
    TestClass.CLIENT_SCRIPTS: Declared(
        _R, sends="the script files the pages load, and the source maps those name"
    ),
    # ── what Active adds ─────────────────────────────────────────────────────
    TestClass.VERBOSE_ERRORS: Declared(
        _P, sends="one address that is not there, with a quote in a parameter"
    ),
    TestClass.INPUT_REFLECTION: Declared(
        _P,
        _C,
        "a marker in each parameter of a page; with both keys also of a page named for an action",
    ),
    TestClass.OPEN_REDIRECT: Declared(
        _P,
        _C,
        "another site's address in redirect parameters; with both keys also of a page "
        "named for an action",
    ),
    TestClass.HTTP_METHODS: Declared(_R, sends="one OPTIONS request"),
    TestClass.API_EXPOSURE: Declared(
        _P,
        sends="the usual addresses of API documentation and a GraphQL schema; the opening "
        "handshake of the WebSocket addresses the target's scripts name, with another "
        "site's origin; the versioned API addresses the run knows, at older versions",
    ),
    TestClass.HOST_HEADER: Declared(_P, sends="one GET with forwarded-host headers"),
    TestClass.INJECTION_PROBES: Declared(
        _P,
        _D,
        "template arithmetic, a line break and a file path in each parameter; with both "
        "keys the same in the bodies of functions that write, and in the parameters of a "
        "page named for an action; and, where the target's settings declare it an AI "
        "application, the probes for one at a function marked as taking a prompt, two of "
        "which store a text through an approved function and remove it again where an "
        "approved DELETE takes it",
    ),
    TestClass.OUT_OF_BAND: Declared(
        _P,
        _C,
        "the callback listener's address in parameters that take an address; with both "
        "keys also of a page named for an action",
    ),
    TestClass.GRAPHQL: Declared(
        _P,
        _D,
        "queries by GET with a quote in an argument; with both keys queries by POST and, "
        "of the mutations the plan lists, those that make something: sent with marked "
        "markup, the callback listener's address or an echo command",
    ),
    TestClass.ACCESS_MATRIX: Declared(
        _P,
        _C,
        "each page asked as each test account and as nobody, by GET and HEAD; with both "
        "keys also the links named for an action",
    ),
    TestClass.SESSION_MANAGEMENT: Declared(
        _P,
        sends="pages asked by GET with an old, a changed, a malformed and no session; one "
        "spare session signed out (counted as signs_in)",
    ),
    # ── what Thorough adds ───────────────────────────────────────────────────
    TestClass.DIRECTORY_LISTING: Declared(_P, sends="the directories of the pages read"),
    TestClass.SENSITIVE_FILES: Declared(_P, sends="a list of file names sites leave behind"),
    # ── asked for by name ────────────────────────────────────────────────────
    TestClass.INPUT_VALIDATION: Declared(
        _C, sends="each approved form once valid, then once for each test of a field"
    ),
    TestClass.HOST_DISCOVERY: Declared(
        _P,
        sends="a connection attempt to each address of a range; where the plan says so, "
        "an ICMP echo and one query on a few UDP ports as well",
    ),
    TestClass.NETWORK_SERVICES: Declared(
        _P,
        _D,
        "a connection attempt to each listed TCP port of a host; where the plan says so, a "
        "greeting to each port that accepts and one query to each listed UDP port; to a "
        "service that announces itself as SSH one more connection, on which the algorithm "
        "lists it sends unasked are read (the scanner's SSH identification line is sent on "
        "it only where the installation is set to: RS_SCAN_SSH_IDENTIFICATION); with both "
        "keys, in a plan that says so, a short fixed list of default credentials at the "
        "services found",
    ),
    # ── the external engines ─────────────────────────────────────────────────
    TestClass.NUCLEI: Declared(
        _P,
        _D,
        "the screened templates, by GET, HEAD and OPTIONS; with both keys also those "
        "marked intrusive, by any method",
    ),
    TestClass.ZAP: Declared(
        _R,
        _D,
        "each page of the run once, read by ZAP's passive rules; with both keys, in a "
        "plan that says so, ZAP's active scan of their parameters",
    ),
    # ── the destructive classes (both keys) ──────────────────────────────────
    DestructiveClass.ACTIVE_SQL_INJECTION: Declared(_D, sends="SQL payloads in forms and bodies"),
    DestructiveClass.BRUTE_FORCE: Declared(_D, sends="a short list of passwords at the sign-in"),
    DestructiveClass.COMMAND_INJECTION: Declared(_D, sends="shell syntax in forms and bodies"),
    DestructiveClass.FILE_UPLOAD_ABUSE: Declared(_D, sends="files a server should refuse"),
    DestructiveClass.API_ACCESS_CONTROL: Declared(
        _C, sends="the approved functions asked as each account, their writes included"
    ),
    DestructiveClass.API_INPUT_VALIDATION: Declared(
        _C, sends="the writes of the approved functions, each breaking one stated rule"
    ),
    DestructiveClass.BUSINESS_FLOW: Declared(
        _C, sends="the one recorded flow, run again with one thing wrong each time"
    ),
    # ── requests a model writes ──────────────────────────────────────────────
    MODEL_REQUESTS: Declared(
        _P,
        _D,
        "requests a model wrote, each screened before it is sent: a GET of a path, a place "
        "asked as another account; with both keys a value the model wrote, held to the "
        "rules of the attack classes' own values, by GET, POST, PUT or PATCH",
    ),
}

# A label nothing declared: it is held to reading, whatever the scan carries.
UNDECLARED = Declared(Impact.READS)


def of(label: str) -> Declared:
    """The declaration of what files its requests under ``label``."""
    return DECLARED.get(str(label), UNDECLARED)


def declared_in(
    label: str, *, zap_active: bool = False, discovers: bool = False, network_logins: bool = False
) -> Declared:
    """The declaration of ``label`` as it stands in one plan. Three depend on
    the plan: ZAP attacks only in a plan that says so (``zap_active``) and
    never rises in another; the network services check tries default
    credentials only in a plan that says so (``network_logins``) and never
    rises in another; and the crawl of a plan that looks for parameter
    names (``discovers``: content discovery's ``param_pages``, a Thorough
    plan) asks its pages about a list of names, which is a probe."""
    declared = of(label)
    if str(label) == TestClass.ZAP.value and not zap_active:
        return Declared(declared.impact, None, declared.sends)
    if str(label) == TestClass.NETWORK_SERVICES.value and not network_logins:
        return Declared(declared.impact, None, declared.sends)
    if str(label) == CRAWL and discovers:
        return Declared(Impact.PROBES, declared.with_keys, declared.sends)
    return declared


def in_plan(
    label: str,
    *,
    keys: bool,
    zap_active: bool = False,
    discovers: bool = False,
    network_logins: bool = False,
) -> Impact:
    """The class of ``label`` in one plan, in a scan that holds both keys or
    does not."""
    return declared_in(
        label, zap_active=zap_active, discovers=discovers, network_logins=network_logins
    ).in_scan(keys)


def carried(
    labels: Iterable[str],
    *,
    keys: bool,
    zap_active: bool = False,
    discovers: bool = False,
    signs_in: bool = False,
    network_logins: bool = False,
) -> list[str]:
    """The classes a plan carries: those of everything it runs (``labels``),
    in a scan that holds both keys of the destructive authorization or does
    not; ``signs_in`` where its target has a login. Reading is every plan's:
    a scan reads its target's base address before anything else."""
    have = {Impact.READS}
    if signs_in:
        have.add(Impact.SIGNS_IN)
    for label in labels:
        declared = declared_in(
            label, zap_active=zap_active, discovers=discovers, network_logins=network_logins
        )
        # With both keys a check still sends what it sends without them, and
        # what it rises to beside it: both are the plan's.
        have.add(declared.impact)
        have.add(declared.in_scan(keys))
    if not keys:
        have -= WRITES
    return [i.value for i in ORDER if i in have]


def facts_of(plan: Mapping[str, object]) -> dict[str, bool]:
    """What of a stored plan a declaration depends on (:func:`declared_in`)."""
    discovery = plan.get("content_discovery")
    if not isinstance(discovery, Mapping):
        discovery = {}
    return {
        "zap_active": bool(plan.get("zap_active")),
        "discovers": bool(discovery.get("param_pages")),
        "network_logins": bool(plan.get("network_logins")),
    }


def plan_labels(plan: Mapping[str, object]) -> list[str]:
    """What a stored plan runs, as the request log names it."""
    labels = [str(t) for t in _listed(plan.get("test_classes"))]
    labels += [str(d) for d in _listed(plan.get("destructive_classes"))]
    if plan.get("crawl"):
        labels.append(CRAWL)
    if plan.get("model_requests"):
        labels.append(MODEL_REQUESTS)
    return labels


def _listed(value: object) -> list[object]:
    return list(value) if isinstance(value, list | tuple) else []


def of_plan(plan: Mapping[str, object], *, keys: bool) -> frozenset[Impact]:
    """What a run of ``plan`` carries: the classes the plan lists (a plan
    made before plans listed them: what its checks declare now), and never a
    class that needs both keys in a run that does not hold them. Signing the
    test accounts in is every run's, whether or not the target had a login
    when the plan was made. A check whose declaration rose after the plan
    was approved is not carried by it: the approval was for what the plan
    said."""
    listed = plan.get("impact")
    names = (
        [str(n) for n in listed]
        if isinstance(listed, list)
        else carried(plan_labels(plan), keys=keys, **facts_of(plan))
    )
    have = {Impact(n) for n in names if n in Impact._value2member_map_}
    have |= {Impact.READS, Impact.SIGNS_IN}
    if not keys:
        have -= WRITES
    return frozenset(have)


def tally(counts: dict[str, dict[str, int]], label: str, impact: Impact | str) -> None:
    """One request sent under ``label`` as ``impact``, added to ``counts``."""
    row = counts.setdefault(str(label), {})
    row[str(impact)] = row.get(str(impact), 0) + 1


def totals(counts: Mapping[str, Mapping[str, int]]) -> dict[str, int]:
    """``counts`` summed over its labels, in the classes' order."""
    out: dict[str, int] = {}
    for i in ORDER:
        n = sum(int(row.get(i.value, 0) or 0) for row in counts.values())
        if n:
            out[i.value] = n
    return out


def may_write(client: object) -> bool:
    """Whether a check may send ``client`` a request that changes state: what
    the client says of whatever is sending now, or — for a stand-in that has
    no say — whether its context holds both keys."""
    ask = getattr(client, "may_write", None)
    if callable(ask):
        return bool(ask())
    return bool(getattr(getattr(client, "ctx", None), "allow_destructive", False))


# ── the table, written out ───────────────────────────────────────────────────

MEANS: dict[Impact, str] = {
    Impact.READS: (
        "A request a visitor's browser could send: an address the site links or "
        "publishes, by GET, HEAD or OPTIONS. Nothing made to break anything."
    ),
    Impact.SIGNS_IN: (
        "Signing the test accounts in and out: the one kind of request that changes "
        "state on the target (a session) without the destructive authorization."
    ),
    Impact.PROBES: (
        "A request that reads, carrying input made to provoke: an injection string, a "
        "forged header, a guessed path, an address asked as another account. By GET, "
        "HEAD or OPTIONS, or a POST to a function a person marked as one that only reads."
    ),
    Impact.CHANGES_STATE: (
        "The target's own functions that write, used as built: a form sent, an object "
        "changed. What it makes stays."
    ),
    Impact.DESTRUCTIVE: (
        "Requests made to break in or break: attack payloads in writes, guessed "
        "passwords, uploaded files, commands. May damage data, lock accounts or load "
        "the target."
    ),
}


def written_out() -> str:
    """``docs/impact-classes.md``: the classes, every declaration, and what a
    scan of each intensity carries and runs."""
    from app.enums import ScanIntensity
    from app.scanning import planner

    def cell(text: str) -> str:
        return text.replace("|", "\\|")

    lines = [
        "# Impact classes: what each check may send",
        "",
        "Generated from `api/app/scanning/impact.py` by `python -m app.scanning.impact` "
        "(run in `api/`); a test fails when this file and the code differ. Do not edit "
        "it by hand. The decision is in `docs/adr/0010-impact-classes.md`.",
        "",
        "## The classes",
        "",
        "| Class | What a request of it is |",
        "|---|---|",
    ]
    lines += [f"| `{i.value}` | {cell(MEANS[i])} |" for i in ORDER]
    lines += [
        "",
        "**Safe mode** is a scan that carries `reads`, `signs_in` and `probes` and "
        "nothing else: no request that changes state, except signing the test accounts "
        "in and out. `changes_state` and `destructive` are carried only by a scan that "
        "holds both keys of the destructive authorization: the project's authorization "
        "on record permits it, and the scan asked for it.",
        "",
        "## What each check declared",
        "",
        "The name is the one the request log and the scan's timeline file its requests "
        "under. A dash in the third column: it is refused a write in every scan.",
        "",
        "| Name | Class in safe mode | Class with both keys | What it sends |",
        "|---|---|---|---|",
    ]
    for label, declared in DECLARED.items():
        own = declared.impact
        risen = declared.with_keys
        safe = "not run in safe mode" if own in WRITES else f"`{own.value}`"
        with_keys = f"`{(risen or own).value}`" if (risen or own in WRITES) else "–"
        lines.append(f"| `{label}` | {safe} | {with_keys} | {cell(declared.sends)} |")
    lines += [
        "",
        "## What a scan of each intensity carries",
        "",
        "Without the destructive authorization, for a target with a login. A crawl, "
        "where the plan has one, adds `crawl` (`reads`; `probes` in a Thorough plan, whose "
        "crawl asks the pages about a list of parameter names); the engines, where the plan "
        "has them, add `nuclei` (`probes`) and `zap` (`reads`). Active is the default.",
        "",
        "| Intensity | Carries | Checks |",
        "|---|---|---|",
    ]
    for intensity in (ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH):
        checks = [t.value for t in planner._INTENSITY_CHECKS[intensity]]
        has = carried(checks, keys=False, signs_in=True)
        lines.append(
            f"| {intensity.value} | {', '.join(f'`{c}`' for c in has)} | "
            f"{', '.join(f'`{c}`' for c in checks)} |"
        )
    lines += [
        "",
        "## What this does not hold",
        "",
        "- A link that changes something when it is requested, and is not named for "
        "what it does (no `add`, `delete` or other action word in its address), is "
        "requested like any page: a class is declared by the check, not learned from "
        "the target.",
        "- An engine's requests inside an HTTPS tunnel are not seen by the scope proxy: "
        "there its own configuration holds it to its class (the screened templates, "
        "ZAP's passive mode), and its requests are counted under the engine's class.",
        "- `changes_state` and `destructive` are permitted together, by the one "
        "destructive authorization; a plan still lists which of the two it carries, "
        "and the client holds the run to that.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.stdout.write(written_out())
