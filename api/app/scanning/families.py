"""The families of tests a round of a pentest can hold.

A pentest (app/pentests.py) is a chain of scans, its rounds. What a round
runs is chosen — by the round designer (app/ai/agents/rounds.py), and then by
the person who approves it — from this list and from nothing else: a family
is a fixed set of what the engine already does (built-in checks, the input
tests, one destructive class, an external engine), with what it needs before
it can run and what it does to the target. A name that is not here is not
something a round can do, whoever wrote it.

This module decides nothing about a target by itself: :class:`Situation` is
what the caller found out (app/pentests.py reads it from the database), and
:func:`unavailable` and :func:`plan_arguments` are pure functions of it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.enums import DestructiveClass, ScanIntensity, TestClass
from app.scanning import api_attacks, destructive, graphql_mutations, input_tests, planner

# What a family is made of.
RECON, CHECKS, INPUTS, ATTACK, ENGINE = "recon", "checks", "inputs", "attack", "engine"
# …and the one a model writes the requests of (app/scanning/composed.py).
MODEL = "model"
MODEL_REQUESTS = "model_requests"

# Coverage keys beside the test classes: what a run records under.
CRAWL_KEY = "crawl"


@dataclass(frozen=True)
class Family:
    key: str
    title: str
    kind: str
    # What it does, and what that does to the target, in a sentence: what a
    # person approving a round reads beside its name.
    does: str
    # The built-in checks it runs (a reconnaissance or a family of checks).
    checks: tuple[TestClass, ...] = ()
    # The destructive class it is, or the engine.
    attack: DestructiveClass | None = None
    engine: TestClass | None = None
    # It sends state-changing requests: both keys, the project's and the
    # scan's (README: non-destructive by default).
    both_keys: bool = False

    @property
    def coverage_keys(self) -> tuple[str, ...]:
        """Where a run records what this family did (``Scan.engines``)."""
        if self.kind == RECON:
            return (CRAWL_KEY, *(c.value for c in self.checks))
        if self.kind == CHECKS:
            return tuple(c.value for c in self.checks)
        if self.kind == INPUTS:
            return (TestClass.INPUT_VALIDATION.value,)
        if self.attack is not None:
            return (self.attack.value,)
        if self.engine is not None:
            return (self.engine.value,)
        if self.kind == MODEL:
            return (MODEL_REQUESTS,)
        return ()


def _attack(d: DestructiveClass, title: str, does: str) -> Family:
    return Family(d.value, title, ATTACK, does, attack=d, both_keys=True)


RECONNAISSANCE = "recon"
ENUMERATION = "enumeration"
NETWORK_SERVICES = "network_services"
INPUT_TESTS = "input_tests"
# ZAP attacking, beside ZAP reading: the same engine, another plan.
ZAP_ACTIVE = "zap_active"
# The GraphQL check asked by POST, beside the reconnaissance asking by GET:
# the same check, sent as the application's own pages send it.
GRAPHQL_FIELDS = "graphql_fields"
# …and the mutations a round noted in the endpoint's schema, sent by name.
GRAPHQL_MUTATIONS = "graphql_mutations"

_ALL: tuple[Family, ...] = (
    Family(
        RECONNAISSANCE,
        "Reconnaissance",
        RECON,
        "Crawls the target's own pages, rendering each in a browser, keeps what it finds "
        "(pages, parameters, every input a page asks a visitor to fill in) and runs the "
        "Active checks on each page. GET only; nothing is changed",
        # Read where the planner keeps them, so a check moved to another
        # intensity is not described by the old one here.
        checks=tuple(planner._INTENSITY_CHECKS[ScanIntensity.ACTIVE]),
    ),
    Family(
        ENUMERATION,
        "Directories and sensitive files",
        CHECKS,
        "Asks the host for a list of directory names and of files that should not be "
        "served (backups, configuration, version control). GET only; nothing is changed",
        checks=(TestClass.DIRECTORY_LISTING, TestClass.SENSITIVE_FILES),
    ),
    Family(
        NETWORK_SERVICES,
        "Network services",
        CHECKS,
        "Opens a TCP connection to the common ports of the host, listens for a moment and "
        "closes it. Nothing is sent and no login is tried",
        checks=(TestClass.NETWORK_SERVICES,),
    ),
    Family(
        INPUT_TESTS,
        "Input tests",
        INPUTS,
        "Sends each chosen form as a browser would, once with valid values and once per "
        "test with one field breaking a rule or holding what a field of its kind should "
        "not. Forms sent by GET change nothing; forms sent by POST do what the form does "
        "each time, and are sent only with the destructive authorization",
    ),
    Family(
        GRAPHQL_FIELDS,
        "GraphQL fields, asked by POST",
        CHECKS,
        "Asks the GraphQL endpoint a round found the way its own pages ask it, by POST: "
        "each field of its query type that takes text, once as intended and once with a "
        "quote in the value, and one request that holds two queries. Queries only — never "
        "a mutation, and no field named for what it does; a query that is asked still "
        "does whatever the field does",
        checks=(TestClass.GRAPHQL,),
        both_keys=True,
    ),
    Family(
        GRAPHQL_MUTATIONS,
        "GraphQL mutations",
        CHECKS,
        "Sends the mutations of the GraphQL endpoint that an earlier round noted, each "
        f"by name as the plan lists it and no other — at most {graphql_mutations.MAX_PER_TEST} "
        "a test: a marked value in the text of one that makes something, and the pages "
        "read again for it; an address of the callback listener in an argument that "
        "names one; a command that prints a number after an argument a tool is run with. "
        "Never a mutation that changes or removes what is there, or one named for a "
        "payment, a message, an account or a file. What a mutation makes each time it is "
        "sent stays. The endpoint's query fields are asked by POST as well",
        checks=(TestClass.GRAPHQL,),
        both_keys=True,
    ),
    _attack(
        DestructiveClass.ACTIVE_SQL_INJECTION,
        "SQL injection",
        "Sends the parameters and forms of the round's pages — and, where the target has "
        "approved functions, the parameters of each — conditions and pauses that show "
        "whether a value reaches a database query. Where the scan signs in with a form, "
        "the target's own sign-in is sent a quote and a pause too, as a user that does not "
        "exist. Reads nothing out of the database",
    ),
    _attack(
        DestructiveClass.COMMAND_INJECTION,
        "Command injection",
        "Sends the parameters and forms of the round's pages — and, where the target has "
        "approved functions, the parameters of each — values that show whether a value "
        "reaches a shell: a pause, an echo. Runs nothing else",
    ),
    _attack(
        DestructiveClass.BRUTE_FORCE,
        "Default passwords",
        "Sends each login of the round's pages, and each approved function that signs in, "
        "a short list of default sign-ins. Where "
        "the scan signs in with a form, the target's own sign-in is also sent a few wrong "
        "passwords for a user name that does not exist and for an account of the target, "
        "to see whether it tells them apart; a further account of the target — never the "
        "scan's own — is sent ten wrong passwords in a row and signed in again, which locks "
        "it where the sign-in locks accounts; a login with a one-time code on a step of its "
        "own is sent ten wrong codes and then the right one; and a password-reset form is "
        "sent only where the target's settings name it and an account whose mailbox the "
        "tester owns",
    ),
    _attack(
        DestructiveClass.FILE_UPLOAD_ABUSE,
        "File upload",
        "Sends each upload form of the round's pages small marked files of kinds a server "
        "should refuse, and asks whether they are served back",
    ),
    _attack(
        DestructiveClass.API_ACCESS_CONTROL,
        "API access control",
        "Asks each approved function of the API that is read as nobody, and for objects "
        "of another number, to see who is answered. Where the target has a further account, "
        "each function that writes to an object is also sent for one account's object by "
        "another account, with that other account's own values: what a write changed is "
        "sent back, and a DELETE is sent only for an object the round made itself",
    ),
    _attack(
        DestructiveClass.API_INPUT_VALIDATION,
        "API input validation",
        "Sends each approved function that writes, and whose specification states its "
        "body, a valid body and then one with each stated rule broken. Each request does "
        "what the function does",
    ),
    Family(
        TestClass.NUCLEI.value,
        "Nuclei templates",
        ENGINE,
        "Runs the imported Nuclei templates (known vulnerabilities and misconfigurations) "
        "against the target. Without the destructive authorization only templates whose "
        "requests are GET, HEAD or OPTIONS",
        engine=TestClass.NUCLEI,
    ),
    Family(
        TestClass.ZAP.value,
        "ZAP passive scan",
        ENGINE,
        "Has ZAP walk the site and read every answer for what it gives away. It attacks nothing",
        engine=TestClass.ZAP,
    ),
    Family(
        ZAP_ACTIVE,
        "ZAP active scan",
        ENGINE,
        "Has ZAP attack, with its vetted rules, the pages earlier rounds found and what "
        "each offers — nothing it finds by itself. A form sent by POST is sent many times, "
        "each time doing what it does",
        engine=TestClass.ZAP,
        both_keys=True,
    ),
    Family(
        MODEL_REQUESTS,
        "Requests a model writes",
        MODEL,
        "A model is shown the places the rounds found, one address at a time, and writes "
        "requests for them: a place, a value and what would prove something. The engine "
        "checks each against its rules, sends it through the scan like any other request, "
        "and code decides what the answer showed — a model's word is never a finding. "
        "Without the destructive authorization it may only look (a GET of a path) and ask "
        "a place as another account; with it, it writes values and requests by POST, PUT "
        "and PATCH, each of which does what the request does. Never DELETE, never another "
        "host. An excerpt of the answers to its own requests is shown to the model, masked "
        "and cut: that is content of the target at the model's provider",
    ),
)

FAMILIES: dict[str, Family] = {f.key: f for f in _ALL}

# The round a pentest starts with, which needs no design: there is nothing
# yet to design from.
FIRST_ROUND: tuple[str, ...] = (RECONNAISSANCE,)


def effects(family: Family) -> str:
    """What the family does to the target beside showing a weakness — the
    class's own words, where it is a destructive class ("" otherwise)."""
    return destructive.effects(family.attack) if family.attack is not None else ""


@dataclass
class Situation:
    """What is so for one target at one moment, as far as it decides which
    families can run. Found out by the caller; nothing here is the model's."""

    # Both keys can be turned: the project authorizes destructive testing and
    # the license carries it.
    destructive: bool = False
    # The project's Rules of Engagement authorize a port scan.
    port_scan: bool = False
    nuclei: bool = False  # installed, templates imported, licensed
    zap: bool = False  # installed, licensed
    render: bool = False  # a browser is installed
    # Approved functions of the target's API (0 where the license has no
    # Focus scans: they cannot be scoped to).
    functions: int = 0
    # What the pentest's rounds have found so far.
    pages: int = 0
    forms: int = 0  # forms with at least one input the engine can test
    post_forms: int = 0
    # The GraphQL endpoint a round found ("" where none has).
    graphql: str = ""
    # The mutations of its schema a round noted that the three tests would
    # send (app/scanning/graphql_mutations.py): how many.
    graphql_mutations: int = 0
    # Checks switched off in Scan configuration.
    disabled: frozenset[TestClass] = field(default_factory=frozenset)
    # Why no model may write requests for this project now ("" = one may):
    # the project's switch, the AI level, a model, the license, the month's
    # cap (app/ai/composer.py). The default is what a caller that did not
    # ask is told.
    model_requests: str = "nobody asked whether a model may write requests for this project"


def unavailable(family: Family, s: Situation) -> str:
    """Why ``family`` cannot run for a target in situation ``s`` ("" = it
    can). Said to the designer and to the person, so that what was left out
    is not read as what was not thought of."""
    if family.both_keys and not s.destructive:
        return (
            "it sends state-changing requests, and the project does not carry the "
            "destructive authorization (or the license does not include it)"
        )
    if family.kind == MODEL:
        if s.model_requests:
            return s.model_requests
        if not (s.pages or s.functions):
            return "no round has found the target's pages yet: a reconnaissance comes first"
        return ""
    if family.kind in (RECON, CHECKS):
        left = [c for c in family.checks if c not in s.disabled]
        if not left:
            return "its checks are switched off in Scan configuration"
    if family.key in (GRAPHQL_FIELDS, GRAPHQL_MUTATIONS) and not s.graphql:
        return "no round has found a GraphQL endpoint: a reconnaissance comes first"
    if family.key == GRAPHQL_MUTATIONS and not s.graphql_mutations:
        return (
            "no round has read, in the endpoint's schema, a mutation these tests would "
            "send: it gives no schema, or none of its mutations is one that is sent"
        )
    if family.key == NETWORK_SERVICES and not s.port_scan:
        return "the project's Rules of Engagement do not authorize a port scan"
    if family.kind == INPUTS:
        if TestClass.INPUT_VALIDATION in s.disabled:
            return "input validation is switched off in Scan configuration"
        if not s.forms:
            return (
                "no round has found an input the engine can test yet: a reconnaissance comes first"
            )
        if s.forms == s.post_forms and not s.destructive:
            return (
                "every form found is sent by POST, and the project does not carry the "
                "destructive authorization"
            )
    if family.attack is not None:
        if not destructive.is_implemented(family.attack):
            return "this build does not implement it"
        if family.attack in api_attacks.API_ONLY:
            if not s.functions:
                return "the target has no approved functions in the Function Catalog"
        elif not s.pages and not (s.functions and runs_on_functions(family)):
            # An API has functions where a site has pages: a class that has a
            # second function for those has something to attack without a page.
            return "no round has found the target's pages yet: a reconnaissance comes first"
    if family.engine == TestClass.NUCLEI and not s.nuclei:
        return "Nuclei is not installed here, has no templates, or is not licensed"
    if family.engine == TestClass.ZAP and not s.zap:
        return "ZAP is not installed here or is not licensed"
    if family.key == ZAP_ACTIVE and not (s.pages or s.functions):
        return "no round has found the target's pages yet: a reconnaissance comes first"
    return ""


def runs_on_functions(family: Family) -> bool:
    """Whether ``family`` is a class that is also sent at the approved
    functions of an API (``destructive.API_CHECKS``), the placeholders of
    their paths filled in — beside the pages, or in their place."""
    return family.attack is not None and family.attack in destructive.API_CHECKS


def applicable(s: Situation) -> list[Family]:
    return [f for f in FAMILIES.values() if not unavailable(f, s)]


def known(keys: list[Any]) -> list[Family]:
    """The families ``keys`` names, in the list's own order, each once. A key
    that names none is left out: the caller counts what it dropped."""
    wanted = {str(k) for k in keys if isinstance(k, str)}
    return [f for f in FAMILIES.values() if f.key in wanted]


def plan_arguments(chosen: list[Family], s: Situation) -> dict[str, Any]:
    """What :func:`app.scanning.planner.build_plan` is asked for a round of
    ``chosen``: which checks, whether it crawls, which classes attack, which
    engines run. Families that cannot run in ``s`` are the caller's to have
    left out; one that slipped through asks for nothing it may not have —
    the planner and the runner hold the two keys themselves."""
    keys = {f.key for f in chosen}
    checks: list[TestClass] = []
    for f in chosen:
        if f.kind in (RECON, CHECKS):
            checks.extend(c for c in f.checks if c not in checks)
    attack = [f.attack for f in chosen if f.attack is not None]
    with_inputs = INPUT_TESTS in keys
    return {
        # The port scan is asked for by its own argument, as a person's plan
        # asks for it.
        "only_checks": [c for c in checks if c != TestClass.NETWORK_SERVICES],
        "port_scan": NETWORK_SERVICES in keys and s.port_scan,
        "crawl": RECONNAISSANCE in keys,
        "render": RECONNAISSANCE in keys and s.render,
        "use_nuclei": TestClass.NUCLEI.value in keys and s.nuclei,
        "use_zap": bool({TestClass.ZAP.value, ZAP_ACTIVE} & keys) and s.zap,
        # ZAP attacks where its active family was chosen (both keys; the
        # planner holds them again), and reads passively otherwise.
        "zap_active": ZAP_ACTIVE in keys and s.zap and s.destructive,
        # State-changing requests: for a class that attacks, for the POST forms
        # of input tests where there are any, and for a GraphQL endpoint's
        # queries sent by POST and the mutations a plan lists.
        "destructive": s.destructive
        and (
            bool(attack)
            or MODEL_REQUESTS in keys
            or ZAP_ACTIVE in keys
            or GRAPHQL_FIELDS in keys
            or GRAPHQL_MUTATIONS in keys
            or (with_inputs and s.post_forms > 0)
        ),
        "attack_classes": bool(attack),
        "attack_only": attack,
        # The mutations an earlier round noted are listed — each by name —
        # only for the family that sends them.
        "graphql_mutations": GRAPHQL_MUTATIONS in keys and s.destructive,
        # A model writes requests: read-only where the keys are not held.
        "model_requests": MODEL_REQUESTS in keys and not s.model_requests,
    }


def request_note(chosen: list[Family]) -> str:
    """What bounds a round, in a sentence for its proposal."""
    parts = []
    if any(f.kind == INPUTS for f in chosen):
        parts.append(
            f"input tests: at most {input_tests.MAX_FORMS} forms and {input_tests.MAX_CASES} tests"
        )
    if any(f.attack is not None for f in chosen):
        parts.append("each attack class is bounded for the whole run, however many pages")
    return "; ".join(parts)
