"""The destructive classes: the registry, and the rules they run under.

Destructive checks actively attack a target (injection, guessed logins,
file-upload abuse) rather than merely reading it. They run only behind the
two-key authorization enforced upstream:

  1. the project carries ``allow_destructive`` (itself RoE-gated), and
  2. the individual scan opted in with ``destructive=True``.

Even then, every request still passes the same egress policy — scope allowlist,
authorization window, private/metadata-IP rules — and the kill switch is checked
before each request. The only thing the authorization relaxes is the HTTP-method
guard (see ``transport.DESTRUCTIVE_METHODS``).

What each class sends is in ``attacks.py``: enough to show that the weakness
is there, bounded for the run, and nothing that reads or removes the target's
data. What it does to the target all the same — a form sent many times, a
login sent wrong passwords, files left behind — is in the plan a reviewer
approves. A project's Rules of Engagement may authorize less than that, or
more:

  - less: mark a class with :func:`stub` (or register a function that does
    nothing) and it is neither planned as traffic nor run — the plan and the
    scan's timeline say it is not implemented in this build;
  - more: register a function of your own in ``DESTRUCTIVE_CHECKS``. It is
    planned, counted and run like the built-in ones.

A check is called once for each address the run looks at: the target's base
URL, each approved function of a Focus scan, each page a crawl found.

An API has functions rather than pages, and a class has a second function for
those (``API_CHECKS``, ``api_attacks.py``): called once for each function a
scan is scoped to, placeholders in its path and all. A class that only has
that one (``api_attacks.API_ONLY``) is planned and run only in a scan that is
scoped to functions.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

from app.enums import DestructiveClass
from app.scanning import api_attacks, attacks
from app.scanning.api_attacks import ApiFunction
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient

Check = Callable[[ScopedHttpClient, str], Iterator[RawFinding]]
ApiCheck = Callable[[ScopedHttpClient, str, ApiFunction], Iterator[RawFinding]]

# The registered functions that do nothing (see :func:`stub`).
_STUBS: set[Check] = set()


def stub(fn: Check) -> Check:
    """Marks a destructive class that this build does not implement. The plan
    and the scan's timeline say so instead of presenting it as run. None of
    the built-in classes is one; a deployment whose Rules of Engagement leave
    a class out registers a marked function for it."""
    _STUBS.add(fn)
    return fn


def not_implemented(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """A class that sends nothing: register it for one this deployment does
    not run (``DESTRUCTIVE_CHECKS[DestructiveClass.BRUTE_FORCE] = not_implemented``)."""
    return
    yield  # pragma: no cover - marks this a generator with no output


stub(not_implemented)

DESTRUCTIVE_CHECKS: dict[DestructiveClass, Check] = {
    DestructiveClass.ACTIVE_SQL_INJECTION: attacks.check_active_sql_injection,
    DestructiveClass.BRUTE_FORCE: attacks.check_brute_force,
    DestructiveClass.COMMAND_INJECTION: attacks.check_command_injection,
    DestructiveClass.FILE_UPLOAD_ABUSE: attacks.check_file_upload_abuse,
}

# What a class sends to one function of an API, beside what it sends to pages.
API_CHECKS: dict[DestructiveClass, ApiCheck] = {
    DestructiveClass.ACTIVE_SQL_INJECTION: api_attacks.check_sql_injection,
    DestructiveClass.COMMAND_INJECTION: api_attacks.check_command_injection,
    DestructiveClass.BRUTE_FORCE: api_attacks.check_brute_force,
    DestructiveClass.API_ACCESS_CONTROL: api_attacks.check_access_control,
    DestructiveClass.API_INPUT_VALIDATION: api_attacks.check_input_validation,
}

# A class that is not sent at pages or at functions: it runs the one flow a
# scan was asked for (app/scanning/flows.py), and is planned for nothing else.
FLOW_ONLY: frozenset[DestructiveClass] = frozenset({DestructiveClass.BUSINESS_FLOW})

FLOW_EFFECTS = (
    "the flow is run to its end once for each test, doing each time what the flow does: "
    "WHAT IT MAKES — an order, a transfer, a booking — IS MADE EACH TIME AND STAYS; nothing "
    "of it is taken back. A run that does not go through is brought to its end as recorded, "
    "so that nothing is left half done"
)

# What a stage or a plan says of a class that is still a stub.
NOT_IMPLEMENTED = "not implemented in this build — nothing was sent"


def is_implemented(test_class: DestructiveClass) -> bool:
    """Whether this build has a check for ``test_class`` that does anything:
    one is registered, and it is not marked as a stub."""
    fn = DESTRUCTIVE_CHECKS.get(test_class)
    if fn is None:
        return test_class in API_CHECKS or test_class in FLOW_ONLY
    return fn not in _STUBS


def planned(scoped: bool) -> list[DestructiveClass]:
    """The classes a destructive scan plans: all of them, less those that
    work on an API's functions alone when the scan is scoped to none — and
    never the one that runs a flow, which is a scan of its own."""
    return [
        d
        for d in DestructiveClass
        if d not in FLOW_ONLY and (scoped or d not in api_attacks.API_ONLY)
    ]


def run_destructive_check(
    test_class: DestructiveClass, client: ScopedHttpClient, base_url: str
) -> Iterator[RawFinding]:
    """Run one destructive class, yielding each finding as it is produced — so
    a run that is halted or out of budget part-way through keeps what the
    class had already found."""
    fn = DESTRUCTIVE_CHECKS.get(test_class)
    if fn is None:
        return
    for rf in fn(client, base_url):
        rf.test_class = test_class.value
        yield rf


def _built_in(test_class: DestructiveClass) -> bool:
    """Whether ``test_class`` is this build's own: not switched off, and not
    replaced by a deployment's function. What a deployment registered for a
    class is all that class does there — its Rules of Engagement decided it —
    so the functions of an API are attacked only by a class left as it came."""
    fn = DESTRUCTIVE_CHECKS.get(test_class)
    if fn is None:
        return test_class in API_CHECKS or test_class in FLOW_ONLY
    return getattr(fn, "__module__", "") == attacks.__name__


def run_api_check(
    test_class: DestructiveClass, client: ScopedHttpClient, base_url: str, function: ApiFunction
) -> Iterator[RawFinding]:
    """Run one destructive class on one function of an API, as
    :func:`run_destructive_check` runs it on a page. A class a deployment
    switched off (a stub) or replaced sends nothing to functions."""
    fn = API_CHECKS.get(test_class)
    if fn is None or not _built_in(test_class):
        return
    for rf in fn(client, base_url, function):
        rf.test_class = test_class.value
        yield rf


def tests_sign_ins(test_class: DestructiveClass) -> bool:
    """Whether a run of ``test_class`` also sends the target's own sign-in
    wrong sign-ins (scanning/signin_tests.py): the built-in brute force. A
    deployment's own function in its place sends what it sends, and no more."""
    return test_class == DestructiveClass.BRUTE_FORCE and _built_in(test_class)


def tests_sign_in_sql(test_class: DestructiveClass) -> bool:
    """Whether a run of ``test_class`` also writes a quote and a pause into
    the target's own sign-in (``signin_tests.check_sql``): the built-in SQL
    injection."""
    return test_class == DestructiveClass.ACTIVE_SQL_INJECTION and _built_in(test_class)


def uses_the_sign_in(test_class: DestructiveClass) -> bool:
    """Whether ``test_class`` sends anything to the target's own sign-in, and
    so needs to know the accounts the target signs in with."""
    return tests_sign_ins(test_class) or tests_sign_in_sql(test_class)


def request_bound(test_class: DestructiveClass, scoped: bool = False) -> int:
    """The most ``test_class`` sends in one run, for the plan's estimate: the
    built-in class's own bound, a nominal figure for a deployment's own
    function (what it sends is the deployment's to say). ``scoped`` adds what
    the class sends to the functions of a scan that is scoped to some."""
    if not is_implemented(test_class):
        return 0
    if not _built_in(test_class):
        return _NOMINAL_REQUESTS.get(test_class, 1)
    on_functions = api_attacks.RUN_BOUND.get(test_class, 0) if scoped else 0
    return attacks.RUN_BOUND.get(test_class, 0) + on_functions


_NOMINAL_REQUESTS: dict[DestructiveClass, int] = {
    DestructiveClass.ACTIVE_SQL_INJECTION: 10,
    DestructiveClass.BRUTE_FORCE: 25,
    DestructiveClass.COMMAND_INJECTION: 10,
    DestructiveClass.FILE_UPLOAD_ABUSE: 5,
}


def effects(test_class: DestructiveClass) -> str:
    """What the built-in class does to the target beside showing a weakness,
    for the plan ("" for a deployment's own function: that is its to say)."""
    fn = DESTRUCTIVE_CHECKS.get(test_class)
    if test_class in FLOW_ONLY:
        return FLOW_EFFECTS
    if fn is None:
        return api_attacks.EFFECTS.get(test_class, "") if test_class in API_CHECKS else ""
    if getattr(fn, "__module__", "") != attacks.__name__:
        return ""
    return attacks.EFFECTS.get(test_class, "")


def asked(client: ScopedHttpClient, test_class: DestructiveClass) -> dict[str, list[str]]:
    """The places ``test_class`` attacked in this run, for its coverage entry:
    per path, the parameters it tried there ("" where it took the form or the
    function as a whole — a login, an upload, who a function answers)."""
    return attacks.asked_by(client, test_class)


def notes(client: ScopedHttpClient, test_class: DestructiveClass) -> str:
    """What the class has to say of this run beside its findings — files it
    left on the target, forms it left alone, a login that began to refuse —
    as one sentence for the stage's detail ("" when nothing)."""
    return "; ".join(attacks.notes_for(client, test_class))
