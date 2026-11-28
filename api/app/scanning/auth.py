"""Authenticated scanning — log in to a target and carry the session.

RiftScope scans anonymously by default. When a target's owner supplies
credentials (ownership is already verified before anything is scanned), the
scanner can present them so the authenticated surface is reachable too. Four
shapes are supported, from simplest to most involved:

  * ``HEADER``  — a static request header (e.g. ``Authorization: Bearer <jwt>``).
  * ``COOKIE``  — a static ``Cookie`` header (e.g. a session cookie pasted from
    a browser).
  * ``API_KEY`` — a key sent as a header or a query parameter.
  * ``FORM``    — replay a login once — an HTML form, or the JSON API a
    JavaScript sign-in page calls — capture the session (``Set-Cookie``, or a
    bearer token in the response), and re-login mid-scan if it is dropped.
    The login may take more than one request: a password asked for on the
    page after the username, and a one-time code (TOTP) sent with the
    password or on the page after it. Each step reads the form it is shown
    for its hidden fields, as the first does.
  * ``BROWSER`` — the scan's own browser signs in, as a person would.
  * ``DIGEST``  — HTTP Digest: a user name and a password, answered to each
    challenge of the target's by a hash (app/scanning/digest.py).
  * ``CERTIFICATE`` — a client certificate and nothing else.

Beside its shape a login may carry four more things. A **client certificate**
is presented on every connection to the target's own origin
(app/scanning/client_cert.py). A **signing rule** has every request signed as
it leaves (app/scanning/signing.py). A **refresh address** renews a token
that is about to end, or that the target no longer takes, before a whole
sign-in is tried (:meth:`AuthSession.refresh`). And a login whose code comes
by SMS or e-mail can say that **a person types the code**: the session then
asks whoever runs it (``AuthSession.code_from_person``) and waits.

Whatever the shape, a target may name a logged-in check — a URL only a
signed-in user is served, and text that page then holds. It is asked before a
scan and by *Test login*; a session nothing has confirmed is reported as
unverified, and one that is dropped and cannot be established again as lost.

Everything here runs *through* the scoped transport, so a login request is
scope-, window- and address-checked exactly like a probe. Credentials never
leave the egress boundary and are scrubbed from evidence and request logs
(:class:`Scrubber`). Logout links are skipped so a scan can't log itself out.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, quote_plus, unquote, urlencode, urljoin, urlsplit

from app.enums import TargetAuthKind
from app.scanning import client_cert, digest, login_steps, signing, totp

log = logging.getLogger("riftscope.auth")

# A login (and its logged-in check) often redirects — a successful sign-in lands
# on a dashboard via 302. The scan's own requests never follow redirects (open-
# redirect detection depends on that), so the auth flow follows them itself,
# bounded, carrying cookies, so the marker check lands on the real page.
MAX_LOGIN_REDIRECTS = 5

# A login request's low-level sender: egress-checked, method-unrestricted (a
# login POST is authorized, not an attack). Returns (status, headers, text).
LoginSender = Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, str], str]]
# Signs a browser login in: given the session and the one-time code of the
# moment ("" when it asks for none), hands back what the browser was given —
# ``cookies``, ``authorization``, ``steps``, ``refused_hosts``, ``error`` — or
# None when the browser did not get that far (app/scanning/render.py).
BrowserSignIn = Callable[["AuthSession", str], dict[str, Any] | None]

# Asks a person for the code a sign-in wants (sent to them by SMS or e-mail):
# given who is signing in, and whether the code they typed last for this
# sign-in was turned down, hands back what they typed, or None when nobody
# typed one in the time a run waits. The scan's client provides it for a run
# that can be waited on (app/scanning/code_wait.py).
CodeFromPerson = Callable[[str, bool], str | None]
# What a person may type as a code: a few letters and digits.
PERSON_CODE_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
# How often a person is asked for a code at one sign-in: a code that was
# mistyped does not cost the scan, and three tries are a person's, not a guess.
PERSON_CODE_TRIES = 3

# A token is renewed when it says it ends within this many seconds.
REFRESH_AHEAD = 60.0
# A refresh address that failed this often in a row is not asked again.
MAX_REFRESH_FAILURES = 2
# Tokens a refresh replaced that stay masked for the rest of the run.
_MAX_SPENT_TOKENS = 20

# Default URL fragments that end a session; never requested during a scan.
_DEFAULT_LOGOUT_MARKERS = ("logout", "signout", "sign-out", "log-out", "/logoff")


# A credential header is a name the operator types. It must be a plain header
# token, and must not be one that changes where or how the request is routed:
# a ``Host`` override would send scan traffic to a virtual host nobody verified.
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
_FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "trailer",
        "expect",
        "keep-alive",
    }
)


def validate_header_name(name: str) -> str:
    """Return ``name`` if it may carry a credential; raise ``ValueError`` if not."""
    if not _HEADER_NAME_RE.match(name):
        raise ValueError("the header name may only contain letters, digits and - _ . ~")
    low = name.lower()
    if low in _FORBIDDEN_HEADERS or low.startswith("proxy-"):
        raise ValueError(f"'{name}' controls request routing and cannot carry a credential")
    return name


class AuthError(Exception):
    """Login could not be completed (bad credentials, unreachable login URL, or
    the logged-in check never passed)."""


class _AskedAgain(AuthError):
    """A step of a login was answered with the same form again: what was sent
    was not taken."""


@dataclass
class AuthSpec:
    """A target's decrypted, ready-to-use auth configuration."""

    kind: TargetAuthKind
    # Static header(s) applied to every request (HEADER / API_KEY-as-header).
    static_headers: dict[str, str] = field(default_factory=dict)
    # Static query params appended to every URL (API_KEY-as-query).
    static_query: dict[str, str] = field(default_factory=dict)
    # Cookie header value applied to every request (COOKIE).
    static_cookie: str = ""
    # Form login (FORM).
    login_url: str = ""
    login_method: str = "POST"
    login_fields: dict[str, str] = field(default_factory=dict)
    # The names of the two fields that carry the credentials, to tell the
    # login form from any other form on its page (a sign-up form, a search).
    username_field: str = ""
    password_field: str = ""
    # How the credentials are sent: "form" (an HTML form's urlencoded body) or
    # "json" (the API a JavaScript sign-in page calls).
    login_format: str = "form"
    # The logged-in check, for every kind of credential: a URL that only a
    # signed-in user is served, and (optionally) text that page then holds.
    logged_in_url: str = ""
    logged_in_contains: str = ""
    # GET the login page before posting, to pick up hidden form fields (CSRF
    # tokens) and any session-seed cookie it sets. On by default for form login.
    prefetch_login: bool = True
    # A login in two pages: the username is sent first, and the password in
    # the form the answer shows — or, where there is no page to show one (a
    # JSON login) or it does not say, to ``password_url``.
    two_page: bool = False
    password_url: str = ""
    # A second factor: the shared secret of a time-based one-time password
    # ("" = none), the field the code goes in, and when it is sent — with the
    # password ("with_password"), or in the form on the page after it
    # ("next"). ``totp_url`` names where that form posts when the page does
    # not say (and always for a JSON login, which has no page).
    totp_secret: str = ""
    totp_field: str = ""
    totp_step: str = "next"
    totp_url: str = ""
    totp_digits: int = 6
    # 401 is the unambiguous "unauthenticated" signal. 403 is deliberately NOT a
    # default: many legitimate probes (forbidden files, blocked paths) answer 403
    # and would otherwise trigger a needless re-login on every one.
    logged_out_statuses: frozenset[int] = field(default_factory=lambda: frozenset({401}))
    logout_markers: tuple[str, ...] = _DEFAULT_LOGOUT_MARKERS
    # Where the account signs out ("" = not said): never asked for by the
    # session itself, whatever its path looks like.
    logout_url: str = ""
    # A login the scan's browser signs in to (BROWSER): who signs in, the
    # hosts beside the target's own that the browser may reach while it does
    # (single sign-on), and — for a login that cannot be found by looking at
    # its pages — the recorded steps it repeats (app/scanning/login_steps.py).
    username: str = ""
    password: str = ""
    sign_in_hosts: tuple[str, ...] = ()
    recorded_steps: tuple[dict[str, str], ...] = ()
    # The login's code is not computed from a secret: it reaches a person (by
    # SMS, by e-mail) who types it where the scan asks for it. ``totp_field``
    # names the field as for a computed code; a browser finds it by looking.
    code_from_person: bool = False
    # Renewing the session without signing in again: where a refresh token
    # is exchanged for a new access token, how the exchange is sent ("form",
    # the standard OAuth2 body, or "json"), the name the refresh token goes
    # under, further fields the address expects (a client id, a scope), and —
    # for pasted credentials — the refresh token itself. A login that signs
    # in takes the one its answer holds.
    refresh_url: str = ""
    refresh_format: str = "form"
    refresh_field: str = "refresh_token"
    refresh_fields: dict[str, str] = field(default_factory=dict)
    refresh_token: str = ""
    # A certificate presented on every connection to the target's own origin
    # (mutual TLS), and a rule every request to it is signed by.
    client_certificate: client_cert.ClientCertificate | None = None
    signing: signing.SigningRule | None = None
    # Every plaintext secret value, for scrubbing (never logged or returned).
    secrets: tuple[str, ...] = ()

    @property
    def active(self) -> bool:
        return self.kind != TargetAuthKind.NONE

    @property
    def is_form(self) -> bool:
        return self.kind == TargetAuthKind.FORM

    @property
    def is_browser(self) -> bool:
        return self.kind == TargetAuthKind.BROWSER

    @property
    def signs_in(self) -> bool:
        """Whether the session is made by signing in — and can be made again
        when it is lost — rather than sent as it was pasted."""
        return self.kind in (TargetAuthKind.FORM, TargetAuthKind.BROWSER)

    @property
    def is_digest(self) -> bool:
        return self.kind == TargetAuthKind.DIGEST

    @property
    def asks_for_a_code(self) -> bool:
        """Whether the login has a one-time code: computed from a secret, or
        typed by a person."""
        return bool(self.totp_secret) or self.code_from_person

    @property
    def signs_in_unattended(self) -> bool:
        """Whether the session can be made again with nobody there: a check
        that opens a second session of an account does so only then."""
        return self.signs_in and not self.code_from_person

    @property
    def login_steps(self) -> int:
        """How many requests carry credentials: the login itself, and one for
        each of a password and a code that go on a page of their own."""
        steps = 1 + self.two_page
        return steps + bool(self.asks_for_a_code and self.totp_step == "next")


# A captured cookie shorter than this is a flag or a preference ("consent=true",
# "lang=en"), not a session: masking it would blank that word wherever it
# appears in evidence.
MIN_CAPTURED_SECRET_LENGTH = 8


# The shortest part of a stated secret worth masking by itself.
MIN_SECRET_FRAGMENT = 8


def _token_claims(value: str) -> dict | None:
    """The claims of ``value`` where it is a signed token of three parts whose
    first two are JSON objects (a JWT), else None. Nothing is verified: this
    reads what the token says of itself."""
    parts = value.strip().split(".")
    if len(parts) != 3 or not all(parts[:2]):
        return None
    decoded: list[dict] = []
    for part in parts[:2]:
        try:
            obj = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return None
        if not isinstance(obj, dict):
            return None
        decoded.append(obj)
    return decoded[1] if "alg" in decoded[0] else None


def token_expiry(values: Iterable[str]) -> float | None:
    """When the first of ``values`` to end says it ends, in seconds since the
    epoch: the ``exp`` claim of each that is a signed token. None where none
    states one. A credential that is no such token says nothing here."""
    ends: list[float] = []
    for value in values:
        # A header's value may lead with its scheme ("Bearer eyJ…").
        for candidate in (value, value.strip().rpartition(" ")[2]):
            claims = _token_claims(candidate)
            exp = (claims or {}).get("exp")
            if isinstance(exp, int | float) and not isinstance(exp, bool) and exp > 0:
                ends.append(float(exp))
                break
    return min(ends) if ends else None


def _when(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d %H:%M UTC")


def secret_fragments(secret: str) -> list[str]:
    """The parts of a stated secret that are secrets by themselves: the token
    in ``Bearer <token>``, each value in ``a=<v1>; b=<v2>``. A target that
    echoes a session echoes the token, seldom the header it came in."""
    parts: list[str] = []
    for chunk in secret.replace(";", " ").split():
        parts.append(chunk)
        if "=" in chunk:
            parts.append(chunk.split("=", 1)[1])
    return [p for p in parts if len(p) >= MIN_SECRET_FRAGMENT and p != secret]


# What a browser login may hand over of a page's storage: so many entries of
# local and session storage together, none longer than this, and so much in all.
MAX_STORAGE_ENTRIES = 40
MAX_STORAGE_KEY = 256
MAX_STORAGE_VALUE = 16 * 1024
MAX_STORAGE_TOTAL = 128 * 1024
# The texts of one stored value that are masked, and how deep a value that is
# a document is read for them.
_MAX_STORAGE_SECRETS = 40
_STORAGE_DEPTH = 6


def _storage_secrets(value: str) -> list[str]:
    """The texts of a stored value that are masked wherever the scan writes
    something down: the value itself, and — where it is a JSON document, as
    an application's saved session often is — each text in it that has no
    space in it (a token; not a display name or a sentence). The scrubber
    leaves out what is too short to be a session."""
    out = [value] if value and not any(c.isspace() for c in value) else []
    if value[:1] not in ("{", "[") or len(value) > MAX_STORAGE_VALUE:
        return out
    try:
        doc = json.loads(value)
    except ValueError:
        return out

    def walk(node: Any, depth: int) -> None:
        if len(out) >= _MAX_STORAGE_SECRETS or depth > _STORAGE_DEPTH:
            return
        if isinstance(node, str):
            if node and not any(c.isspace() for c in node):
                out.append(node)
        elif isinstance(node, dict):
            for inner in node.values():
                walk(inner, depth + 1)
        elif isinstance(node, list):
            for inner in node:
                walk(inner, depth + 1)

    walk(doc, 0)
    return out


class Scrubber:
    """Masks exact secret strings out of free text (evidence, logged URLs).

    A secret is masked as written and as it travels in a URL: a key sent in the
    query string is percent-encoded there, and the log holds that form.
    ``captured`` are values the scanner picked up itself (session cookies):
    only the ones long enough to be a session are treated as secret."""

    def __init__(self, secrets: tuple[str, ...], captured: tuple[str, ...] = ()) -> None:
        values = {s for s in secrets if s and len(s) >= 3}
        values |= {s for s in captured if s and len(s) >= MIN_CAPTURED_SECRET_LENGTH}
        forms = set(values)
        for v in values:
            forms.update({quote(v, safe=""), quote_plus(v, safe=""), quote(v)})
        # Longest first so a value containing another is masked whole.
        self._secrets = sorted(forms, key=len, reverse=True)

    def __call__(self, text: str | None) -> str:
        if not text:
            return text or ""
        out = text
        for s in self._secrets:
            if s in out:
                out = out.replace(s, "[REDACTED:credential]")
        return out


def _origin(url: str) -> tuple[str, str, int] | None:
    """(scheme, host, port) of ``url``, or None when it has no host."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return None
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        return None
    return scheme, host, port or (443 if scheme == "https" else 80)


class AuthSession:
    """Runtime auth state for one scan: the live cookie jar and whether we are
    logged in. Shared by the scoped HTTP client across all of a scan's requests.
    """

    def __init__(self, spec: AuthSpec, base_url: str = "") -> None:
        self.spec = spec
        # The target the session is for ("" when it was not said).
        self.base_url = base_url
        # Where the credentials may be sent: the target's own origin, and the
        # origin of the login it was configured with. A check that asks the
        # same host over the other scheme or another port (the transport check
        # requests http:// of an https target) is not sent the session — over
        # plain http that would put it on the wire in cleartext. Empty (no base
        # URL given) = wherever the scope allows, as before.
        places = (base_url, spec.login_url, spec.logged_in_url) if base_url else ()
        self._origins = frozenset(o for o in map(_origin, places) if o is not None)
        self._cookies: dict[str, str] = {}
        # What a browser login left in the storage of the target's own pages
        # (local and session), and what is said of it where the login is
        # reported. ``storage_version`` goes up with each sign-in: a browser
        # that was handed an earlier one asks for the new.
        self._storage: dict[str, dict[str, str]] = {"local": {}, "session": {}}
        self.storage_note = ""
        self.storage_version = 0
        # The cookies of a pasted Cookie header, by name, so that one the
        # target renews mid-scan replaces the pasted value instead of riding
        # beside it.
        self._static_cookies = _cookie_pairs(spec.static_cookie)
        # A bearer token a login answered with in its body (API logins).
        self._token = ""
        self._logged_in = not spec.signs_in  # static kinds are "ready" immediately
        # How a browser login is signed in to: handed over by whoever has a
        # browser (the scan's client). None: there is none to ask.
        self.browser_sign_in: BrowserSignIn | None = None
        # What the last browser login did, a step a line, and the hosts it
        # was refused: for whoever sets the login up.
        self.browser_steps: list[str] = []
        self.refused_hosts: list[str] = []
        # What the last browser login asked, a request a line: where it went
        # and the names of its query's parameters, never a value
        # (app/scanning/signin_flow.py) — and, in memory only, the
        # authorization requests it made of the target's own host, for the
        # one test that asks such a request again.
        self.sign_in_trace: list[dict[str, Any]] = []
        self.authorization_requests: list[str] = []
        # Whether the session has stood once: only then can it be lost.
        self._established = False
        # Whether something showed the session is accepted — the logged-in
        # check passed, or a form login was answered with a session of its
        # own — and, when nothing did, why (one sentence).
        self.verified = False
        self.unverified_reason = ""
        # Where the login form was found and where it posts, to know both when
        # a later page shows that form again.
        self._login_paths: set[str] = {urlsplit(spec.login_url).path} if spec.login_url else set()
        self.login_detail = ""
        # Every Set-Cookie header value the last login (its page, the login
        # itself, its redirects and the logged-in check) was answered with, as
        # sent. For judging the cookies' flags; the values are credentials.
        self.login_set_cookies: list[str] = []
        # Cookies a response set that were not kept, by name (a value that
        # cannot be put in a request header).
        self._dropped_cookies: list[str] = []
        # Per cookie the session was handed, its SameSite attribute ("" when
        # it came without one). A pasted cookie's is not known: it has none.
        self.same_site: dict[str, str] = {}
        # The cookies held when the last form login sent its credentials:
        # what the login page had handed a visitor who was not signed in yet.
        # Compared with what is held afterwards, to see whether signing in
        # issued a new session (app/scanning/session_checks.py).
        self.pre_login_cookies: dict[str, str] = {}
        # The 30-second step of the last one-time code that was sent: a server
        # accepts a code once, so a login that follows closely waits for the
        # next step rather than send the same one again.
        self._totp_counter = -1
        # How a wait for the next code is made (a test passes its own).
        self.sleep: Callable[[float], None] = time.sleep
        self.clock: Callable[[], float] = time.time
        # What the last step of the last form login was answered with — the
        # login itself, or the step after it that ended it — whether or not
        # the login was accepted: (status, where it led, the answer's text).
        # For the tests that compare how a sign-in answers
        # (app/scanning/signin_tests.py).
        self.answered: tuple[int, str, str] | None = None
        # Where a login that was stopped before its one-time code stands: the
        # code step's fields, its address, and the page that asks for the
        # code (``try_code``). None when no login stands there.
        self._code_step: tuple[dict[str, str], str, str, str] | None = None
        # A code to send in place of the one the secret gives (``try_code``).
        self._code_override: str | None = None
        # Who is asked for a code a person types (None: nobody can be asked
        # here), and what this account is called when they are.
        self.code_from_person: CodeFromPerson | None = None
        self.label = ""
        # Whether the code a person typed last for the login under way was
        # turned down: whoever is asked again is told.
        self._code_turned_down = False
        # Told when the session was handed a secret it did not hold before (a
        # code a person typed, a renewed token): whoever masks the run's log
        # takes it in before the next line is written.
        self.secrets_changed: Callable[[], None] | None = None
        # A code a person typed for the login under way: masked while it is.
        self._typed: list[str] = []
        # Renewing the token (:meth:`refresh`): the refresh token held — the
        # pasted one, or the one a login or an earlier refresh answered with —
        # how often in a row the refresh address has failed, the expiry a
        # refresh was last tried for, how often one renewed the session, and
        # what the last one came to.
        self._refresh_token = spec.refresh_token
        self._refresh_failures = 0
        self._refresh_tried_for: float | None = None
        self.refreshes = 0
        self.refresh_note = ""
        # A pasted header's value as a refresh renewed it, by header name.
        self._renewed_headers: dict[str, str] = {}
        # Tokens a refresh replaced: no longer sent, masked all the same.
        self._spent: list[str] = []
        # HTTP Digest: the account's credentials and the challenge they were
        # last asked with. The scan's client answers a challenge as it sends
        # (app/scanning/transport.py); a session used without one sends none.
        self.digest: digest.DigestAuth | None = (
            digest.DigestAuth(spec.username, spec.password) if spec.is_digest else None
        )

    # ── request decoration ────────────────────────────────────────────────
    def decorate(self, url: str, headers: dict[str, str]) -> tuple[str, dict[str, str]]:
        """Return (url, headers) with static auth and the live cookie jar applied
        — or untouched, when ``url`` is not somewhere the credentials go."""
        h = dict(headers)
        if not self.carries_to(url):
            return url, h
        for name, value in self._static_headers().items():
            h[name] = value
        if self._token:
            h["Authorization"] = f"Bearer {self._token}"
        cookie = self._cookie_header()
        if cookie:
            h["Cookie"] = cookie
        if self.spec.static_query:
            url = _append_query(url, self.spec.static_query)
        return url, h

    def _static_headers(self) -> dict[str, str]:
        """The pasted header(s) as they are sent now: as pasted, or as a
        refresh has renewed them since."""
        return {
            name: self._renewed_headers.get(name, value)
            for name, value in self.spec.static_headers.items()
        }

    def _cookie_header(self) -> str:
        parts = []
        if self.spec.static_cookie:
            if not any(name in self._cookies for name in self._static_cookies):
                parts.append(self.spec.static_cookie)  # as pasted
            else:
                parts += [
                    f"{k}={v}" for k, v in self._static_cookies.items() if k not in self._cookies
                ]
        parts += [f"{k}={v}" for k, v in self._cookies.items()]
        return "; ".join(parts)

    def carries_to(self, url: str) -> bool:
        """Whether a request to ``url`` is sent with the credentials."""
        return not self._origins or _origin(url) in self._origins

    def should_skip(self, url: str) -> bool:
        """True when ``url`` looks like a logout/session-ending link. The query
        counts: ``/wp-login.php?action=logout`` and ``/index.php?logout=1`` end
        a session as surely as ``/logout`` does."""
        if not self.spec.active:
            return False
        parts = urlsplit(url)
        where = f"{parts.path}?{parts.query}".lower()
        if any(m in where for m in self.spec.logout_markers if m):
            return True
        # The address the account's own settings name, whatever it is called.
        named = urlsplit(self.spec.logout_url) if self.spec.logout_url else None
        return named is not None and (parts.path or "/") == (named.path or "/")

    # ── logging in ─────────────────────────────────────────────────────────
    def ensure_logged_in(self, send: LoginSender) -> None:
        """Before the first probe: log in (a form login), or run the logged-in
        check on credentials that are sent as they are. Raises
        :class:`AuthError` when the login or the check fails; without a check
        configured, static credentials stand unverified."""
        if self._logged_in and (self.verified or self.unverified_reason):
            return
        self.login(send)

    def login(self, send: LoginSender, *, without_code: bool = False) -> None:
        """Establish the session — again, when it was lost.

        A form login is replayed and its session captured; credentials that
        are sent as they are (a header, a cookie, a key) have nothing to
        replay, so for them this is the logged-in check alone.

        ``without_code`` stops a form login at the step that asks for a
        one-time code: what comes before it is sent, the code is not, and
        nothing is checked — whether the target takes that for signed in is
        what the caller is asking."""
        self.login_set_cookies = []
        try:
            self._login(send, without_code=without_code)
        finally:
            # A code a person typed is spent with the login it was for.
            self._typed = []
            self._code_turned_down = False

    def _login(self, send: LoginSender, *, without_code: bool = False) -> None:
        if self.spec.is_browser:
            self._browser_login(send)
        elif self.spec.is_form:
            self._form_login(send, without_code=without_code)
            if without_code:
                return
        elif self.spec.is_digest:
            self._digest_login(send)
        else:
            # A token that says it has ended is not sent to find out: a scan
            # with it would test as nobody, and "completed" would say nothing
            # of that. The scan fails here, before anything is tested — unless
            # the target was given a way to renew it, which is tried first.
            ended = self.expires_at
            if ended is not None and ended <= time.time() + REFRESH_AHEAD and self.can_refresh:
                self.refresh(send)
                ended = self.expires_at
            if ended is not None and ended <= time.time():
                raise AuthError(
                    f"the token given to this target says it expired on {_when(ended)}: "
                    "give the target a current one"
                )
            self._verify(send)
            self._logged_in = True
            if self.verified:
                self.login_detail = "credentials applied; the logged-in check passed"
        self._established = True

    def _digest_login(self, send: LoginSender) -> None:
        """HTTP Digest has nothing to send before the target asks: the
        logged-in check is asked where there is one, else the target's own
        address, once. The scan's client answers the challenge either draws,
        and what came of that is the verdict: an answer that was taken shows
        the credentials are accepted; one turned down again fails the login;
        and an address that never asked leaves the session unverified."""
        held = self.digest
        if held is None:  # pragma: no cover — the kind and the state go together
            raise AuthError("no Digest credentials are held for this login")
        self.verified, self.unverified_reason = False, ""
        refused = (
            "the target did not take the Digest user name and password: it asked for them "
            "again after they were sent. Check both, and the realm they belong to."
        )
        if self.spec.logged_in_url:
            try:
                self._verify(send)
            except AuthError as e:
                if held.asked and not held.accepted:
                    raise AuthError(refused) from e
                raise
        elif self.base_url:
            status, _headers, _text, _final, _hops = self._send_following(
                send, "GET", self.base_url, {}, None
            )
            if status == 401 and held.asked:
                raise AuthError(refused)
            if held.accepted:
                self.verified = True
            else:
                self.unverified_reason = (
                    "the target's own address did not ask for Digest credentials, and no "
                    "logged-in check is configured: nothing shows that they are accepted. Set "
                    "a logged-in check at an address that asks for them"
                )
        else:
            self.unverified_reason = "no logged-in check is configured for this target"
        self._logged_in = True
        if self.verified:
            self.login_detail = "Digest credentials were asked for and accepted"

    def _browser_login(self, send: LoginSender) -> None:
        """Sign in with the scan's browser and take the session it is given:
        the target's cookies, and the Authorization header its pages then
        send. The logged-in check is asked afterwards as for any login —
        by the scan's own client, with that session."""
        spec = self.spec
        if self.browser_sign_in is None:
            raise AuthError(
                "this login is signed in to with a browser, and there is none here to do it"
            )
        code = ""
        if spec.totp_secret:
            now = self.clock()
            if totp.counter(now) == self._totp_counter:
                self.sleep(totp.seconds_left(now) + 0.5)
                now = self.clock()
            self._totp_counter = totp.counter(now)
            code = totp.code(spec.totp_secret, now, spec.totp_digits)
        self._cookies, self._token, self._logged_in = {}, "", False
        self._storage, self.storage_note = {"local": {}, "session": {}}, ""
        got = self.browser_sign_in(self, code)
        steps = got.get("steps") if isinstance(got, dict) else None
        self.browser_steps = [
            f"{str(s.get('did'))[:120]} at {str(s.get('at'))[:200]}"
            + ("" if s.get("ok", True) else f" — failed: {str(s.get('error'))[:200]}")
            for s in (steps if isinstance(steps, list) else [])
            if isinstance(s, dict)
        ][:60]
        refused = got.get("refused_hosts") if isinstance(got, dict) else None
        self.refused_hosts = [str(h)[:253] for h in (refused if isinstance(refused, list) else [])]
        from app.scanning import signin_flow

        self.sign_in_trace = signin_flow.clean(got.get("trace") if isinstance(got, dict) else None)
        asked = got.get("authorization_requests") if isinstance(got, dict) else None
        self.authorization_requests = [
            u for u in (asked if isinstance(asked, list) else []) if isinstance(u, str)
        ][: signin_flow.MAX_KEPT_REQUESTS]
        elsewhere = (
            " The login tried to reach "
            + ", ".join(self.refused_hosts[:5])
            + ", which is not the target and not one of its sign-in hosts: a login that "
            "signs in there needs that host named in its settings."
            if self.refused_hosts
            else ""
        )
        if not isinstance(got, dict):
            raise AuthError("the browser did not get through the login page" + elsewhere)
        if got.get("error"):
            raise AuthError(
                f"the browser could not sign in: {str(got['error'])[:300]}." + elsewhere
            )
        cookies = got.get("cookies")
        for cookie in cookies if isinstance(cookies, list) else []:
            name, value = str(cookie.get("name") or ""), str(cookie.get("value") or "")
            if name and _header_safe(name) and _header_safe(value):
                self._cookies[name] = value
                self.same_site[name] = str(cookie.get("sameSite") or "")
        scheme, _, token = str(got.get("authorization") or "").partition(" ")
        if scheme.lower() == "bearer" and token and _header_safe(token):
            self._token = token.strip()
        if not self._cookies and not self._token:
            raise AuthError(
                "the browser went through the login and was given no session: no cookie of "
                "the target's and no Authorization header on its requests. Check the user "
                "name and the password — and whether the login asks for something a browser "
                "cannot give by itself (a CAPTCHA, a push approval, a passkey)." + elsewhere
            )
        self._take_storage(got.get("storage"))
        self._logged_in = True
        self.login_detail = (
            f"signed in with a browser ({len(self.browser_steps)} step(s)); "
            + ("a session cookie" if self._cookies else "a bearer token")
            + " was captured"
            + (f"; {self.storage_note}" if self.storage_note else "")
        )
        self._verify(send)
        if self.verified:
            self.login_detail += "; the logged-in check passed"

    def _take_storage(self, given: Any) -> None:
        """What the page the browser's login ended on keeps in its storage,
        as the browser read it — of the target's own origin only, which the
        browser holds to, and within the limits, which are held to again
        here. Kept in memory for the run, beside the cookies; a page the
        scan's browser opens is given it (app/scanning/render.py)."""
        given = given if isinstance(given, dict) else {}
        kept = total = 0
        left = int(given.get("left") or 0) if isinstance(given.get("left"), int) else 0
        for kind in ("local", "session"):
            entries = given.get(kind)
            for pair in entries if isinstance(entries, list) else []:
                if (
                    not isinstance(pair, list)
                    or len(pair) != 2
                    or not all(isinstance(part, str) for part in pair)
                ):
                    continue
                key, value = pair
                size = len(key) + len(value)
                if (
                    not key
                    or kept >= MAX_STORAGE_ENTRIES
                    or len(key) > MAX_STORAGE_KEY
                    or len(value) > MAX_STORAGE_VALUE
                    or total + size > MAX_STORAGE_TOTAL
                ):
                    left += 1
                    continue
                kept += 1
                total += size
                self._storage[kind][key] = value
        self.storage_version += 1
        notes = []
        if kept:
            notes.append(
                f"{kept} entr{'y' if kept == 1 else 'ies'} of the page's storage "
                f"{'was' if kept == 1 else 'were'} kept for the scan's browser"
            )
        if left:
            notes.append(f"{left} more were over the limits and left")
        if given.get("elsewhere"):
            notes.append(
                "the login ended on a page that is not the target's own, whose storage is not read"
            )
        if isinstance(given.get("indexed"), int) and given["indexed"] > 0:
            notes.append(
                "the application also keeps data in IndexedDB, which the scan's browser is "
                "not given: if it keeps its session there, pages the browser opens are "
                "signed out"
            )
        self.storage_note = "; ".join(notes)

    def storage(self) -> dict[str, list[list[str]]]:
        """What the session's sign-in left in the storage of the target's
        pages, as the scan's browser is handed it (a copy)."""
        return {kind: [[k, v] for k, v in held.items()] for kind, held in self._storage.items()}

    def _form_login(self, send: LoginSender, *, without_code: bool = False) -> None:
        """Replay the form login and capture the session cookie(s).

        When ``prefetch_login`` is set (the default) the login page is fetched
        first so hidden form fields — an anti-CSRF token in particular — and any
        session-seed cookie it sets are carried into the POST. The configured
        fields win over scraped ones."""
        spec = self.spec
        fields = dict(spec.login_fields)
        # What goes on a page of its own, in the order it is asked for.
        later: list[tuple[str, dict[str, str], str]] = []
        if spec.two_page:
            later.append(
                (
                    "password",
                    {spec.password_field: fields.pop(spec.password_field)},
                    spec.password_url,
                )
            )
        if spec.asks_for_a_code:
            if spec.totp_step == "next":
                later.append(("one-time code", {spec.totp_field: ""}, spec.totp_url))
            else:
                # With the password, wherever that goes.
                (later[-1][1] if later else fields)[spec.totp_field] = ""
        post_url = spec.login_url
        as_json = spec.login_format == "json"
        prefetched = 0
        csrf: dict[str, str] = {}
        page_has_form: bool | None = None  # None: the login page was not looked at
        # An API endpoint has no page to read: a JSON login is sent as configured.
        if spec.prefetch_login and not as_json:
            hidden, action_url, page_has_form, page_url, page_text = self._prefetch_login_form(send)
            prefetched = len(hidden)
            fields = {**hidden, **fields}  # operator-supplied values take precedence
            csrf = _csrf_headers(self._cookies, page_text)
            post_url = action_url or post_url
            # The page that showed the form and the address the form posts to
            # are "the login" as much as the configured URL is.
            known = (page_url if page_has_form else "", action_url)
            self._login_paths |= {urlsplit(u).path for u in known if u}
        self._fill_code(fields)
        body: bytes | None
        if spec.login_method == "GET":
            # A GET has no body a server reads: the fields go where a browser
            # puts a GET form's, in the query. (The password is masked in the
            # request log like any secret in a URL.)
            post_url = _append_query(post_url, fields)
            body, headers = None, {}
        elif as_json:
            body = json.dumps(fields).encode("utf-8")
            headers = {"Content-Type": "application/json", "Accept": "application/json", **csrf}
        else:
            body = urlencode(fields).encode("utf-8")
            headers = {"Content-Type": "application/x-www-form-urlencoded", **csrf}
        # A token from an earlier login must not ride on the login itself.
        self._token = ""
        self.verified, self.unverified_reason = False, ""
        held_before = dict(self._cookies)
        self.pre_login_cookies = dict(held_before)
        self.answered = None
        self._code_step = None
        status, resp_headers, text, final_url, hops = self._send_following(
            send, spec.login_method, post_url, headers, body
        )
        self.answered = (status, final_url, text)
        # 401/403 is a rejected credential.
        if status in spec.logged_out_statuses:
            raise AuthError(f"login rejected (HTTP {status})")
        for what, step_fields, step_url in later:
            if status >= 400:
                break  # said below, as for a login of one request
            if without_code and what == "one-time code":
                # Everything before the code was sent; the code is not. Where
                # the login stands is kept, for a code to be tried there.
                self._code_step = (dict(step_fields), step_url, text, final_url)
                break
            # A token the first answer gave (an API's "now send the code")
            # rides on the next request.
            if as_json and not _json_reports_failure(resp_headers, text):
                self._token = find_bearer_token(resp_headers, text)
            # A code a person types may be mistyped: where the page asks for
            # it again they are asked again, PERSON_CODE_TRIES times in all,
            # and the next code goes into the form as it is shown then. (A
            # computed code is sent once: the next would be computed alike.)
            by_person = what == "one-time code" and spec.code_from_person
            self._code_turned_down = False
            for tries_left in range(PERSON_CODE_TRIES - 1 if by_person else 0, -1, -1):
                try:
                    status, resp_headers, text, final_url, hops = self._next_step(
                        send, what, step_fields, step_url, text, final_url
                    )
                    break
                except _AskedAgain as refused:
                    if by_person and not tries_left:
                        raise AuthError(
                            "the one-time code was not accepted — the page asked for it again "
                            f"after each of the {PERSON_CODE_TRIES} codes that were typed"
                        ) from refused
                    if not tries_left or self.answered is None:
                        raise
                    self._code_turned_down = True
                    _status, final_url, text = self.answered
        # A 200 on the login URL itself is normal (the app set the cookie there);
        # only a redirect that lands *back* on the login page means it was rejected.
        if hops > 0 and self._is_login_url(final_url):
            raise AuthError(
                "login redirected back to the login page — the credentials were not accepted. "
                "Check the username/password field names and values, or whether the form "
                "needs another hidden field (add it under Extra form fields)."
            )
        # Any other error status is the server refusing the request itself, not
        # a session: say which, instead of going on to look for a cookie.
        if status >= 400:
            raise AuthError(
                _login_error_detail(status, spec.login_method, final_url, as_json, page_has_form)
            )
        # An API login usually answers with a token in its body, not a cookie.
        # A body that reports a failure holds no session, whatever else is in it.
        refused_in_body = _json_reports_failure(resp_headers, text)
        self._token = "" if refused_in_body else find_bearer_token(resp_headers, text)
        if self._token:
            # A refresh token beside it renews the session later without a
            # whole sign-in; one the settings name stands where the answer
            # holds none.
            self._refresh_token = find_refresh_token(resp_headers, text) or spec.refresh_token
            self._refresh_failures, self._refresh_tried_for = 0, None
        if without_code:
            self.login_detail = "signed in up to the one-time code; the code was not sent"
            return
        if spec.logged_in_url:
            # The logged-in check decides.
            self._verify(send)
        else:
            self._weigh_login(
                send, status, text, hops, as_json, page_has_form, held_before, refused_in_body
            )
        self._logged_in = True
        held = [f"{len(self._cookies)} cookie(s)"]
        if self._token:
            held.append("a bearer token")
        if prefetched:
            held.append(f"{prefetched} prefetched field(s)")
        self.login_detail = f"logged in (HTTP {status}, {', '.join(held)})"
        if self._dropped_cookies:
            self.login_detail += (
                f"; not kept: cookie(s) {', '.join(sorted(set(self._dropped_cookies))[:5])}, "
                "whose value cannot be sent in a request header"
            )

    @property
    def at_code_step(self) -> bool:
        """Whether a login stopped before its one-time code stands there."""
        return self._code_step is not None

    def try_code(self, send: LoginSender, code: str | None = None) -> tuple[bool, str]:
        """Send one code at the code step a login stopped before
        (``login(…, without_code=True)``): ``code`` as given, or — None — the
        one the account's secret gives now. (whether the step took it, and
        when it did not, what the answer said of it).

        The session is not called signed in for a code that was taken: what
        it then holds is for whoever asked to weigh. A code that was not
        taken leaves the login where it was, at the page the answer showed
        where that page asks for the code again."""
        if self._code_step is None:
            return False, "no login stands at its code step"
        fields, url, page, page_url = self._code_step
        self._code_override = code
        try:
            status, headers, text, final_url, _hops = self._next_step(
                send, "one-time code", dict(fields), url, page, page_url
            )
        except AuthError as e:
            if self.answered is not None and self.answered[0] < 400:
                # Asked for again: the next code goes into the form as it is
                # shown now (a token in it is good once).
                self._code_step = (fields, url, self.answered[2], self.answered[1])
            return False, str(e)
        finally:
            self._code_override = None
        if status >= 400 or _json_reports_failure(headers, text):
            return False, f"the code was answered HTTP {status}"
        held = self._token
        if self.spec.login_format == "json":
            self._token = find_bearer_token(headers, text) or self._token
        if self.spec.logged_in_url:
            # A step that shows no form again has not thereby taken the
            # code: the logged-in check says whether the session signs in.
            try:
                self._verify(send)
            except AuthError as e:
                self._token = held
                if self.spec.login_format != "json":
                    # Not signed in, and the page no longer asks for a code:
                    # the login was ended, and no further code can be tried.
                    self._code_step = None
                return False, f"the code step answered, and the session is not signed in: {e}"
        self._code_step = None
        return True, ""

    def _fill_code(self, fields: dict[str, str]) -> None:
        """Put the current one-time code where ``fields`` asks for one. A code
        is good once: when the last one sent was this same 30-second step's,
        the next step is waited for."""
        spec = self.spec
        if not spec.asks_for_a_code or spec.totp_field not in fields:
            return
        if self._code_override is not None:
            fields[spec.totp_field] = self._code_override
            return
        if spec.code_from_person:
            fields[spec.totp_field] = self.person_code(self._code_turned_down)
            return
        now = self.clock()
        if totp.counter(now) == self._totp_counter:
            self.sleep(totp.seconds_left(now) + 0.5)
            now = self.clock()
        self._totp_counter = totp.counter(now)
        fields[spec.totp_field] = totp.code(spec.totp_secret, now, spec.totp_digits)

    def person_code(self, again: bool = False) -> str:
        """The code a person types for the login under way: asked of whoever
        runs this session, and waited for. ``again``: the code they typed
        last was turned down, which they are told. Raises :class:`AuthError`
        where nobody can be asked, and where nobody answered in time — the
        login then fails as any login that was refused. The code is kept
        nowhere: it is held for the login it was typed for, to be masked,
        and dropped with it."""
        if self.code_from_person is None:
            raise AuthError(
                "this sign-in needs a code a person types, and nobody can be asked for one "
                "here: it is asked for on a scan's page while the scan runs"
            )
        code = (self.code_from_person(self.label, again) or "").strip()
        if not code:
            raise AuthError(
                "the sign-in waited for a code a person types, and none was entered in time"
            )
        if not PERSON_CODE_RE.match(code):
            raise AuthError("what was entered for the sign-in is not a code")
        self._typed.append(code)
        self._say_secrets_changed()
        return code

    def _say_secrets_changed(self) -> None:
        if self.secrets_changed is not None:
            self.secrets_changed()

    def _next_step(
        self,
        send: LoginSender,
        what: str,
        fields: dict[str, str],
        url: str,
        page: str,
        page_url: str,
    ) -> tuple[int, dict[str, str], str, str, int]:
        """Send what a login asks for on a page of its own — the password
        after the username, a one-time code after the password — into the form
        the previous answer showed, with that form's hidden fields. For a JSON
        login there is no page: the fields go to ``url`` as they are.

        Raises :class:`AuthError` when the answer shows no such form (and no
        address was configured for it), or shows the same form again."""
        spec = self.spec
        fields = dict(fields)
        wanted = next(iter(fields))
        as_json = spec.login_format == "json"
        post_url = url
        if not as_json:
            form = _form_with(_read_forms(page), wanted)
            if form is not None:
                fields = {**_submitted_fields(form.inputs), **fields}
                post_url = url or _form_action(form, page_url, spec.login_url) or page_url
                self._login_paths.add(urlsplit(post_url).path)
            elif not url:
                raise AuthError(
                    f"the login did not lead to a form that asks for the {what}: the page at "
                    f"{urlsplit(page_url).path or '/'} has no field named '{wanted}'. Check the "
                    "step before it (were its values accepted?), the field's name, or set the "
                    "address this step is sent to."
                )
        if not post_url:
            raise AuthError(f"no address is configured to send the {what} to")
        self._fill_code(fields)
        csrf = _csrf_headers(self._cookies, page)
        if as_json:
            body = json.dumps(fields).encode("utf-8")
            headers = {"Content-Type": "application/json", "Accept": "application/json", **csrf}
        else:
            body = urlencode(fields).encode("utf-8")
            headers = {"Content-Type": "application/x-www-form-urlencoded", **csrf}
        status, resp_headers, text, final_url, hops = self._send_following(
            send, "POST", post_url, headers, body
        )
        self.answered = (status, final_url, text)
        if status in spec.logged_out_statuses:
            raise AuthError(f"the {what} was rejected (HTTP {status})")
        if not as_json and status < 400 and _form_with(_read_forms(text), wanted) is not None:
            # Asked for again: it was not taken.
            hint = (
                " Check the secret, and that this machine's clock is right: a code is only "
                "good for the half-minute it was made in."
                if what == "one-time code" and not spec.code_from_person
                else ""
            )
            raise _AskedAgain(f"the {what} was not accepted — the page asks for it again.{hint}")
        return status, resp_headers, text, final_url, hops

    def _weigh_login(
        self,
        send: LoginSender,
        status: int,
        text: str,
        hops: int,
        as_json: bool,
        page_has_form: bool | None,
        held_before: dict[str, str],
        refused_in_body: bool,
    ) -> None:
        """Without a logged-in check, was the login accepted? It takes
        something that says so: a session cookie that is new or changed since
        the login page was fetched (one the answer deleted does not count), or
        a token in a body that reports no failure. A server that refuses a
        login often answers 200 all the same — with the form again, with an
        error page, with ``{"success": false}`` — and whatever cookie is held
        then is the one its login page or its load balancer set.

        Raises :class:`AuthError` when the answer is a refusal; sets
        ``verified`` when it is a session; and leaves the session standing but
        unverified when nothing says either."""
        to_be_sure = " To be sure of a session, set a logged-in check URL."
        if refused_in_body:
            raise AuthError(
                f"login answered HTTP {status}, but its body reports a failure — the credentials "
                "were not accepted. Check the field names the API expects and the values."
            )
        gained = bool(self._token) or any(
            held_before.get(name) != value for name, value in self._cookies.items()
        )
        shows_form = not as_json and self._shows_login_form(text)
        if shows_form and hops > 0:
            raise AuthError(
                "login redirected to a page that shows the login form again — the credentials "
                "were not accepted. Check the username and password and their field names."
            )
        if shows_form and not gained:
            raise AuthError(
                f"login answered HTTP {status} with the login form again and no new session "
                "cookie — the credentials were not accepted. Check the username and password "
                "and their field names; to be sure of a session, set a logged-in check URL."
            )
        if shows_form:
            # A cookie changed — as a load balancer's does with every answer.
            # The login page, asked again with what is held, settles it.
            if self._login_page_still_asks(send):
                raise AuthError(
                    f"login answered HTTP {status} with the login form again, and the login "
                    "page still asks for the credentials afterwards — they were not accepted. "
                    "Check the username and password and their field names." + to_be_sure
                )
            self.verified = True
            return
        if gained:
            self.verified = True
            return
        if not self._cookies:
            raise AuthError(_no_session_detail(status, as_json, page_has_form))
        if not as_json and hops == 0 and self._login_page_still_asks(send):
            raise AuthError(
                f"login answered HTTP {status} without a new session cookie or a token, and the "
                "login page still asks for the credentials afterwards — they were not accepted. "
                "Check the username and password and their field names." + to_be_sure
            )
        self.unverified_reason = (
            "the login was answered without a new session cookie or a token, and no logged-in "
            "check is configured for this target: nothing shows that the credentials were accepted"
        )

    def _login_page_still_asks(self, send: LoginSender) -> bool:
        """Fetch the login page with the cookies now held: does it still show
        the login form? (False when it cannot be fetched: that says nothing.)"""
        try:
            _status, _headers, text, _final_url, _hops = self._send_following(
                send, "GET", self.spec.login_url, {}, None
            )
        except AuthError:
            return False
        return self._shows_login_form(text)

    @staticmethod
    def _shows_login_form(text: str) -> bool:
        """Whether a page asks for a password the way a login form does (one
        password field; a form to change or choose one has more)."""
        return "password" in text.lower() and any(
            form.passwords == 1 for form in _read_forms(text).forms
        )

    def _prefetch_login_form(
        self, send: LoginSender
    ) -> tuple[dict[str, str], str, bool | None, str, str]:
        """GET the login page; return its hidden form fields, the URL its login
        form submits to ("" to keep the configured one), whether the page
        holds a login form at all (None when the page could not be fetched),
        the address the page was served from, and the page itself.

        Cookies the page sets are captured along the way. A failure here is not
        fatal — the POST still runs and surfaces the real error."""
        login_url = self.spec.login_url
        try:
            _status, _headers, text, final_url, _hops = self._send_following(
                send, "GET", login_url, {}, None
            )
        except AuthError:
            return {}, "", None, "", ""
        spec = self.spec
        if spec.two_page:
            # The first page asks for the username alone: its form is the one
            # with that field, not one with a password.
            first = _form_with(_read_forms(text), spec.username_field)
            return (
                _submitted_fields(first.inputs) if first is not None else {},
                _form_action(first, final_url, login_url),
                first is not None,
                final_url,
                text,
            )
        names = (spec.username_field, spec.password_field)
        return (
            extract_hidden_fields(text, login_url, final_url, *names),
            login_form_action(text, final_url, login_url, *names),
            any(form.passwords for form in _read_forms(text).forms),
            final_url,
            text,
        )

    def _verify(self, send: LoginSender) -> None:
        """Confirm the session works by fetching the logged-in check URL (following
        redirects, so a dashboard reached via 302 is seen, not the redirect itself).
        Without one configured nothing is asked, and static credentials stand
        unverified."""
        if not self.spec.logged_in_url:
            if not self.spec.is_form:
                self.verified = False
            if self.spec.is_browser:
                self.unverified_reason = (
                    "no logged-in check is configured for this target: the browser was "
                    "given a session, and nothing shows it is a signed-in one"
                )
                return
            if not self.spec.is_form:
                self.unverified_reason = (
                    "no logged-in check is configured for this target: nothing shows that "
                    "the credentials were accepted"
                )
            return
        self.verified = False
        status, _resp_headers, text, final_url, hops = self._send_following(
            send, "GET", self.spec.logged_in_url, {}, None
        )
        if status in self.spec.logged_out_statuses:
            raise AuthError(f"logged-in check still unauthenticated (HTTP {status})")
        if self._is_login_url(final_url):
            raise AuthError(
                "the logged-in check redirected to the login page — the session was not "
                "established. Check the credentials and field names, or whether the login "
                "needs a CSRF token."
            )
        if self.spec.logged_in_contains and self.spec.logged_in_contains not in text:
            raise AuthError(
                "logged-in check did not contain the expected marker "
                f"(checked {urlsplit(final_url).path or '/'}). Pick a logged-in check URL and "
                "marker text that appear only once signed in, or clear the marker to accept "
                "any non-redirect page."
            )
        if not self.spec.logged_in_contains:
            # With no marker to look for, the page must at least not be an
            # error, and not be one that asks to sign in.
            if status >= 400:
                raise AuthError(
                    f"the logged-in check answered HTTP {status} "
                    f"(checked {urlsplit(final_url).path or '/'})"
                )
            if hops > 0 and self._shows_login_form(text):
                raise AuthError(
                    "the logged-in check redirected to a page with a login form "
                    f"({urlsplit(final_url).path or '/'}) — the credentials were not accepted"
                )
        self.verified, self.unverified_reason = True, ""

    def _send_following(
        self, send: LoginSender, method: str, url: str, extra_headers: dict[str, str], body
    ) -> tuple[int, dict[str, str], str, str, int]:
        """Send a login/check request and follow redirects (bounded), carrying the
        cookie jar. Returns (status, headers, text, final_url, hops) where ``hops``
        is how many redirects were followed. Each hop is egress-checked by ``send``;
        an out-of-scope redirect raises, surfaced as AuthError."""
        cur_method, cur_url, cur_body = method.upper(), url, body
        cur_extra = dict(extra_headers)
        hops = 0
        try:
            for _ in range(MAX_LOGIN_REDIRECTS + 1):
                send_url, headers = self.decorate(cur_url, cur_extra)
                status, resp_headers, text = send(cur_method, send_url, headers, cur_body)
                self._store_cookies(resp_headers)
                if len(self.login_set_cookies) < _MAX_LOGIN_SET_COOKIES:
                    self.login_set_cookies.extend(_set_cookie_values(resp_headers))
                if status not in (301, 302, 303, 307, 308):
                    return status, resp_headers, text, cur_url, hops
                location = resp_headers.get("location", "")
                if not location:
                    return status, resp_headers, text, cur_url, hops
                hops += 1
                previous, cur_url = cur_url, urljoin(cur_url, location)
                if urlsplit(previous).scheme == "https" and urlsplit(cur_url).scheme == "http":
                    # Following would carry on over cleartext what was begun
                    # over TLS — the session, or with a 307 the password itself.
                    raise AuthError(
                        "the login redirected from https to plain http; it was not followed, "
                        "so that the credentials are not sent unencrypted"
                    )
                if cur_body is not None and status in (307, 308) and not self.carries_to(cur_url):
                    raise AuthError(
                        "the login redirected its POST to another address "
                        f"({urlsplit(cur_url).netloc}); the credentials were not sent there. "
                        "Use that address as the login URL if it is the right one."
                    )
                # 303 (and, as browsers do, 301/302 after POST) continue as GET with
                # no body; 307/308 preserve the method and body.
                if status in (301, 302, 303) and cur_method != "GET":
                    cur_method, cur_body, cur_extra = "GET", None, {}
        except AuthError:
            raise
        except Exception as e:  # network / egress failure
            # (Imported here: the transport imports this module.)
            from app.scanning.transport import RequestBudgetExhausted, ScanHalted

            if isinstance(e, ScanHalted | RequestBudgetExhausted):
                # Not a failed login: the scan was halted, or has sent all it
                # may. Whoever runs the scan handles that as it does anywhere.
                raise
            raise AuthError(f"login request failed: {str(e)[:200]}") from e
        # Too many redirects: treat the last hop's target as the result.
        return status, resp_headers, text, cur_url, hops

    def _is_login_url(self, url: str) -> bool:
        """True when ``url`` has the same path as the configured login URL."""
        login_path = urlsplit(self.spec.login_url).path
        return bool(login_path) and urlsplit(url).path == login_path

    def is_logged_out(
        self, status: int, resp_headers: dict[str, str], url: str = "", text: str = ""
    ) -> bool:
        """Does this response say the session has been lost? ``url`` is what
        was requested, to resolve a relative ``Location``; ``text`` its body.

        Only a session that has stood can be lost, and only one that can be
        established again is watched: a form login, or static credentials
        with a logged-in check to ask."""
        watched = self.spec.signs_in or self.spec.logged_in_url or self.can_refresh
        if not self._established or not watched:
            return False
        if status in self.spec.logged_out_statuses:
            return True
        if not self.spec.signs_in:
            return False
        # A redirect to the login page is a logout. The path must *be* the login
        # path: one that merely contains it (every redirect does, when the login
        # is at "/") says nothing about the session.
        if status in (301, 302, 303, 307, 308):
            target = self.redirect_target(status, resp_headers, url)
            return target is not None and urlsplit(target).path in self._login_paths
        # So is the login form served in place of the page that was asked for
        # (many applications answer an expired session 200, with the form) —
        # unless what was asked for is the login page itself.
        if 200 <= status < 300 and url and urlsplit(url).path not in self._login_paths:
            return self.is_login_page(text, url)
        return False

    def redirect_target(self, status: int, resp_headers: dict[str, str], url: str) -> str | None:
        """Where a redirect answer leads, or None (not a redirect, or a
        ``Location`` that is no address at all)."""
        if status not in (301, 302, 303, 307, 308):
            return None
        loc = resp_headers.get("location", "")
        if not loc:
            return None
        try:
            target = urljoin(url or self.spec.login_url, loc)
            urlsplit(target)
        except ValueError:
            return None
        return target

    def is_login_page(self, text: str, url: str, *, any_login_form: bool = False) -> bool:
        """Whether ``text`` (served at ``url``) asks the visitor to sign in:
        it holds a form with one password field that posts to the login, or
        that carries the configured credential fields. ``any_login_form``
        accepts any form with one password field (for a page a redirect led
        to, which is not somewhere a signed-in visitor is sent)."""
        if "password" not in text.lower():
            return False
        for form in _read_forms(text).forms:
            if form.passwords != 1:
                continue
            if (
                any_login_form
                or _action_path(form, url) in self._login_paths
                or _has_credential_fields(form, self.spec)
            ):
                return True
        return False

    @property
    def established(self) -> bool:
        """Whether the session has stood at least once in this run."""
        return self._established

    def invalidate(self) -> None:
        self._logged_in = False

    def _store_cookies(self, resp_headers: dict[str, str]) -> None:
        # How each cookie was marked for requests another site makes: what a
        # forged request can and cannot carry (app/scanning/input_tests.py).
        self.same_site.update(_same_site(resp_headers))
        for name, value, deleted in _parse_set_cookies(resp_headers):
            if deleted:
                # What a browser does with it: the cookie is gone, not held
                # under the value the server sent along ("deleteMe").
                self._cookies.pop(name, None)
            elif _header_safe(value):
                self._cookies[name] = value
            else:
                # Sent back, it would fail every later request before it left.
                self._cookies.pop(name, None)
                self._dropped_cookies.append(name)

    def absorb(self, resp_headers: dict[str, str]) -> bool:
        """Take the session cookies an ordinary response renewed — only ones
        already held, by name: a sliding session hands out a new value with
        every answer, and the old one stops working. True when one changed."""
        changed = False
        for name, value, deleted in _parse_set_cookies(resp_headers):
            if name in self._cookies:
                if deleted:
                    del self._cookies[name]
                    changed = True
                elif _header_safe(value) and self._cookies[name] != value:
                    self._cookies[name] = value
                    changed = True
            elif (
                name in self._static_cookies
                and not deleted
                and _header_safe(value)
                and self._static_cookies[name] != value
            ):
                self._cookies[name] = value
                changed = True
        return changed

    # ── outputs ──────────────────────────────────────────────────────────
    def cookie_header(self) -> str:
        """The full cookie header an external engine should send, or ""."""
        return self._cookie_header()

    @property
    def expires_at(self) -> float | None:
        """When the credentials this session sends say they end (seconds
        since the epoch), or None where none of them says: the ``exp`` of a
        signed token among what was pasted for the target or what a login
        answered with."""
        sent = [
            *self._static_headers().values(),
            *self.spec.static_query.values(),
            *self._cookies.values(),
        ]
        if self._token:
            sent.append(self._token)
        return token_expiry(sent)

    # ── renewing a token ─────────────────────────────────────────────────
    @property
    def can_refresh(self) -> bool:
        """Whether the session can be renewed through a refresh address: one
        is set, a refresh token is held, and the address has not failed
        MAX_REFRESH_FAILURES times in a row."""
        return bool(
            self.spec.refresh_url
            and self._refresh_token
            and self._refresh_failures < MAX_REFRESH_FAILURES
        )

    def refresh_due(self) -> bool:
        """Whether to renew the token before the next request: it says it
        ends within REFRESH_AHEAD seconds — and a refresh was not already
        tried for that very expiry, which a refresh that renewed nothing
        would otherwise be tried for before every request."""
        if not self._established or not self.can_refresh:
            return False
        ended = self.expires_at
        if ended is None or ended - time.time() > REFRESH_AHEAD:
            return False
        return ended != self._refresh_tried_for

    def refresh(self, send: LoginSender) -> bool:
        """Exchange the refresh token for a new access token at the refresh
        address: the standard OAuth2 request (``grant_type=refresh_token``
        as a form), or the same fields as JSON. True when the answer held a
        token, which is then what the session sends; False — and nothing
        changed — when it did not, for whatever reason: the caller goes on
        as it would have without a refresh address.

        One request, not followed anywhere. It carries the refresh token and
        the fields the settings name, and the session's cookies where the
        address is the target's own — not the access token it replaces,
        which an address that checks it would turn away for having ended."""
        spec = self.spec
        self._refresh_tried_for = self.expires_at
        self.refresh_note = ""
        if not (spec.refresh_url and self._refresh_token):
            return False
        if (
            urlsplit(self.base_url).scheme.lower() == "https"
            and urlsplit(spec.refresh_url).scheme.lower() != "https"
        ):
            # A refresh token outlives the token it renews: it is not put on
            # the wire in the clear for a target that is reached over TLS.
            self._refresh_failures = MAX_REFRESH_FAILURES
            self.refresh_note = (
                "the refresh address is plain http and the target is https: the refresh "
                "token was not sent unencrypted"
            )
            return False
        fields = {
            "grant_type": "refresh_token",
            **spec.refresh_fields,
            spec.refresh_field: self._refresh_token,
        }
        if spec.refresh_format == "json":
            body = json.dumps(fields).encode("utf-8")
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
        else:
            body = urlencode(fields).encode("utf-8")
            headers = {
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            }
        cookie = self._cookie_header()
        if cookie and self.carries_to(spec.refresh_url):
            headers["Cookie"] = cookie
        try:
            status, resp_headers, text = send("POST", spec.refresh_url, headers, body)
        except Exception as e:  # network / egress failure
            # (Imported here: the transport imports this module.)
            from app.scanning.transport import RequestBudgetExhausted, ScanHalted

            if isinstance(e, ScanHalted | RequestBudgetExhausted):
                raise
            self._refresh_failures += 1
            self.refresh_note = f"the refresh request failed: {str(e)[:160]}"
            return False
        resp_headers = {k.lower(): v for k, v in resp_headers.items()}
        token = find_bearer_token(resp_headers, text) if 200 <= status < 300 else ""
        if not token:
            self._refresh_failures += 1
            self.refresh_note = (
                f"the refresh address answered HTTP {status} without an access token"
            )
            return False
        if self.carries_to(spec.refresh_url):
            self._store_cookies(resp_headers)
        self._spend(self.bearer_token())
        if spec.kind == TargetAuthKind.HEADER:
            # The pasted header goes on as it was written, with the new token
            # where the old one stood ("Bearer <token>", or the token alone).
            for name, value in spec.static_headers.items():
                scheme, space, _old = value.strip().rpartition(" ")
                before = self._renewed_headers.get(name, "")
                self._spend(before.rpartition(" ")[2])
                self._renewed_headers[name] = f"{scheme} {token}" if space else token
        else:
            self._token = token
        # A refresh token is often good once: the answer's replaces it.
        rotated = find_refresh_token(resp_headers, text)
        if rotated and rotated != self._refresh_token:
            self._spend(self._refresh_token)
            self._refresh_token = rotated
        self._refresh_failures, self._refresh_tried_for = 0, None
        self.refreshes += 1
        self._logged_in = True
        self.refresh_note = "the session was renewed with its refresh token"
        self._say_secrets_changed()
        return True

    def _spend(self, value: str) -> None:
        """A token that is no longer sent stays masked."""
        if value and value not in self._spent:
            self._spent.append(value)
            del self._spent[:-_MAX_SPENT_TOKENS]

    def expired(self) -> str:
        """ "" while the credentials stand by what they say of themselves,
        else a sentence saying when they ended."""
        ended = self.expires_at
        if ended is None or ended > time.time():
            return ""
        return f"the scan's token expired at {_when(ended)}"

    def engine_headers(self) -> dict[str, str]:
        """Static headers plus the live cookie jar, for Nuclei/ZAP (-H)."""
        h = self._static_headers()
        if self._token:
            h["Authorization"] = f"Bearer {self._token}"
        cookie = self._cookie_header()
        if cookie:
            h["Cookie"] = cookie
        return h

    def bearer_token(self) -> str:
        """The bearer token this session sends in ``Authorization``, or "":
        the one a login answered with, else the one of a configured header."""
        if self._token:
            return self._token
        for name, value in self._static_headers().items():
            scheme, _, token = value.strip().partition(" ")
            if name.lower() == "authorization" and scheme.lower() == "bearer" and token.strip():
                return token.strip()
        return ""

    def engine_credentials_note(self) -> str:
        """ "" when the external engines can be given this session, else one
        sentence saying that they run without credentials, and why."""
        if not self.spec.active or self.engine_headers():
            return ""
        if self.spec.static_query:
            name = next(iter(self.spec.static_query))
            return (
                "The engines run without credentials: this target's API key is sent as a query "
                f"parameter ({name}), and the engines can only be given request headers. What "
                "they report is what an anonymous visitor reaches."
            )
        return (
            "The engines run without credentials: the session holds neither a cookie, a token "
            "nor a header to give them."
        )

    def engines_run_without(self) -> str:
        """ "" when an external engine (Nuclei, ZAP) can be given all this
        login is, else one sentence saying what it runs without: a signature
        computed per request, an answer to a Digest challenge. Neither can be
        handed over as a header. (A client certificate is another matter: an
        engine is not started at all without it — app/scanning/runner.py.)"""
        apart: list[str] = []
        if self.spec.signing is not None:
            apart.append("the signature this target's requests are sent with")
        if self.spec.is_digest:
            apart.append("this target's Digest credentials")
        if not apart:
            return ""
        return (
            "The engines run without "
            + " and without ".join(apart)
            + ": an engine cannot be given that, so what it reports is what a client "
            "without it reaches."
        )

    def _issued(self) -> tuple[str, ...]:
        """The secrets the session was handed or made since it was set up: a
        token a login or a refresh answered with, the refresh token held,
        tokens a refresh replaced, a pasted header as it was renewed, and a
        code a person typed for the login under way."""
        issued = [self._token, self._refresh_token, *self._spent, *self._typed]
        for value in self._renewed_headers.values():
            issued += [value, *secret_fragments(value)]
        return tuple(dict.fromkeys(v for v in issued if v))

    def secret_values(self) -> tuple[str, ...]:
        """Every secret string to scrub, including captured session cookies and
        a captured bearer token."""
        return tuple(self.spec.secrets) + tuple(self._cookies.values()) + self._issued()

    def secret_parts(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """What to mask, in the two kinds a :class:`Scrubber` takes: what was
        configured or issued as a credential, and the cookies picked up."""
        token = self._issued()
        stated = tuple(self.spec.secrets)
        # What a browser login left in the page's storage is a session as a
        # cookie is: each value, and each text inside one that is a document.
        captured = tuple(self._cookies.values()) + tuple(
            dict.fromkeys(
                text
                for held in self._storage.values()
                for value in held.values()
                for text in _storage_secrets(value)
            )
        )
        # …and what of a stated secret is one by itself: a header kept as
        # "Bearer <token>" is the token wherever a target writes it back.
        parts = tuple(part for secret in stated for part in secret_fragments(secret))
        return stated + parts + token, captured

    def scrubber(self) -> Scrubber:
        return Scrubber(*self.secret_parts())

    def cookies(self) -> dict[str, str]:
        """The cookies the session holds now, by name (a copy)."""
        return dict(self._cookies)


# Where a JavaScript sign-in page's API login is found, said once.
_API_LOGIN_HOWTO = (
    "Set 'Credentials sent as' to JSON and enter the URL the sign-in calls (browser dev "
    "tools → Network, sign in, the POST request), or sign in with a browser and use the "
    "Session cookie or Request header method."
)


def _login_error_detail(
    status: int, method: str, url: str, as_json: bool = False, page_has_form: bool | None = None
) -> str:
    """Why a login request that drew an error status (other than the configured
    "rejected" ones) most likely failed, in terms the operator can act on.
    ``page_has_form`` is whether the fetched login page held a login form."""
    path = urlsplit(url).path or "/"
    if as_json:
        if status in (404, 405):
            hint = (
                f"that URL does not accept a {method} login. Use the URL the site's "
                "sign-in itself calls (browser dev tools → Network, sign in, the POST request)."
            )
        elif status in (400, 415, 422):
            hint = (
                "the API did not accept the login as sent. Check the field names it expects "
                "(for example email rather than username) and the values; a field the "
                "sign-in sends besides those goes under Extra form fields."
            )
        elif status == 403:
            hint = (
                "the request was refused before the credentials were checked. If the site's "
                "own sign-in sends a header with the call (a CSRF header, say), add it under "
                "this target's Extra request headers."
            )
        elif status >= 500:
            hint = "the server failed while handling the login request."
        else:
            hint = "the login was not accepted."
    elif status in (404, 405) and page_has_form is False:
        # No form on the page and no POST accepted: the sign-in is JavaScript.
        hint = (
            "that page has no HTML login form to replay: the site signs in with JavaScript, "
            "through an API. " + _API_LOGIN_HOWTO
        )
    elif status in (404, 405):
        hint = (
            f"that URL does not accept a {method} login. Use the URL the login form "
            "submits to (the form's action), not only the page that shows it. If the site "
            "signs in with JavaScript instead: " + _API_LOGIN_HOWTO
        )
    elif status in (400, 415, 422):
        hint = (
            "the server did not accept a form-encoded login. If the site signs in through "
            "a JSON API: " + _API_LOGIN_HOWTO
        )
    elif status == 403:
        hint = (
            "the request was refused before the credentials were checked — usually a "
            "missing CSRF token (keep 'Fetch the login page first' on) or a WAF rule."
        )
    elif status >= 500:
        hint = "the server failed while handling the login request."
    else:
        hint = "the login was not accepted."
    return f"login answered HTTP {status} at {path} — {hint}"


def _no_session_detail(status: int, as_json: bool, page_has_form: bool | None) -> str:
    """The login was answered without an error, but it set no cookie, returned
    no token, and no logged-in check is configured: there is no session to
    carry. Never quotes the response body."""
    if as_json:
        return (
            f"login answered HTTP {status} but returned neither a session cookie nor a token "
            "the scanner recognises (access_token, token, jwt…), so there is no session to "
            "scan with. Check that this is the URL the site's sign-in calls; if it returns "
            "its token under another name, send it with the Request header method."
        )
    if page_has_form is False:
        return (
            f"login answered HTTP {status} but set no session cookie, and the login page has "
            "no HTML form to replay: the site signs in with JavaScript, through an API. "
            + _API_LOGIN_HOWTO
        )
    return (
        f"login answered HTTP {status} but set no session cookie, so there is no session to "
        "scan with. Check that the login URL is the one the form submits to and that the "
        "field names match the form. If the site signs in with JavaScript instead: "
        + _API_LOGIN_HOWTO
    )


# The names an API login gives the token it answers with, most specific first.
_TOKEN_KEYS = (
    "access_token",
    "accesstoken",
    "id_token",
    "idtoken",
    "auth_token",
    "authtoken",
    "jwt",
    "token",
)


# The objects of a login answer a session token is looked for in, by the name
# they go under. Anything else that holds a "token" is something else's.
_TOKEN_HOLDERS = frozenset(
    {
        "data",
        "result",
        "response",
        "payload",
        "user",
        "auth",
        "authentication",
        "session",
        "tokens",
    }
)

# One printable word: what may be put after "Bearer " in a request header.
_TOKEN_VALUE_RE = re.compile(r"^[\x21-\x7e]{8,8192}$")


def _json_object(resp_headers: dict[str, str], text: str) -> dict | None:
    """The JSON object a response carries as its body, or None."""
    ctype = (resp_headers.get("content-type") or resp_headers.get("Content-Type") or "").lower()
    if "json" not in ctype:
        return None
    try:
        doc = json.loads(text or "")
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _json_reports_failure(resp_headers: dict[str, str], text: str) -> bool:
    """Whether a JSON body says the request did not succeed, in one of the
    usual ways: ``success``/``ok`` false, an ``error``/``errors`` that is not
    empty, or a ``status`` of error or failure. Many APIs answer a refused
    login this way, with HTTP 200."""
    doc = _json_object(resp_headers, text)
    if doc is None:
        return False
    named = {str(k).lower(): v for k, v in doc.items()}
    if named.get("success") is False or named.get("ok") is False:
        return True
    if named.get("error") or named.get("errors"):
        return True
    status = named.get("status")
    return isinstance(status, str) and status.lower() in ("error", "fail", "failed", "failure")


def find_bearer_token(resp_headers: dict[str, str], text: str) -> str:
    """The bearer token a login response carries in a JSON body, or "".

    Looked for under the usual names, at the top level first and then up to
    two objects down — but only inside objects that are named as holding the
    session (``data``, ``user``, ``result`` …), and not in a body that
    reports a failure: ``{"csrf": {"token": …}}`` in an error answer is not a
    session. Only a single printable word is taken: it goes into a request
    header."""
    doc = _json_object(resp_headers, text)
    if doc is None or _json_reports_failure(resp_headers, text):
        return ""
    level = [doc]
    for _depth in range(3):
        for obj in level:
            named = {str(k).lower(): v for k, v in obj.items()}
            for key in _TOKEN_KEYS:
                value = named.get(key)
                if isinstance(value, str) and _TOKEN_VALUE_RE.match(value):
                    return value
        level = [
            v
            for obj in level
            for k, v in obj.items()
            if isinstance(v, dict) and str(k).lower() in _TOKEN_HOLDERS
        ]
    return ""


# The names a login or a refresh gives the refresh token it answers with.
_REFRESH_KEYS = ("refresh_token", "refreshtoken", "refresh")


def find_refresh_token(resp_headers: dict[str, str], text: str) -> str:
    """The refresh token a login or a refresh answers with in a JSON body, or
    "": looked for where a session token is (:func:`find_bearer_token`), under
    its own names."""
    doc = _json_object(resp_headers, text)
    if doc is None or _json_reports_failure(resp_headers, text):
        return ""
    level = [doc]
    for _depth in range(3):
        for obj in level:
            named = {str(k).lower(): v for k, v in obj.items()}
            for key in _REFRESH_KEYS:
                value = named.get(key)
                if isinstance(value, str) and _TOKEN_VALUE_RE.match(value):
                    return value
        level = [
            v
            for obj in level
            for k, v in obj.items()
            if isinstance(v, dict) and str(k).lower() in _TOKEN_HOLDERS
        ]
    return ""


def _append_query(url: str, params: dict[str, str]) -> str:
    sep = "&" if urlsplit(url).query else "?"
    return f"{url}{sep}{urlencode(params)}"


# Set-Cookie values kept from one login (a page that sets hundreds is not a
# login page).
_MAX_LOGIN_SET_COOKIES = 100


def _header_safe(value: str) -> bool:
    """Whether ``value`` can be put in a request header as it is: printable
    ASCII. Anything else either cannot be encoded at all or would not arrive
    as the bytes the server sent."""
    return all(32 <= ord(c) < 127 for c in value)


def _cookie_pairs(header: str) -> dict[str, str]:
    """The ``name=value`` pairs of a Cookie header value, by name."""
    pairs: dict[str, str] = {}
    for crumb in header.split(";"):
        name, eq, value = crumb.strip().partition("=")
        if eq and name:
            pairs[name.strip()] = value.strip()
    return pairs


_DASHED_DATE_RE = re.compile(r"(\d{1,2})-([A-Za-z]{3})-(\d{2,4})")


def _is_past(http_date: str) -> bool:
    """Whether a cookie's ``Expires`` names a moment that has passed. A date
    that cannot be read says nothing (False)."""
    try:
        # Cookies still write the date the old way, "01-Jan-1970".
        when = parsedate_to_datetime(_DASHED_DATE_RE.sub(r"\1 \2 \3", http_date))
    except (TypeError, ValueError):
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when <= datetime.now(UTC)


def _set_cookie_values(resp_headers: dict[str, str]) -> list[str]:
    """A response's Set-Cookie header values, one per cookie, as sent."""
    raw = resp_headers.get("set-cookie") or resp_headers.get("Set-Cookie")
    return split_set_cookie(raw) if raw else []


def _parse_set_cookies(resp_headers: dict[str, str]) -> list[tuple[str, str, bool]]:
    """Pull ``(name, value, deleted)`` out of a response's Set-Cookie header(s).

    ``dict(response.headers)`` folds repeated Set-Cookie headers into one comma-
    joined value; we split carefully so a cookie whose value or attributes
    contain a comma (e.g. an Expires date) is not mangled. ``deleted`` is how
    a server takes a cookie away: no value, ``Max-Age`` of zero or less, or
    an ``Expires`` in the past.
    """
    out: list[tuple[str, str, bool]] = []
    for chunk in _set_cookie_values(resp_headers):
        crumb, _, attributes = chunk.partition(";")
        name, eq, value = crumb.strip().partition("=")
        name, value = name.strip(), value.strip()
        if not eq or not name or not _header_safe(name):
            continue
        deleted = not value
        for attribute in attributes.split(";"):
            key, _, setting = attribute.strip().partition("=")
            key, setting = key.strip().lower(), setting.strip()
            if key == "max-age":
                with_sign = setting.lstrip("-")
                if with_sign.isdigit() and (setting.startswith("-") or int(with_sign) == 0):
                    deleted = True
            elif key == "expires" and _is_past(setting):
                deleted = True
        out.append((name, value, deleted))
    return out


def _same_site(resp_headers: dict[str, str]) -> dict[str, str]:
    """Per cookie a response sets, its ``SameSite`` attribute, lower-cased —
    "" for a cookie set without one."""
    out: dict[str, str] = {}
    for chunk in _set_cookie_values(resp_headers):
        crumb, _, attributes = chunk.partition(";")
        name = crumb.partition("=")[0].strip()
        if not name:
            continue
        out[name] = ""
        for attribute in attributes.split(";"):
            key, _, setting = attribute.strip().partition("=")
            if key.strip().lower() == "samesite":
                out[name] = setting.strip().lower()
    return out


def split_set_cookie(raw: str) -> list[str]:
    """Split a folded Set-Cookie header into individual cookies. A comma starts
    a new cookie only when it is followed by ``token=`` (not inside ``Expires``).
    """
    import re

    out: list[str] = []
    # The transport keeps repeated Set-Cookie headers apart with newlines; a
    # header folded upstream (or by another sender) is comma-joined instead.
    for line in raw.splitlines():
        out.extend(p for p in (p.strip() for p in re.split(r",(?=\s*[^;,\s]+=)", line)) if p)
    return out


# ── Login-page reading (which form, where it posts, its hidden fields) ───────

# Bodies are already capped by the transport; this bounds the work on one page.
_MAX_FORM_TAGS = 5000


@dataclass
class _PageForm:
    """One ``<form>`` of a page: where it posts and the inputs it holds, as
    (name, type, value)."""

    action: str = ""
    inputs: list[tuple[str, str, str]] = field(default_factory=list)
    passwords: int = 0  # how many <input type="password"> it has

    @property
    def names(self) -> set[str]:
        return {name for name, _type, _value in self.inputs if name}


class _FormReader(HTMLParser):
    """Reads a page's forms tag by tag. (A pattern over the whole page — "a
    form, anything, its end" — took seconds on a page built to make it.)"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[_PageForm] = []
        # Every input of the page, in a form or not.
        self.inputs: list[tuple[str, str, str]] = []
        self._form: _PageForm | None = None
        self._seen = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._seen += 1
        if self._seen > _MAX_FORM_TAGS:
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._form = _PageForm(action=a.get("action", ""))
            self.forms.append(self._form)
        elif tag == "input":
            entry = (a.get("name", ""), a.get("type", "").strip().lower(), a.get("value", ""))
            self.inputs.append(entry)
            if self._form is not None:
                self._form.inputs.append(entry)
                if entry[1] == "password":
                    self._form.passwords += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def _read_forms(html: str) -> _FormReader:
    """The forms and inputs of an HTML body. Never raises: a page that cannot
    be read to the end yields what was read before the break."""
    reader = _FormReader()
    try:
        reader.feed(html or "")
        reader.close()
    except Exception:  # noqa: BLE001, S110 — hostile or broken markup is expected input
        pass
    return reader


def _form_with(page: _FormReader, field_name: str) -> _PageForm | None:
    """The form of a page that has an input named ``field_name`` — the only
    one, or none: between two nothing says which is meant."""
    found = [form for form in page.forms if field_name and field_name in form.names]
    return found[0] if len(found) == 1 else None


# Where an application puts a token that a request must repeat in a header:
# the cookie it sets, and the header it reads it from (Angular and Axios, then
# Django's default).
_CSRF_COOKIES = (("XSRF-TOKEN", "X-XSRF-TOKEN"), ("csrftoken", "X-CSRFToken"))
_CSRF_META = re.compile(
    r"""<meta\s[^>]*name=["']csrf-token["'][^>]*content=["']([^"'<>\s]{8,512})["']"""
    r"""|<meta\s[^>]*content=["']([^"'<>\s]{8,512})["'][^>]*name=["']csrf-token["']""",
    re.IGNORECASE,
)


def _csrf_headers(cookies: dict[str, str], page: str) -> dict[str, str]:
    """The headers a login request has to repeat a token in, where the
    application uses one of the common schemes: a cookie whose value a script
    copies into a header (double submit), or a ``<meta name="csrf-token">``
    (Rails, Laravel). A browser's own scripts would send them; a replayed
    login has to."""
    headers: dict[str, str] = {}
    for cookie, header in _CSRF_COOKIES:
        value = cookies.get(cookie, "")
        if value and _header_safe(unquote(value)):
            headers[header] = unquote(value)
    found = _CSRF_META.search(page or "")
    if found is not None:
        token = found.group(1) or found.group(2)
        if _header_safe(token):
            headers["X-CSRF-Token"] = token
    return headers


def _action_path(form: _PageForm, page_url: str) -> str:
    """The path ``form`` posts to, as a browser resolves it ("" if it cannot)."""
    try:
        return urlsplit(urljoin(page_url, form.action.strip())).path
    except ValueError:
        return ""


def _choose_login_form(
    page: _FormReader,
    login_url: str,
    page_url: str,
    username_field: str = "",
    password_field: str = "",
) -> _PageForm | None:
    """The form on a login page that is the login form, or None when the page
    has none — or has several and nothing tells them apart.

    A login form asks for one password. A page often holds another form that
    does too, or that asks for two (a sign-up form above the sign-in one): the
    credentials must not be posted to that. So the form is the one that
    carries the configured username and password fields; failing that, the
    only one with a single password field; and between equals, the one that
    posts to the configured login URL. Otherwise none is chosen, and the
    login goes to the URL the operator named, as configured."""
    candidates = [form for form in page.forms if form.passwords == 1]
    if password_field:
        named = [
            form
            for form in candidates
            if password_field in form.names and (not username_field or username_field in form.names)
        ]
        candidates = named or candidates
    if len(candidates) <= 1:
        return candidates[0] if candidates else None
    login_path = urlsplit(login_url).path
    at_login_url = [form for form in candidates if _action_path(form, page_url) == login_path]
    if len(at_login_url) == 1:
        return at_login_url[0]
    return None


def _has_credential_fields(form: _PageForm, spec: AuthSpec) -> bool:
    """Whether ``form`` carries both of the configured credential fields."""
    return bool(
        spec.username_field
        and spec.password_field
        and spec.username_field in form.names
        and spec.password_field in form.names
    )


def _form_action(form: _PageForm | None, page_url: str, login_url: str) -> str:
    """Where the chosen login form submits, or "" to keep the configured URL."""
    if form is None:
        return ""
    # A fragment is never sent; an action that is only one means "this page".
    try:
        target = urljoin(page_url, form.action.strip()).split("#", 1)[0]
        want, got = urlsplit(login_url), urlsplit(target)
    except ValueError:
        return ""
    if got.scheme not in ("http", "https") or got.netloc.lower() != want.netloc.lower():
        return ""
    if want.scheme == "https" and got.scheme != "https":
        return ""
    return target


def _submitted_fields(inputs: list[tuple[str, str, str]]) -> dict[str, str]:
    """What a browser sends along with the credentials: hidden fields always;
    the submit button because the browser sends the control that submitted the
    form. Credential and text inputs are left to the operator-supplied fields."""
    return {name: value for name, kind, value in inputs if name and kind in ("hidden", "submit")}


def login_form_action(
    html: str,
    page_url: str,
    login_url: str,
    username_field: str = "",
    password_field: str = "",
) -> str:
    """The URL the login form on ``page_url`` submits to, as a browser resolves
    it — its ``action`` relative to the page, or the page itself when it has
    none. "" when the page holds no login form, or several that cannot be
    told apart (the configured URL is used).

    Operators often enter the address of the page that *shows* the form; the
    form may post somewhere else, and a POST to the page then just renders the
    form again. The action is followed only on the login URL's own host, and
    never from https down to http — the password goes nowhere less trusted than
    the URL the operator typed. Scope is still checked at send time."""
    if not html:
        return ""
    page = _read_forms(html)
    form = _choose_login_form(page, login_url, page_url, username_field, password_field)
    return _form_action(form, page_url, login_url)


def extract_hidden_fields(
    html: str,
    login_url: str = "",
    page_url: str = "",
    username_field: str = "",
    password_field: str = "",
) -> dict[str, str]:
    """Named ``<input>`` fields from the login form that a browser would submit
    along with the credentials: hidden fields (CSRF tokens and the like) and the
    submit button. Many login handlers require the submit control to be present —
    e.g. DVWA only logs in when ``$_POST['Login']`` is set — so a POST that omits
    it just re-renders the form.

    From the login form alone; from the whole page when it has no form that
    asks for a password; and none when it has several such forms and nothing
    tells which is the login (another form's token is no use, and its fields
    are not the operator's to send)."""
    if not html:
        return {}
    page = _read_forms(html)
    where = page_url or login_url
    form = _choose_login_form(page, login_url, where, username_field, password_field)
    if form is not None:
        return _submitted_fields(form.inputs)
    if any(f.passwords for f in page.forms):
        return {}
    return _submitted_fields(page.inputs)


def normalize_cookie(value: str) -> str:
    """A pasted cookie as a ``Cookie`` header value: surrounding whitespace and a
    leading ``Cookie:`` (copied along with the header from browser dev tools)
    are dropped."""
    value = (value or "").strip()
    if value[:7].lower() == "cookie:":
        value = value[7:].strip()
    return value.rstrip(";").strip()


def _secret_header_value(value: str, what: str) -> str:
    """``value`` if it can be sent in a request header; ``ValueError`` if not.
    A value with anything but printable ASCII in it would fail every request
    of the scan before it left."""
    if not _header_safe(value):
        raise ValueError(f"{what} is printable ASCII, with no line breaks")
    return value


def _code_from_person(config: dict) -> bool:
    """Whether a login's settings say its code is typed by a person."""
    source = str(config.get("code_source") or "totp")
    if source not in ("totp", "person"):
        raise ValueError("a login's code comes from an authenticator secret or from a person")
    return source == "person"


MAX_SIGN_IN_HOSTS = 5
_HOST_NAME = re.compile(
    r"^(?=.{1,253}(?::|$))[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*(?::\d{1,5})?$"
)


def sign_in_hosts(raw: Any) -> tuple[str, ...]:
    """The hosts a browser login may reach beside the target's own while it
    signs in, as its settings name them: exact host names — with a port where
    the sign-in is not served on 443 — a few, no wildcard. Each is somewhere
    the scan's browser will send a password."""
    out: list[str] = []
    for entry in raw if isinstance(raw, (list, tuple)) else []:
        host = str(entry).strip().lower().rstrip(".")
        if not host:
            continue
        name, _, port = host.partition(":")
        if not _HOST_NAME.match(host) or (port and not 0 < int(port) < 65536):
            raise ValueError(
                f"'{host[:80]}' is not a host name: a sign-in host is named exactly "
                "(login.example.com, or login.example.com:8443), without a scheme, a path "
                "or a wildcard"
            )
        host = name.rstrip(".") + (f":{port}" if port else "")
        if host not in out:
            out.append(host)
    if len(out) > MAX_SIGN_IN_HOSTS:
        raise ValueError(f"a login has at most {MAX_SIGN_IN_HOSTS} sign-in hosts")
    return tuple(out)


def sign_in_places(hosts: Any) -> tuple[frozenset[str], frozenset[int]]:
    """The names of a login's sign-in hosts, and the ports they are served
    on (443, and each port an entry names)."""
    names: set[str] = set()
    ports: set[int] = {443}
    for entry in hosts:
        name, _, port = str(entry).lower().partition(":")
        names.add(name)
        if port.isdigit():
            ports.add(int(port))
    return frozenset(names), frozenset(ports)


# The kinds whose access token a refresh address can renew: a login that is
# answered with one, and a pasted header that carries one.
_REFRESHABLE = (TargetAuthKind.FORM, TargetAuthKind.HEADER)
MAX_REFRESH_FIELDS = 10


def _refresh_settings(kind: TargetAuthKind, config: dict, secret: dict) -> dict:
    """What a login's settings say about renewing its token (see
    :meth:`AuthSession.refresh`), checked. {} where they name no address."""
    url = str(config.get("refresh_url") or "").strip()
    if not url:
        return {}
    if kind not in _REFRESHABLE:
        raise ValueError(
            "a refresh address goes with a form or JSON login, or with a pasted request "
            "header: there is no token to renew otherwise"
        )
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("the refresh address is a full URL (https://…)")
    how = str(config.get("refresh_format") or "form")
    if how not in ("form", "json"):
        raise ValueError("a refresh is sent as 'form' or 'json'")
    name = str(config.get("refresh_field") or "refresh_token").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
        raise ValueError("the refresh token's field name is letters, digits and - _ .")
    extra = config.get("refresh_fields") or {}
    if not isinstance(extra, dict) or len(extra) > MAX_REFRESH_FIELDS:
        raise ValueError(f"a refresh has at most {MAX_REFRESH_FIELDS} further fields")
    fields = {str(k)[:64]: str(v)[:512] for k, v in extra.items()}
    token = str(secret.get("refresh_token") or "").strip()
    if token and not _TOKEN_VALUE_RE.match(token):
        raise ValueError("a refresh token is one word of printable characters")
    if kind == TargetAuthKind.HEADER and not token:
        raise ValueError(
            "a pasted header is renewed with a refresh token: paste the one that was issued with it"
        )
    if token and token in (*fields.values(), url):
        raise ValueError(
            "the refresh token stands in the refresh address or in one of its fields, "
            "which are not kept secret: it goes in its own setting"
        )
    return {
        "refresh_url": url,
        "refresh_format": how,
        "refresh_field": name,
        "refresh_fields": fields,
        "refresh_token": token,
    }


def _client_certificate(secret: dict) -> client_cert.ClientCertificate | None:
    """The client certificate among a login's stored secrets, or None."""
    pem, key = secret.get("client_certificate"), secret.get("client_key")
    if not pem and not key:
        return None
    if not pem or not key:
        raise ValueError("a client certificate is a certificate and its private key, both")
    return client_cert.checked(str(pem), str(key), str(secret.get("client_key_passphrase") or ""))


def build_auth_spec(
    *,
    kind: TargetAuthKind,
    config: dict,
    secret: dict,
) -> AuthSpec:
    """Assemble an :class:`AuthSpec` from a target's stored config + decrypted
    secret. Raises ``ValueError`` if required fields are missing.

    The login's own kind first (:func:`_kind_spec`), then what any kind may
    carry beside it: a client certificate, a signing rule, a refresh
    address. Each brings its secrets to the mask."""
    if kind == TargetAuthKind.NONE:
        return AuthSpec(kind=kind)
    spec = _kind_spec(kind, config, secret)
    more: dict = {}
    secrets: list[str] = list(spec.secrets)
    certificate = _client_certificate(secret)
    if kind == TargetAuthKind.CERTIFICATE and certificate is None:
        raise ValueError("a client certificate and its key are required")
    if certificate is not None:
        more["client_certificate"] = certificate
        secrets += certificate.secrets()
    if config.get("signing"):
        rule = signing.rule_from(config["signing"], str(secret.get("signing_secret") or ""))
        more["signing"] = rule
        secrets.append(str(secret.get("signing_secret") or ""))
    refresh = _refresh_settings(kind, config, secret)
    if refresh:
        more.update(refresh)
        if refresh["refresh_token"]:
            secrets.append(refresh["refresh_token"])
    if spec.sign_in_hosts and not (spec.is_browser or refresh):
        raise ValueError("sign-in hosts go with a browser login or a refresh address")
    return replace(spec, secrets=tuple(dict.fromkeys(s for s in secrets if s)), **more)


def _kind_spec(kind: TargetAuthKind, config: dict, secret: dict) -> AuthSpec:
    """The spec of a login's own kind, without what rides beside it."""

    logout_markers = (
        tuple(m.lower() for m in config.get("logout_markers", _DEFAULT_LOGOUT_MARKERS) if m)
        or _DEFAULT_LOGOUT_MARKERS
    )
    # The logged-in check and what counts as "logged out" are the same
    # question for every kind of credential.
    common: dict = {
        "logged_in_url": (config.get("logged_in_url") or "").strip(),
        "logged_in_contains": config.get("logged_in_contains") or "",
        "logged_out_statuses": frozenset(
            int(s) for s in (config.get("logged_out_statuses") or [401])
        ),
        "logout_markers": logout_markers,
        "logout_url": str(config.get("logout_url") or "").strip(),
    }

    if kind == TargetAuthKind.HEADER:
        name = validate_header_name((config.get("header_name") or "Authorization").strip())
        value = secret.get("header_value", "")
        if not value:
            raise ValueError("a header value is required")
        _secret_header_value(value, "a header value")
        return AuthSpec(
            kind=kind,
            static_headers={name: value},
            secrets=(value,),
            # A refresh address on another host (an identity provider's) is
            # one of these, named as a browser login's are.
            sign_in_hosts=sign_in_hosts(config.get("sign_in_hosts")),
            **common,
        )

    if kind == TargetAuthKind.CERTIFICATE:
        # The certificate is the whole credential: there is nothing of the
        # kind's own to read (:func:`build_auth_spec` adds the certificate).
        return AuthSpec(kind=kind, **common)

    if kind == TargetAuthKind.DIGEST:
        username = str(config.get("username") or "")
        password = secret.get("password", "")
        if not username:
            raise ValueError("a Digest user name is required")
        if not password:
            raise ValueError("a Digest password is required")
        if ":" in username:
            raise ValueError("a Digest user name has no colon in it")
        return AuthSpec(
            kind=kind, username=username, password=password, secrets=(password,), **common
        )

    if kind == TargetAuthKind.COOKIE:
        value = normalize_cookie(secret.get("cookie", ""))
        if not value:
            raise ValueError("a cookie value is required")
        _secret_header_value(value, "a cookie value")
        if "=" not in value:
            raise ValueError("a cookie must be written as name=value (e.g. sessionid=abc123)")
        return AuthSpec(kind=kind, static_cookie=value, secrets=(value,), **common)

    if kind == TargetAuthKind.API_KEY:
        name = (config.get("name") or "").strip()
        location = config.get("location", "header")
        key = secret.get("key", "")
        if not name:
            raise ValueError("an API key parameter name is required")
        if not key:
            raise ValueError("an API key value is required")
        if location == "query":
            return AuthSpec(kind=kind, static_query={name: key}, secrets=(key,), **common)
        validate_header_name(name)
        _secret_header_value(key, "an API key sent as a header")
        return AuthSpec(kind=kind, static_headers={name: key}, secrets=(key,), **common)

    if kind == TargetAuthKind.BROWSER:
        login_url = (config.get("login_url") or "").strip()
        if not login_url:
            raise ValueError("a login URL is required")
        password = secret.get("password", "")
        if not password:
            raise ValueError("a login password is required")
        hosts = sign_in_hosts(config.get("sign_in_hosts"))
        code_secret, digits = "", 6
        by_person = _code_from_person(config)
        if config.get("totp_field") and not by_person:
            code_secret = totp.normalize_secret(secret.get("totp_secret", ""))
            digits = int(config.get("totp_digits") or 6)
            if digits not in totp.DIGITS:
                raise ValueError("a one-time code has 6 or 8 digits")
        return AuthSpec(
            kind=kind,
            login_url=login_url,
            username=str(config.get("username") or ""),
            password=password,
            sign_in_hosts=hosts,
            recorded_steps=tuple(login_steps.stored(config)),
            totp_secret=code_secret,
            totp_digits=digits,
            code_from_person=by_person,
            secrets=tuple(s for s in (password, code_secret) if s),
            **common,
        )

    if kind == TargetAuthKind.FORM:
        login_url = (config.get("login_url") or "").strip()
        if not login_url:
            raise ValueError("a login URL is required")
        username_field = (config.get("username_field") or "username").strip()
        password_field = (config.get("password_field") or "password").strip()
        username = config.get("username", "")
        password = secret.get("password", "")
        if not password:
            raise ValueError("a login password is required")
        fields: dict[str, str] = {username_field: username, password_field: password}
        extra = config.get("extra_fields") or {}
        if isinstance(extra, dict):
            fields.update({str(k): str(v) for k, v in extra.items()})
        login_format = config.get("login_format") or "form"
        if login_format not in ("form", "json"):
            raise ValueError("the login must be sent as 'form' or 'json'")
        method = (config.get("login_method") or "POST").upper()
        if login_format == "json" and method != "POST":
            raise ValueError("a JSON login is sent with POST")
        two_page = bool(config.get("two_page_login"))
        password_url = (config.get("password_url") or "").strip() if two_page else ""
        if two_page and method != "POST":
            raise ValueError(
                "a login that asks for the password in a second step is sent with POST"
            )
        if two_page and login_format == "json" and not password_url:
            raise ValueError(
                "a JSON login has no page that says where the password goes: enter the "
                "address the second step is sent to"
            )
        # A second factor: only where a field is named for its code.
        totp_field = (config.get("totp_field") or "").strip()
        totp_secret = totp_step = totp_url = ""
        totp_digits = 6
        by_person = _code_from_person(config)
        if by_person and not totp_field:
            raise ValueError("name the field the code a person types goes in")
        if totp_field:
            if not by_person:
                totp_secret = totp.normalize_secret(secret.get("totp_secret", ""))
            totp_step = config.get("totp_step") or "next"
            if totp_step not in ("with_password", "next"):
                raise ValueError(
                    "the one-time code is sent with the password or on the page after it"
                )
            totp_url = (config.get("totp_url") or "").strip()
            totp_digits = int(config.get("totp_digits") or 6)
            if totp_digits not in totp.DIGITS:
                raise ValueError("a one-time code has 6 or 8 digits")
            if totp_step == "next" and login_format == "json" and not totp_url:
                raise ValueError(
                    "a JSON login has no page that says where the one-time code goes: "
                    "enter the address it is sent to"
                )
            if totp_step == "next" and method != "POST":
                raise ValueError("a login with a one-time code on a second page is sent with POST")
            if totp_field in fields:
                raise ValueError(f"'{totp_field}' is already one of the login's fields")
        return AuthSpec(
            kind=kind,
            login_url=login_url,
            login_method=method,
            login_fields=fields,
            username_field=username_field,
            password_field=password_field,
            login_format=login_format,
            prefetch_login=bool(config.get("prefetch_login", True)),
            two_page=two_page,
            password_url=password_url,
            totp_secret=totp_secret,
            totp_field=totp_field,
            totp_step=totp_step,
            totp_url=totp_url,
            totp_digits=totp_digits,
            code_from_person=by_person,
            sign_in_hosts=sign_in_hosts(config.get("sign_in_hosts")),
            # The password is the secret. The username is not: masked wherever
            # it appears, "admin" took every /admin path and "wp-admin" cookie
            # out of the evidence with it. The shared secret of the second
            # factor never leaves this process, but is one all the same.
            secrets=(password, *((totp_secret,) if totp_secret else ())),
            **common,
        )

    raise ValueError(f"unsupported auth kind: {kind}")
