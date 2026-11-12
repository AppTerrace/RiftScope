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

Everything here runs *through* the scoped transport, so a login request is
scope-, window- and address-checked exactly like a probe. Credentials never
leave the egress boundary and are scrubbed from evidence and request logs
(:class:`Scrubber`). Logout links are skipped so a scan can't log itself out.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html import unescape
from urllib.parse import quote, quote_plus, urlencode, urljoin, urlsplit

from app.enums import TargetAuthKind

log = logging.getLogger("riftscope.auth")

# A login (and its logged-in check) often redirects — a successful sign-in lands
# on a dashboard via 302. The scan's own requests never follow redirects (open-
# redirect detection depends on that), so the auth flow follows them itself,
# bounded, carrying cookies, so the marker check lands on the real page.
MAX_LOGIN_REDIRECTS = 5

# A login request's low-level sender: egress-checked, method-unrestricted (a
# login POST is authorized, not an attack). Returns (status, headers, text).
LoginSender = Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, str], str]]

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
    # How the credentials are sent: "form" (an HTML form's urlencoded body) or
    # "json" (the API a JavaScript sign-in page calls).
    login_format: str = "form"
    logged_in_url: str = ""
    logged_in_contains: str = ""
    # GET the login page before posting, to pick up hidden form fields (CSRF
    # tokens) and any session-seed cookie it sets. On by default for form login.
    prefetch_login: bool = True
    # 401 is the unambiguous "unauthenticated" signal. 403 is deliberately NOT a
    # default: many legitimate probes (forbidden files, blocked paths) answer 403
    # and would otherwise trigger a needless re-login on every one.
    logged_out_statuses: frozenset[int] = field(default_factory=lambda: frozenset({401}))
    logout_markers: tuple[str, ...] = _DEFAULT_LOGOUT_MARKERS
    # Every plaintext secret value, for scrubbing (never logged or returned).
    secrets: tuple[str, ...] = ()

    @property
    def active(self) -> bool:
        return self.kind != TargetAuthKind.NONE

    @property
    def is_form(self) -> bool:
        return self.kind == TargetAuthKind.FORM


# A captured cookie shorter than this is a flag or a preference ("consent=true",
# "lang=en"), not a session: masking it would blank that word wherever it
# appears in evidence.
MIN_CAPTURED_SECRET_LENGTH = 8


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
        # Where the credentials may be sent: the target's own origin, and the
        # origin of the login it was configured with. A check that asks the
        # same host over the other scheme or another port (the transport check
        # requests http:// of an https target) is not sent the session — over
        # plain http that would put it on the wire in cleartext. Empty (no base
        # URL given) = wherever the scope allows, as before.
        places = (base_url, spec.login_url, spec.logged_in_url) if base_url else ()
        self._origins = frozenset(o for o in map(_origin, places) if o is not None)
        self._cookies: dict[str, str] = {}
        # A bearer token a login answered with in its body (API logins).
        self._token = ""
        self._logged_in = not spec.is_form  # static kinds are "ready" immediately
        self.login_detail = ""

    # ── request decoration ────────────────────────────────────────────────
    def decorate(self, url: str, headers: dict[str, str]) -> tuple[str, dict[str, str]]:
        """Return (url, headers) with static auth and the live cookie jar applied
        — or untouched, when ``url`` is not somewhere the credentials go."""
        h = dict(headers)
        if not self.carries_to(url):
            return url, h
        for name, value in self.spec.static_headers.items():
            h[name] = value
        if self._token:
            h["Authorization"] = f"Bearer {self._token}"
        cookie = self._cookie_header()
        if cookie:
            h["Cookie"] = cookie
        if self.spec.static_query:
            url = _append_query(url, self.spec.static_query)
        return url, h

    def _cookie_header(self) -> str:
        parts = []
        if self.spec.static_cookie:
            parts.append(self.spec.static_cookie)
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
        return any(m in where for m in self.spec.logout_markers if m)

    # ── form login ─────────────────────────────────────────────────────────
    def ensure_logged_in(self, send: LoginSender) -> None:
        """For a form login, authenticate if not already; no-op otherwise."""
        if not self.spec.is_form or self._logged_in:
            return
        self.login(send)

    def login(self, send: LoginSender) -> None:
        """Replay the form login and capture the session cookie(s).

        When ``prefetch_login`` is set (the default) the login page is fetched
        first so hidden form fields — an anti-CSRF token in particular — and any
        session-seed cookie it sets are carried into the POST. The configured
        fields win over scraped ones."""
        spec = self.spec
        fields = dict(spec.login_fields)
        post_url = spec.login_url
        as_json = spec.login_format == "json"
        prefetched = 0
        page_has_form: bool | None = None  # None: the login page was not looked at
        # An API endpoint has no page to read: a JSON login is sent as configured.
        if spec.prefetch_login and not as_json:
            hidden, action_url, page_has_form = self._prefetch_login_form(send)
            prefetched = len(hidden)
            fields = {**hidden, **fields}  # operator-supplied values take precedence
            post_url = action_url or post_url
        if as_json:
            body = json.dumps(fields).encode("utf-8")
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
        else:
            body = urlencode(fields).encode("utf-8")
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
        # A token from an earlier login must not ride on the login itself.
        self._token = ""
        held_before = dict(self._cookies)
        status, resp_headers, text, final_url, hops = self._send_following(
            send, spec.login_method, post_url, headers, body
        )
        # 401/403 is a rejected credential.
        if status in spec.logged_out_statuses:
            raise AuthError(f"login rejected (HTTP {status})")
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
        self._token = find_bearer_token(resp_headers, text)
        if not self._cookies and not self._token and not spec.logged_in_url:
            raise AuthError(_no_session_detail(status, as_json, page_has_form))
        # A form that answers its own POST by showing the login form again, and
        # gives no new cookie, has refused the credentials: a site that does
        # this answers 200, and the cookie held is the one its login page set
        # before anything was typed. With a logged-in check configured, that
        # check decides instead.
        if (
            not as_json
            and hops == 0
            and not spec.logged_in_url
            and not self._token
            and self._cookies == held_before
            and _login_form_block(text, urlsplit(spec.login_url).path)
        ):
            raise AuthError(
                f"login answered HTTP {status} with the login form again and no new session "
                "cookie — the credentials were not accepted. Check the username and password "
                "and their field names; to be sure of a session, set a logged-in check URL."
            )
        self._verify(send)
        self._logged_in = True
        held = [f"{len(self._cookies)} cookie(s)"]
        if self._token:
            held.append("a bearer token")
        if prefetched:
            held.append(f"{prefetched} prefetched field(s)")
        self.login_detail = f"logged in (HTTP {status}, {', '.join(held)})"

    def _prefetch_login_form(self, send: LoginSender) -> tuple[dict[str, str], str, bool | None]:
        """GET the login page; return its hidden form fields, the URL its login
        form submits to ("" to keep the configured one) and whether the page
        holds a login form at all (None when the page could not be fetched).

        Cookies the page sets are captured along the way. A failure here is not
        fatal — the POST still runs and surfaces the real error."""
        login_url = self.spec.login_url
        try:
            _status, _headers, text, final_url, _hops = self._send_following(
                send, "GET", login_url, {}, None
            )
        except AuthError:
            return {}, "", None
        login_path = urlsplit(login_url).path
        return (
            extract_hidden_fields(text, login_path),
            login_form_action(text, final_url, login_url),
            bool(_login_form_block(text, login_path)),
        )

    def _verify(self, send: LoginSender) -> None:
        """Confirm the session works by fetching the logged-in check URL (following
        redirects, so a dashboard reached via 302 is seen, not the redirect itself)."""
        if not self.spec.logged_in_url:
            return
        status, _resp_headers, text, final_url, _hops = self._send_following(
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
            raise AuthError(f"login request failed: {str(e)[:200]}") from e
        # Too many redirects: treat the last hop's target as the result.
        return status, resp_headers, text, cur_url, hops

    def _is_login_url(self, url: str) -> bool:
        """True when ``url`` has the same path as the configured login URL."""
        login_path = urlsplit(self.spec.login_url).path
        return bool(login_path) and urlsplit(url).path == login_path

    def is_logged_out(self, status: int, resp_headers: dict[str, str], url: str = "") -> bool:
        """Does this response say the session has been lost? (form login only).
        ``url`` is what was requested, to resolve a relative ``Location``."""
        if not self.spec.is_form or not self._logged_in:
            return False
        if status in self.spec.logged_out_statuses:
            return True
        # A redirect to the login page is a logout. The path must *be* the login
        # path: one that merely contains it (every redirect does, when the login
        # is at "/") says nothing about the session.
        if status in (301, 302, 303, 307, 308):
            loc = resp_headers.get("location", "")
            login_path = urlsplit(self.spec.login_url).path
            if loc and login_path:
                target = urlsplit(urljoin(url or self.spec.login_url, loc))
                return target.path == login_path
        return False

    def invalidate(self) -> None:
        self._logged_in = False

    def _store_cookies(self, resp_headers: dict[str, str]) -> None:
        for name, value in _parse_set_cookies(resp_headers):
            self._cookies[name] = value

    # ── outputs ──────────────────────────────────────────────────────────
    def cookie_header(self) -> str:
        """The full cookie header an external engine should send, or ""."""
        return self._cookie_header()

    def engine_headers(self) -> dict[str, str]:
        """Static headers plus the live cookie jar, for Nuclei/ZAP (-H)."""
        h = dict(self.spec.static_headers)
        if self._token:
            h["Authorization"] = f"Bearer {self._token}"
        cookie = self._cookie_header()
        if cookie:
            h["Cookie"] = cookie
        return h

    def secret_values(self) -> tuple[str, ...]:
        """Every secret string to scrub, including captured session cookies and
        a captured bearer token."""
        token = (self._token,) if self._token else ()
        return tuple(self.spec.secrets) + tuple(self._cookies.values()) + token

    def scrubber(self) -> Scrubber:
        token = (self._token,) if self._token else ()
        return Scrubber(tuple(self.spec.secrets) + token, tuple(self._cookies.values()))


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


# One printable word: what may be put after "Bearer " in a request header.
_TOKEN_VALUE_RE = re.compile(r"^[\x21-\x7e]{8,8192}$")


def find_bearer_token(resp_headers: dict[str, str], text: str) -> str:
    """The bearer token a login response carries in a JSON body, or "".

    Looked for under the usual names, at the top level first and then up to two
    objects down (``{"data": {"token": …}}``). Only a single printable word is
    taken: it goes into a request header."""
    ctype = (resp_headers.get("content-type") or resp_headers.get("Content-Type") or "").lower()
    if "json" not in ctype:
        return ""
    try:
        doc = json.loads(text or "")
    except ValueError:
        return ""
    level = [doc] if isinstance(doc, dict) else []
    for _depth in range(3):
        for obj in level:
            named = {str(k).lower(): v for k, v in obj.items()}
            for key in _TOKEN_KEYS:
                value = named.get(key)
                if isinstance(value, str) and _TOKEN_VALUE_RE.match(value):
                    return value
        level = [v for obj in level for v in obj.values() if isinstance(v, dict)]
    return ""


def _append_query(url: str, params: dict[str, str]) -> str:
    sep = "&" if urlsplit(url).query else "?"
    return f"{url}{sep}{urlencode(params)}"


def _parse_set_cookies(resp_headers: dict[str, str]) -> list[tuple[str, str]]:
    """Pull ``name=value`` pairs out of a response's Set-Cookie header(s).

    ``dict(response.headers)`` folds repeated Set-Cookie headers into one comma-
    joined value; we split carefully so a cookie whose value or attributes
    contain a comma (e.g. an Expires date) is not mangled.
    """
    raw = resp_headers.get("set-cookie") or resp_headers.get("Set-Cookie")
    if not raw:
        return []
    out: list[tuple[str, str]] = []
    for chunk in split_set_cookie(raw):
        crumb = chunk.split(";", 1)[0].strip()
        if "=" in crumb:
            name, _, value = crumb.partition("=")
            name = name.strip()
            if name:
                out.append((name, value.strip()))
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


# ── Login-page scraping (hidden fields / CSRF token) ─────────────────────────

_INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'>]+))""")
_FORM_BLOCK_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.IGNORECASE | re.DOTALL)
_PASSWORD_RE = re.compile(r"""type\s*=\s*['"]?password""", re.IGNORECASE)


def _tag_attrs(tag: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in _ATTR_RE.finditer(tag):
        name = m.group(1).lower()
        value = m.group(3) if m.group(3) is not None else (m.group(4) or m.group(5) or "")
        attrs[name] = value
    return attrs


def _login_form_block(html: str, login_path: str) -> str:
    """The <form> block that is the login form: the one with a password field
    (preferring one whose action matches the login path), or "" when none has."""
    best = ""
    for block in _FORM_BLOCK_RE.findall(html):
        if not _PASSWORD_RE.search(block):
            continue
        if login_path and login_path in block:
            return block  # action points at the login URL: the strongest match
        if not best:
            best = block
    return best


def _login_form_html(html: str, login_path: str) -> str:
    """The login form's HTML, falling back to the whole document when no form
    with a password field is found."""
    return _login_form_block(html, login_path) or html


def login_form_action(html: str, page_url: str, login_url: str) -> str:
    """The URL the login form on ``page_url`` submits to, as a browser resolves
    it — its ``action`` relative to the page, or the page itself when it has
    none. "" when the page holds no login form (the configured URL is used).

    Operators often enter the address of the page that *shows* the form; the
    form may post somewhere else, and a POST to the page then just renders the
    form again. The action is followed only on the login URL's own host, and
    never from https down to http — the password goes nowhere less trusted than
    the URL the operator typed. Scope is still checked at send time."""
    if not html:
        return ""
    block = _login_form_block(html, urlsplit(login_url).path)
    if not block:
        return ""
    form_tag = re.match(r"<form\b[^>]*>", block, re.IGNORECASE)
    action = unescape(_tag_attrs(form_tag.group(0)).get("action", "")) if form_tag else ""
    # A fragment is never sent; an action that is only one means "this page".
    target = urljoin(page_url, action.strip()).split("#", 1)[0]
    want, got = urlsplit(login_url), urlsplit(target)
    if got.scheme not in ("http", "https") or got.netloc.lower() != want.netloc.lower():
        return ""
    if want.scheme == "https" and got.scheme != "https":
        return ""
    return target


def extract_hidden_fields(html: str, login_path: str = "") -> dict[str, str]:
    """Named ``<input>`` fields from the login form that a browser would submit
    along with the credentials: hidden fields (CSRF tokens and the like) and the
    submit button. Many login handlers require the submit control to be present —
    e.g. DVWA only logs in when ``$_POST['Login']`` is set — so a POST that omits
    it just re-renders the form."""
    if not html:
        return {}
    scope = _login_form_html(html, login_path)
    fields: dict[str, str] = {}
    for tag in _INPUT_RE.findall(scope):
        attrs = _tag_attrs(tag)
        name = attrs.get("name")
        if not name:
            continue
        itype = attrs.get("type", "").lower()
        # Hidden fields always; the submit button because the browser sends the
        # control that submitted the form. Credential/text inputs are left to the
        # operator-supplied fields.
        if itype in ("hidden", "submit"):
            fields[name] = unescape(attrs.get("value", ""))
    return fields


def normalize_cookie(value: str) -> str:
    """A pasted cookie as a ``Cookie`` header value: surrounding whitespace and a
    leading ``Cookie:`` (copied along with the header from browser dev tools)
    are dropped."""
    value = (value or "").strip()
    if value[:7].lower() == "cookie:":
        value = value[7:].strip()
    return value.rstrip(";").strip()


def build_auth_spec(
    *,
    kind: TargetAuthKind,
    config: dict,
    secret: dict,
) -> AuthSpec:
    """Assemble an :class:`AuthSpec` from a target's stored config + decrypted
    secret. Raises ``ValueError`` if required fields are missing."""
    if kind == TargetAuthKind.NONE:
        return AuthSpec(kind=kind)

    logout_markers = (
        tuple(m.lower() for m in config.get("logout_markers", _DEFAULT_LOGOUT_MARKERS) if m)
        or _DEFAULT_LOGOUT_MARKERS
    )

    if kind == TargetAuthKind.HEADER:
        name = validate_header_name((config.get("header_name") or "Authorization").strip())
        value = secret.get("header_value", "")
        if not value:
            raise ValueError("a header value is required")
        if "\r" in value or "\n" in value:
            raise ValueError("a header value cannot contain line breaks")
        return AuthSpec(
            kind=kind,
            static_headers={name: value},
            logout_markers=logout_markers,
            secrets=(value,),
        )

    if kind == TargetAuthKind.COOKIE:
        value = normalize_cookie(secret.get("cookie", ""))
        if not value:
            raise ValueError("a cookie value is required")
        if "\r" in value or "\n" in value:
            raise ValueError("a cookie value cannot contain line breaks")
        if "=" not in value:
            raise ValueError("a cookie must be written as name=value (e.g. sessionid=abc123)")
        return AuthSpec(
            kind=kind,
            static_cookie=value,
            logout_markers=logout_markers,
            secrets=(value,),
        )

    if kind == TargetAuthKind.API_KEY:
        name = (config.get("name") or "").strip()
        location = config.get("location", "header")
        key = secret.get("key", "")
        if not name:
            raise ValueError("an API key parameter name is required")
        if not key:
            raise ValueError("an API key value is required")
        if location != "query":
            validate_header_name(name)
            if "\r" in key or "\n" in key:
                raise ValueError("an API key sent as a header cannot contain line breaks")
        if location == "query":
            return AuthSpec(
                kind=kind,
                static_query={name: key},
                logout_markers=logout_markers,
                secrets=(key,),
            )
        return AuthSpec(
            kind=kind,
            static_headers={name: key},
            logout_markers=logout_markers,
            secrets=(key,),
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
        statuses = config.get("logged_out_statuses") or [401]
        login_format = config.get("login_format") or "form"
        if login_format not in ("form", "json"):
            raise ValueError("the login must be sent as 'form' or 'json'")
        method = (config.get("login_method") or "POST").upper()
        if login_format == "json" and method != "POST":
            raise ValueError("a JSON login is sent with POST")
        return AuthSpec(
            kind=kind,
            login_url=login_url,
            login_method=method,
            login_fields=fields,
            login_format=login_format,
            logged_in_url=(config.get("logged_in_url") or "").strip(),
            logged_in_contains=config.get("logged_in_contains", ""),
            prefetch_login=bool(config.get("prefetch_login", True)),
            logged_out_statuses=frozenset(int(s) for s in statuses),
            logout_markers=logout_markers,
            # username can be sensitive; password certainly is.
            secrets=tuple(v for v in (password, username) if v),
        )

    raise ValueError(f"unsupported auth kind: {kind}")
