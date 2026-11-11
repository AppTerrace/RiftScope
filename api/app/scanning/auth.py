"""Authenticated scanning — log in to a target and carry the session.

RiftScope scans anonymously by default. When a target's owner supplies
credentials (ownership is already verified before anything is scanned), the
scanner can present them so the authenticated surface is reachable too. Four
shapes are supported, from simplest to most involved:

  * ``HEADER``  — a static request header (e.g. ``Authorization: Bearer <jwt>``).
  * ``COOKIE``  — a static ``Cookie`` header (e.g. a session cookie pasted from
    a browser).
  * ``API_KEY`` — a key sent as a header or a query parameter.
  * ``FORM``    — replay a form login once, capture the ``Set-Cookie`` session,
    and re-login mid-scan if the session is dropped.

Everything here runs *through* the scoped transport, so a login request is
scope-, window- and address-checked exactly like a probe. Credentials never
leave the egress boundary and are scrubbed from evidence and request logs
(:class:`Scrubber`). Logout links are skipped so a scan can't log itself out.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html import unescape
from urllib.parse import urlencode, urljoin, urlsplit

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


class Scrubber:
    """Masks exact secret strings out of free text (evidence, logged URLs)."""

    def __init__(self, secrets: tuple[str, ...]) -> None:
        # Longest first so a value containing another is masked whole.
        self._secrets = sorted({s for s in secrets if s and len(s) >= 3}, key=len, reverse=True)

    def __call__(self, text: str | None) -> str:
        if not text:
            return text or ""
        out = text
        for s in self._secrets:
            if s in out:
                out = out.replace(s, "[REDACTED:credential]")
        return out


class AuthSession:
    """Runtime auth state for one scan: the live cookie jar and whether we are
    logged in. Shared by the scoped HTTP client across all of a scan's requests.
    """

    def __init__(self, spec: AuthSpec) -> None:
        self.spec = spec
        self._cookies: dict[str, str] = {}
        self._logged_in = not spec.is_form  # static kinds are "ready" immediately
        self.login_detail = ""

    # ── request decoration ────────────────────────────────────────────────
    def decorate(self, url: str, headers: dict[str, str]) -> tuple[str, dict[str, str]]:
        """Return (url, headers) with static auth and the live cookie jar applied."""
        h = dict(headers)
        for name, value in self.spec.static_headers.items():
            h[name] = value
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

    def should_skip(self, url: str) -> bool:
        """True when ``url`` looks like a logout/session-ending link."""
        if not self.spec.active:
            return False
        path = (urlsplit(url).path or "").lower()
        return any(m in path for m in self.spec.logout_markers if m)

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
        prefetched = 0
        if spec.prefetch_login:
            hidden, action_url = self._prefetch_login_form(send)
            prefetched = len(hidden)
            fields = {**hidden, **fields}  # operator-supplied values take precedence
            post_url = action_url or post_url
        body = urlencode(fields).encode("utf-8")
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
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
            raise AuthError(_login_error_detail(status, spec.login_method, final_url))
        if not self._cookies and not spec.logged_in_url:
            raise AuthError(_no_session_detail(status, resp_headers, text))
        self._verify(send)
        self._logged_in = True
        extra = f", {prefetched} prefetched field(s)" if prefetched else ""
        self.login_detail = f"logged in (HTTP {status}, {len(self._cookies)} cookie(s){extra})"

    def _prefetch_login_form(self, send: LoginSender) -> tuple[dict[str, str], str]:
        """GET the login page; return its hidden form fields and the URL its login
        form submits to ("" when the page has no login form). Best-effort.

        Cookies the page sets are captured along the way. A failure here is not
        fatal — the POST still runs and surfaces the real error."""
        login_url = self.spec.login_url
        try:
            _status, _headers, text, final_url, _hops = self._send_following(
                send, "GET", login_url, {}, None
            )
        except AuthError:
            return {}, ""
        login_path = urlsplit(login_url).path
        return (
            extract_hidden_fields(text, login_path),
            login_form_action(text, final_url, login_url),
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
                cur_url = urljoin(cur_url, location)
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

    def is_logged_out(self, status: int, resp_headers: dict[str, str]) -> bool:
        """Does this response say the session has been lost? (form login only)."""
        if not self.spec.is_form or not self._logged_in:
            return False
        if status in self.spec.logged_out_statuses:
            return True
        # A redirect whose Location points back at the login URL is a logout.
        if status in (301, 302, 303, 307, 308):
            loc = resp_headers.get("location", "")
            login_path = urlsplit(self.spec.login_url).path
            if loc and login_path and login_path in loc:
                return True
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
        cookie = self._cookie_header()
        if cookie:
            h["Cookie"] = cookie
        return h

    def secret_values(self) -> tuple[str, ...]:
        """Every secret string to scrub, including captured session cookies."""
        return tuple(self.spec.secrets) + tuple(self._cookies.values())

    def scrubber(self) -> Scrubber:
        return Scrubber(self.secret_values())


def _login_error_detail(status: int, method: str, url: str) -> str:
    """Why a login request that drew an error status (other than the configured
    "rejected" ones) most likely failed, in terms the operator can act on."""
    path = urlsplit(url).path or "/"
    if status in (404, 405):
        hint = (
            f"that URL does not accept a {method} login. Use the URL the login form "
            "submits to (the form's action), not only the page that shows it."
        )
    elif status in (400, 415, 422):
        hint = (
            "the server did not accept a form-encoded login. If the site signs in through "
            "a JSON API, form login cannot replay it — sign in with a browser and use the "
            "Session cookie or Request header method instead."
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


_TOKEN_KEY_RE = re.compile(
    r"""["'](access_?token|id_?token|auth_?token|token|jwt)["']\s*:""", re.IGNORECASE
)


def _no_session_detail(status: int, resp_headers: dict[str, str], text: str) -> str:
    """The login was answered without an error but nothing set a cookie, and no
    logged-in check is configured: there is no session to carry. Never quotes
    the response body (it may hold a token)."""
    ctype = (resp_headers.get("content-type") or resp_headers.get("Content-Type") or "").lower()
    if "json" in ctype and _TOKEN_KEY_RE.search(text or ""):
        return (
            f"login answered HTTP {status} with a token in the response body instead of a "
            "session cookie. Form login only carries cookies — send the token with the "
            "Request header method (Authorization: Bearer <token>)."
        )
    return (
        f"login answered HTTP {status} but set no session cookie, so there is no session to "
        "scan with. Check that the login URL is the one the form submits to and that the "
        "field names match the form. If the site signs in through a JSON API, sign in with "
        "a browser and use the Session cookie or Request header method instead."
    )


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
        return AuthSpec(
            kind=kind,
            login_url=login_url,
            login_method=(config.get("login_method") or "POST").upper(),
            login_fields=fields,
            logged_in_url=(config.get("logged_in_url") or "").strip(),
            logged_in_contains=config.get("logged_in_contains", ""),
            prefetch_login=bool(config.get("prefetch_login", True)),
            logged_out_statuses=frozenset(int(s) for s in statuses),
            logout_markers=logout_markers,
            # username can be sensitive; password certainly is.
            secrets=tuple(v for v in (password, username) if v),
        )

    raise ValueError(f"unsupported auth kind: {kind}")
