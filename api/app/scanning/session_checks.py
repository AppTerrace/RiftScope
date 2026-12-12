"""How the target handles a session: what a tester checks by signing in and
out by hand.

Run once per scan of a target the scan signs in to. What needs a sign-in of
its own is done with a *spare* session — a second sign-in of an account, kept
apart from the one the scan runs with — so that the scan's own session is
neither renewed nor ended by it:

  - **Not renewed at sign-in** (CWE-384): the cookies the login page handed a
    visitor are the cookies of the signed-in session, unchanged, and nothing
    new was issued. Whoever can plant a cookie in a victim's browser then
    holds the victim's session once they sign in.
  - **Still accepted after logout** (CWE-613): the spare session signs out by
    the target's own logout link, and what it held before is sent again.
  - **Signed in before the one-time code** (CWE-304): for a login that asks
    for a code on a step of its own, the steps before it are sent and the
    signed-in page is asked for.
  - **The token itself**, read offline — nothing is sent for it: a token that
    names no signature, one signed with a secret from a short public list,
    one that carries no expiry.
  - **A default sign-in**, read off the login the scan was given — nothing is
    sent for it either: an account that signs in with one of the pairs every
    attacker tries first, or with its user name as its password. The default
    sign-ins are never guessed at for the run's own accounts (an account the
    run needs is not the one that gets locked), so this is where it is said.
  - **A malformed session** (CWE-636): the logged-in check asked with every
    credential of a session replaced by nothing, a value no session holds
    and a value far too long; served the signed-in page, the server fails
    open (app/scanning/session_malformed.py).

Beside these, with what the check already holds: whether an earlier session
stands unnoticed beside the spare one, how the identifiers of the run's own
sessions are made, and what a "remember me" box leaves behind
(app/scanning/session_lifetime.py); and what the scan's browser asked while
it signed in — an authorization request without state, by the implicit
flow, or without a code challenge (app/scanning/signin_flow.py).

"Signed in" is judged by the account's own logged-in check (its address and,
where one is set, its marker text). Without one, nothing here can tell a
signed-in page from a public one, and the tests that need it say so instead
of guessing.

The requests are a login (as the scan's own is), GETs, and one GET of the
logout link — of the spare session only. Evidence names cookies; it never
holds a cookie's or a token's value.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Generator, Iterator
from typing import Any
from urllib.parse import urlsplit

from app import crypto_inventory as inventory
from app.enums import Confidence, Severity
from app.scanning.access_matrix import Account
from app.scanning.attacks import DEFAULT_CREDENTIALS
from app.scanning.auth import MAX_LOGIN_REDIRECTS, AuthError, AuthSession
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

# The name the run keeps this check's part of the cryptographic inventory under.
INVENTORY_STAGE = "session_management"

# The most the check sends beside its logins: the logged-in check without a
# session and with the spare one, the logout, the check again after it, and
# the check before the code.
OWN_REQUESTS = 6
# Sign-ins it makes: one for the session it then ends, one stopped before
# the code.
SPARE_LOGINS = 2

# Secrets that tutorials, samples and default configurations sign tokens
# with. A token signed with one of them can be made by anyone who reads the
# same tutorial. Each is tried as written, in capitals and capitalised
# (:func:`candidate_secrets`); trying them costs a hash each and sends nothing.
WELL_KNOWN_SECRETS: tuple[str, ...] = (
    # The word itself, and its spellings.
    "secret",
    "secretkey",
    "secret_key",
    "secret-key",
    "secret1",
    "secret123",
    "s3cr3t",
    "s3cret",
    "supersecret",
    "super-secret",
    "super_secret",
    "topsecret",
    "top-secret",
    "mysecret",
    "my-secret",
    "my_secret",
    "mysecretkey",
    "my-secret-key",
    "my_secret_key",
    "thisisasecret",
    "thisismysecret",
    "notsosecret",
    "not-a-secret",
    "shhh",
    "shhhh",
    "shhhhh",
    "keyboard cat",
    # What a library's documentation or a framework's template signs with.
    "your-256-bit-secret",
    "your-384-bit-secret",
    "your-512-bit-secret",
    "your_jwt_secret",
    "your-secret",
    "your_secret",
    "yoursecret",
    "your-secret-key",
    "your_secret_key",
    "yoursecretkey",
    "jwt_secret",
    "jwtsecret",
    "jwt-secret",
    "jwt_secret_key",
    "jwt-secret-key",
    "jwtsecretkey",
    "jwt",
    "access-secret",
    "access_secret",
    "accesssecret",
    "access_token_secret",
    "refresh-secret",
    "refresh_secret",
    "token_secret",
    "tokensecret",
    "session_secret",
    "sessionsecret",
    "authsecret",
    "auth_secret",
    "signingkey",
    "signing-key",
    "signing_key",
    "django-insecure",
    "insecure",
    # A value put there to be replaced, and never replaced.
    "changeme",
    "change-me",
    "change_me",
    "changeit",
    "replaceme",
    "replace-me",
    "replace_me",
    "placeholder",
    "fixme",
    "todo",
    "default",
    "example",
    "sample",
    "demo",
    "temp",
    "test",
    "testing",
    "dev",
    "development",
    "local",
    "localhost",
    "staging",
    "prod",
    "production",
    # A word that says what it is, or nothing at all.
    "key",
    "mykey",
    "my-key",
    "my_key",
    "private",
    "privatekey",
    "private_key",
    "password",
    "passw0rd",
    "token",
    "auth",
    "session",
    "cookie",
    "hmac",
    "hs256",
    "sign",
    "random",
    "none",
    "null",
    "undefined",
    "app",
    "api",
    "apikey",
    "api_key",
    "application",
    "admin",
    "root",
    "guest",
    "user",
    "hello",
    "helloworld",
    "hello-world",
    "foo",
    "bar",
    "foobar",
    "abc",
    "abc123",
    "a",
    "x",
    "1",
    "1234",
    "12345",
    "123456",
    "12345678",
    "123456789",
    "0000",
    "qwerty",
    "letmein",
    # No key at all.
    "",
)


def candidate_secrets() -> Iterator[str]:
    """Each well-known secret as written, in capitals and capitalised, once."""
    seen: set[str] = set()
    for secret in WELL_KNOWN_SECRETS:
        for spelled in (secret, secret.upper(), secret.capitalize(), secret.title()):
            if spelled not in seen:
                seen.add(spelled)
                yield spelled


_HMAC = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*$")


def request_bound(login: int, *, idle: bool = False) -> int:
    """The most the check sends, given what one login of the account takes:
    its own tests, the earlier session asked beside the spare one, a sign-in
    with "remember me" ticked, the sign-in's authorization request asked
    again (both keys) — and, where the target's settings name a wait
    (``idle``), a session left alone and asked when the run ends."""
    from app.scanning import session_lifetime, session_malformed, signin_flow

    return (
        SPARE_LOGINS * login
        + OWN_REQUESTS
        + session_malformed.REQUEST_BOUND
        + MAX_LOGIN_REDIRECTS
        + session_lifetime.CONCURRENT_REQUESTS
        + session_lifetime.remember_bound(login)
        + signin_flow.REQUEST_BOUND
        + (session_lifetime.idle_bound(login) if idle else 0)
    )


def _spare(accounts: list[Account]) -> Account | None:
    """The account a session of its own is opened for: one that signs in
    through a form (a pasted cookie or key cannot be signed in again), the
    lowest first, and the scan's own only when there is no other."""
    # (Not one whose sign-in needs a code a person types: a session opened
    # beside the run's own would have the run wait for a person again.)
    forms = [
        a
        for a in accounts
        if a.session is not None
        and a.session.spec.signs_in
        and not getattr(a.session.spec, "code_from_person", False)
    ]
    if not forms:
        return None
    return min(forms, key=lambda a: (a.own, a.rank))


def _get(
    client: ScopedHttpClient, url: str, *, session: AuthSession | None = None, headers=None
) -> ScopedResponse | None:
    try:
        if session is not None:
            return client.request("GET", url, headers, session=session)
        return client.request("GET", url, headers, anonymous=True)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _signed_in(session: AuthSession, resp: ScopedResponse | None, url: str) -> bool:
    """Whether ``resp`` is the account's signed-in page: served, not the
    login, and with the marker text where one is configured."""
    if resp is None or not 200 <= resp.status < 300:
        return False
    text = resp.text or ""
    if session.is_login_page(text, url):
        return False
    marker = session.spec.logged_in_contains
    return not marker or marker in text


def _path(url: str) -> str:
    return urlsplit(url).path or "/"


def _check_tells(client: ScopedHttpClient, session: AuthSession, known: dict[str, bool]) -> bool:
    """Whether the account's logged-in check tells a session from none: a
    visitor without one must not get the signed-in page there. Asked once a
    run for each address; a check that a public page passes proves nothing,
    and nothing is concluded from it."""
    url = session.spec.logged_in_url
    if url not in known:
        known[url] = not _signed_in(session, _get(client, url), url)
    return known[url]


_PUBLIC_CHECK = (
    "the logged-in check of '{label}' is answered the same without a session: it cannot "
    "show whether a session ended, or began too early"
)


# ── the token, read offline ──────────────────────────────────────────────────


def _part(text: str) -> Any:
    try:
        return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None


def read_token(value: str) -> tuple[dict, dict, str] | None:
    """``value`` as a JSON Web Token: its header, its claims and its
    signature. None for anything else."""
    if not isinstance(value, str) or not _TOKEN.match(value):
        return None
    head, claims, signature = value.split(".")
    header, body = _part(head), _part(claims)
    if not isinstance(header, dict) or not isinstance(body, dict) or "alg" not in header:
        return None
    return header, body, signature


def signed_with(value: str, algorithm: str) -> str | None:
    """The well-known secret ``value`` is signed with, or None."""
    digest = _HMAC.get(algorithm.upper())
    if digest is None:
        return None
    signing_input, _, signature = value.rpartition(".")
    try:
        given = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    except (ValueError, binascii.Error):
        return None
    for secret in candidate_secrets():
        made = hmac.new(secret.encode(), signing_input.encode(), digest).digest()
        if hmac.compare_digest(made, given):
            return secret
    return None


# A session token good for longer than this is reported: a day is as long as
# the session cookies of most applications last, and what a leaked token is
# worth grows with every hour past it.
LONG_LIVED_SECONDS = 24 * 3600


def _lifetime(claims: dict) -> float | None:
    """How long a token says it is good for, in seconds: its ``exp`` less its
    ``iat`` (or ``nbf``), where it states both as numbers. None otherwise —
    without the moment it was made, an expiry says nothing of a lifetime."""
    said: list[float] = []
    for value in (claims.get("exp"), claims.get("iat", claims.get("nbf"))):
        if isinstance(value, bool) or not isinstance(value, int | float):
            return None
        said.append(float(value))
    exp, made = said
    return exp - made if exp > made else None


def _kept_in_storage(account: Account, where: str) -> RawFinding | None:
    """The session's token sits in the page's storage, where the scan's
    browser read it when it signed in (auth.py, ``_take_storage``): any script
    that runs in the page — one injected through a single reflected value —
    reads it and sends it away. A cookie marked HttpOnly is out of a script's
    reach; storage never is."""
    session = account.session
    if session is None:
        return None
    token = session.bearer_token()
    held = [
        (kind, key)
        for kind, entries in session.storage().items()
        for key, value in entries
        if read_token(value) is not None or (token and len(token) >= 16 and token in value)
    ]
    if not held:
        return None
    names = ", ".join(f"{kind}Storage['{key}']" for kind, key in held[:4])
    return RawFinding(
        title="Session token is kept in the browser's storage",
        description=(
            "After sign-in the application keeps its session token in the page's storage "
            "(localStorage or sessionStorage). Every script that runs in the page can read "
            "it there, so one script injected anywhere in the application — or one "
            "third-party script that turns hostile — takes over the session. A cookie "
            "marked HttpOnly cannot be read by a script at all."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        cwe="CWE-922",
        owasp_category="A05:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        endpoint=where,
        param="token-storage",
        evidence=(
            f"After '{account.label}' signed in in the scan's browser, a token was in {names}."
        ),
        check="session_management.token_in_browser_storage",
    )


def _token_findings(
    account: Account, where: str, crypto: inventory.Notebook | None = None
) -> Iterator[RawFinding]:
    """What the tokens ``account``'s session holds say of themselves. The
    algorithm each names is written into ``crypto`` (the run's cryptographic
    inventory) where one is given: the ``alg`` and whose token it is, never
    the token or anything else of it."""
    session = account.session
    if session is None:
        return
    seen: set[str] = set()
    for value in (session.bearer_token(), *session.secret_values()):
        token = read_token(value)
        if token is None or value in seen:
            continue
        seen.add(value)
        header, claims, signature = token
        algorithm = str(header.get("alg") or "")
        if crypto is not None and algorithm:
            crypto.add(
                INVENTORY_STAGE,
                inventory.TOKEN_SIGNATURE,
                algorithm,
                at=where,
                seen=inventory.SESSION_TOKEN,
                # Whose token: the account's label, which a report puts in
                # a sentence of its own language.
                detail=account.label,
            )
        shown = f"token of '{account.label}': alg {algorithm or '(none)'}, claims " + ", ".join(
            sorted(str(k) for k in claims)[:12]
        )
        if algorithm.lower() == "none" or not signature:
            yield RawFinding(
                title="Session token is not signed",
                description=(
                    "The token the application hands out after sign-in names no signature "
                    "algorithm (alg: none) or carries no signature. Nothing ties its claims "
                    "to the server: whoever changes the user or the role in it has a token "
                    "the application issued in every respect it can check."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.MEDIUM,
                cwe="CWE-347",
                owasp_category="A02:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                endpoint=where,
                param="token",
                evidence=shown,
                check="session_management.token_not_signed",
            )
            continue
        secret = signed_with(value, algorithm)
        if secret is not None:
            named = f'the secret "{secret}"' if secret else "an empty secret"
            yield RawFinding(
                title="Session token is signed with a well-known secret",
                description=(
                    f"The token the application hands out after sign-in is signed "
                    f"({algorithm}) with {named} — one of a list of secrets that "
                    "samples and default configurations use. This was worked out from the "
                    "token alone, without sending anything. Whoever knows the secret signs "
                    "tokens the application accepts, for any user and any role."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                cwe="CWE-321",
                owasp_category="A02:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                endpoint=where,
                param="token",
                evidence=shown + f"\nsignature matches HMAC with {named}",
                check="session_management.token_well_known_secret",
            )
        lifetime = _lifetime(claims)
        if lifetime is not None and lifetime > LONG_LIVED_SECONDS:
            days = lifetime / 86400
            lasts = f"{days:.0f} days" if days >= 2 else f"{lifetime / 3600:.0f} hours"
            yield RawFinding(
                title="Session token is valid for a long time",
                description=(
                    f"The token the application hands out after sign-in says it is good for "
                    f"{lasts} (from its iat to its exp). A token that leaks — from a log, a "
                    "backup, a stolen device, a script injected into a page — is good for "
                    "that long, and unless the server keeps a list of the tokens it has "
                    "withdrawn, signing out does not end it. Short-lived tokens with a "
                    "refresh that can be withdrawn bound what a leak is worth."
                ),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                cwe="CWE-613",
                owasp_category="A07:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                endpoint=where,
                param="token-lifetime",
                evidence=shown + f"\nexp - iat = {int(lifetime)} seconds",
                check="session_management.token_long_lived",
            )
        if "exp" not in claims:
            yield RawFinding(
                title="Session token carries no expiry",
                description=(
                    "The token the application hands out after sign-in has no expiry claim "
                    "(exp). Unless the server keeps a list of the tokens it has withdrawn, a "
                    "token that leaks — from a log, a backup, a stolen device — is good for "
                    "as long as the signing key is, and signing out does not end it."
                ),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                cwe="CWE-613",
                owasp_category="A07:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                endpoint=where,
                param="token-expiry",
                evidence=shown,
                check="session_management.token_without_expiry",
            )


# ── what needs a sign-in of its own ──────────────────────────────────────────


def _default_sign_in(account: Account, where: str) -> RawFinding | None:
    """The account signs in with a default pair, by the login it was given."""
    spec = account.session.spec if account.session is not None else None
    if spec is None or not spec.username_field or not spec.password_field:
        return None
    name = str(spec.login_fields.get(spec.username_field) or "").strip()
    password = str(spec.login_fields.get(spec.password_field) or "")
    if not name or not password:
        return None
    listed = (name.lower(), password) in DEFAULT_CREDENTIALS
    if not listed and password.lower() != name.lower():
        return None
    how = (
        "one of the dozen default pairs that are tried first against any login"
        if listed
        else "its own user name as its password"
    )
    return RawFinding(
        title="Account signs in with a default password",
        description=(
            f"The account '{account.label}' this target was set up with signs in as "
            f"'{name[:80]}' with {how}. Nothing was sent to learn this: it is read off the "
            "login the scan was given. If the account exists like this where the application "
            "is used, whoever tries the obvious is signed in as it. The password is not "
            "shown here."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe="CWE-1392",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        endpoint=where,
        param=spec.username_field[:120],
        evidence=(
            f"the login of '{account.label}': user name '{name[:80]}', a password that is "
            + ("on the list of default sign-ins" if listed else "the user name itself")
        ),
        remediation=(
            "Change the password, and look for sign-ins as this account that were not its "
            "owner's. Make the application refuse the default at first sign-in, and passwords "
            "that are the user name or on a list of common ones."
        ),
        check="session_management.default_password",
    )


def _not_renewed(account: Account, fresh: AuthSession, where: str) -> RawFinding | None:
    """The spare session, just signed in: was anything issued by the login?"""
    before, now = fresh.pre_login_cookies, fresh.cookies()
    if not before or fresh.bearer_token():
        return None
    issued = sorted(name for name, value in now.items() if before.get(name) != value)
    kept = sorted(name for name, value in before.items() if now.get(name) == value)
    if issued or not kept:
        return None
    return RawFinding(
        title="Session is not renewed at sign-in",
        description=(
            "The cookies the login page handed a visitor before they signed in are the "
            "cookies of the signed-in session afterwards, unchanged, and the login issued "
            "nothing new. The session a visitor had before signing in is the session they "
            "have after: someone who can put a cookie into a victim's browser (a shared "
            "computer, a subdomain they control, a link the application takes a session "
            "from) holds the victim's session once the victim signs in."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM if fresh.verified else Confidence.LOW,
        cwe="CWE-384",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
        endpoint=where,
        param=kept[0],
        evidence=(
            f"signed in as '{account.label}': cookie(s) held before the login and unchanged "
            f"after it: {', '.join(kept[:6])}; cookies the login issued or changed: none; "
            "no token in the login's answer"
            + (
                ""
                if fresh.verified
                else "\nno logged-in check is configured for this account: that the login "
                "was accepted rests on its answer alone"
            )
        ),
        check="session_management.not_renewed_at_sign_in",
    )


def _after_logout(
    client: ScopedHttpClient,
    account: Account,
    fresh: AuthSession,
    logout_url: str,
) -> RawFinding | None:
    """Sign the spare session out by ``logout_url``, then send what it held
    before again."""
    check_url = fresh.spec.logged_in_url
    held = fresh.decorate(check_url, {})[1]
    if not held:
        return None
    if not _signed_in(fresh, _get(client, check_url, session=fresh), check_url):
        return None  # not signed in to begin with: nothing to end
    try:
        out = client.end_session(fresh, logout_url)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None
    again = _get(client, check_url, headers=held)
    if not _signed_in(fresh, again, check_url) or again is None:
        return None
    carried = sorted(k for k in held if k.lower() in ("cookie", "authorization")) or sorted(held)
    return RawFinding(
        title="Session is still accepted after logout",
        description=(
            "After signing out by the application's own logout link, the session that was "
            "signed out is still answered as signed in. Logging out removes the cookie from "
            "the browser and leaves the session standing on the server: whoever copied the "
            "cookie or the token — from a shared computer, a proxy log, a stolen device — "
            "goes on using the account after its owner has logged out."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH if fresh.spec.logged_in_contains else Confidence.MEDIUM,
        cwe="CWE-613",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        endpoint=_path(logout_url),
        param="",
        evidence=(
            f"signed in as '{account.label}' with a session of its own\n"
            f"GET {_path(logout_url)} with that session -> HTTP {out.status}\n"
            f"GET {_path(check_url)} with what the session held before the logout "
            f"({', '.join(carried)}) -> HTTP {again.status}, the signed-in page"
            + (" (its marker text is there)" if fresh.spec.logged_in_contains else "")
        ),
        check="session_management.accepted_after_logout",
    )


def _before_the_code(
    client: ScopedHttpClient, account: Account, base_url: str
) -> RawFinding | str | None:
    """For a login that asks for a one-time code on a step of its own: sign
    in up to that step, and ask for the signed-in page. A sentence when the
    test could not be made."""
    if account.session is None:
        return None
    spec = account.session.spec
    if not (spec.totp_secret and spec.totp_step == "next"):
        return None
    if not spec.logged_in_url:
        return (
            f"whether '{account.label}' is signed in before the one-time code was not "
            "asked: the account has no logged-in check"
        )
    half = AuthSession(spec, base_url)
    try:
        client.sign_in(half, without_code=True)
    except AuthError as e:
        return f"the sign-in up to the one-time code was refused ({str(e)[:120]})"
    resp = _get(client, spec.logged_in_url, session=half)
    if not _signed_in(half, resp, spec.logged_in_url) or resp is None:
        return None
    return RawFinding(
        title="Signed-in pages are served before the one-time code is given",
        description=(
            "The login asks for a one-time code after the password. With the password "
            "accepted and the code never sent, the application already answers as signed "
            "in. The second factor is a page the browser is sent to, not something the "
            "server waits for: whoever has the password skips it by asking for another "
            "address."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH if spec.logged_in_contains else Confidence.MEDIUM,
        cwe="CWE-304",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        endpoint=_path(spec.logged_in_url),
        param="",
        evidence=(
            f"signed in as '{account.label}' up to the step that asks for the one-time "
            "code; the code was not sent\n"
            f"GET {_path(spec.logged_in_url)} -> HTTP {resp.status}, the signed-in page"
            + (" (its marker text is there)" if spec.logged_in_contains else "")
        ),
        check="session_management.served_before_one_time_code",
    )


def _logout_address(session: AuthSession, base_url: str, found: list[str]) -> str:
    """Where the account signs out: the address its login settings give, else
    the first logout link a crawl of this run came across — the target's
    own, and one a GET follows."""
    configured = (session.spec.logout_url or "").strip()
    candidates = [configured] if configured else list(found)
    base = urlsplit(base_url)
    for url in candidates:
        parts = urlsplit(url)
        if (parts.scheme, parts.netloc) == (base.scheme, base.netloc):
            return url
    return ""


# The parts of the check, for a retest that asks about one finding
# (app/scanning/retest_accounts.py): what is read off a session with nothing
# sent (and the sign-in the browser traced), how a session is renewed at
# sign-in (and what a second session shows: concurrent sessions, the
# remember-me cookie), whether it ends at logout, and whether the one-time
# code is waited for.
READ, RENEWAL, LOGOUT, CODE = "read", "renewal", "logout", "code"
# …and whether a session that cannot be read is refused.
MALFORMED = "malformed"
PARTS = frozenset({READ, RENEWAL, LOGOUT, CODE, MALFORMED})
_PART_OF_TITLE = {
    "Session is not renewed at sign-in": RENEWAL,
    "Session is still accepted after logout": LOGOUT,
    "Signed-in pages are served before the one-time code is given": CODE,
    "Earlier session stays signed in after another sign-in, and no page says so": RENEWAL,
    "Remember-me cookie holds the account's password": RENEWAL,
    "Remember-me cookie holds the account's name in a readable form": RENEWAL,
    "Remember-me cookie is set without a flag the session cookie has": RENEWAL,
    # How identifiers are made needs two of them: the second sign-in gives one.
    "Session identifier counts upwards from one sign-in to the next": RENEWAL,
    "Session identifier differs in only a few characters between sign-ins": RENEWAL,
    "Session identifier holds the account's name": RENEWAL,
    "Session identifier holds the time it was made": RENEWAL,
    "Signed-in page is served for a malformed session": MALFORMED,
}


def part_of(title: str) -> str:
    """The part of the check a finding of that title comes from."""
    return _PART_OF_TITLE.get(title, READ)


def check(
    client: ScopedHttpClient,
    base_url: str,
    accounts: list[Account],
    *,
    logout_links: list[str] | None = None,
    gaps: list[str] | None = None,
    limits: list[str] | None = None,
    parts: frozenset[str] = PARTS,
    ran: set[str] | None = None,
    crypto: inventory.Notebook | None = None,
) -> Iterator[RawFinding]:
    """The session checks, for the accounts of one run (the scan's own among
    them). ``logout_links`` are logout links the run's crawl came across and
    left alone. What could not be tested is said, with why: in ``limits``
    where the target as it is set up gives nothing to test with (no account
    that signs in through a form, no logged-in check, no logout address) —
    that is how every run of it will be — and in ``gaps`` where this run was
    refused something it asked for. ``parts`` narrows the check to some of
    its parts (:data:`PARTS`): a retest of one finding asks about that one.
    ``ran`` is told the parts that run only where the target offers them:
    ``remember_me`` and ``sign_in_flow`` (app/methodology.py). ``crypto`` is
    the run's cryptographic inventory, told the algorithm each token names."""
    said = gaps if gaps is not None else []
    setup = limits if limits is not None else said
    signed = [(a, a.session) for a in accounts if a.session is not None]
    if not signed:
        return
    from app.oast import tokens
    from app.scanning import session_lifetime, signin_flow

    if READ in parts:
        # What the scan's browser asked while it signed in: read, nothing sent
        # — and, for a scan that holds both keys, the one endpoint of the
        # target's own asked again with another return address (signin_flow.py).
        asked_again = False
        for traced, signed_in in signed:
            if ran is not None and any(
                signin_flow.is_authorization(entry)
                for entry in getattr(signed_in, "sign_in_trace", None) or []
            ):
                ran.add("sign_in_flow")
            yield from signin_flow.read(traced, base_url)
            if not asked_again and getattr(signed_in, "authorization_requests", None):
                asked_again = True
                yield from signin_flow.ask_again(
                    client, base_url, traced, listener=tokens.public_url(), said=said
                )
    # The identifiers of the sessions this run holds, for what they show of
    # how they are made (session_lifetime.py): the accounts' own, the one
    # left idle since the run began, and the spare ones made below.
    held = [h for a, s in signed for h in session_lifetime.held_by(a.label, a.name, s)]
    own_spec = signed[0][1].spec
    made_at = _path(own_spec.login_url or own_spec.logged_in_url or base_url)
    for account, session in signed if READ in parts else ():
        spec = session.spec
        where = _path(spec.login_url or spec.logged_in_url or base_url)
        yield from _token_findings(account, where, crypto)
        in_storage = _kept_in_storage(account, where)
        if in_storage is not None:
            yield in_storage
        default = _default_sign_in(account, where)
        if default is not None:
            yield default
    # Per logged-in check: whether it tells a session from none.
    tells: dict[str, bool] = {}
    stopped = False
    if parts & {RENEWAL, LOGOUT}:
        stopped = yield from _renewed_and_ended(
            client, base_url, signed, logout_links, said, setup, parts, tells, held, ran
        )
    if parts & {READ, RENEWAL}:
        yield from session_lifetime.identifiers(held, made_at)
    # No account to sign in again with, or a second sign-in refused: the
    # one-time code is left alone too, as a run has always left it.
    if CODE in parts and not stopped:
        yield from _waits_for_the_code(client, base_url, signed, said, setup, tells)
    if MALFORMED in parts:
        from app.scanning import session_malformed

        yield from session_malformed.check(client, signed, tells, setup)


def _renewed_and_ended(
    client: ScopedHttpClient,
    base_url: str,
    signed: list[tuple[Account, AuthSession]],
    logout_links: list[str] | None,
    said: list[str],
    setup: list[str],
    parts: frozenset[str],
    tells: dict[str, bool],
    held: list[Any],
    ran: set[str] | None,
) -> Generator[RawFinding, None, bool]:
    """With a session of its own for one account: whether signing in renewed
    it, what the account's two sessions show (does the first still stand;
    what a remember-me box adds), and whether logging out ends it. Returns
    whether it stopped before signing in again (no account to sign in with,
    or the sign-in refused). The sessions it opens join ``held``."""
    from app.scanning import session_lifetime

    account_or_none = _spare([a for a, _session in signed])
    if account_or_none is None or account_or_none.session is None:
        by_person = any(
            session.spec.signs_in and getattr(session.spec, "code_from_person", False)
            for _account, session in signed
        )
        setup.append(
            "sign-in and logout were not tested: the sign-in needs a code a person types, "
            "and a second session is not opened for a check"
            if by_person
            else "sign-in and logout were not tested: no account of this target signs in "
            "through a form (a pasted cookie, header or key cannot be signed in again)"
        )
        return True
    account = account_or_none
    idle = session_lifetime.idle_session(client)
    held += session_lifetime.held_by(f"{account.label} (left idle)", account.name, idle)
    spec = account_or_none.session.spec
    fresh = AuthSession(spec, base_url)
    try:
        client.sign_in(fresh)
    except AuthError as e:
        said.append(
            f"a second sign-in as '{account.label}' was refused ({str(e)[:120]}): how the "
            "session is renewed and ended was not tested"
        )
        return True
    held += session_lifetime.held_by(f"{account.label} (a second sign-in)", account.name, fresh)
    finding = _not_renewed(account, fresh, _path(spec.login_url or base_url))
    if finding is not None and RENEWAL in parts:
        yield finding
    if RENEWAL in parts:
        # The account now has two sessions: does the first still stand, and
        # does anything say so (session_lifetime.py)?
        finding = session_lifetime.concurrent(client, account, fresh, tells)
        if finding is not None:
            yield finding
    if LOGOUT in parts:
        logout_url = _logout_address(fresh, base_url, logout_links or [])
        if not spec.logged_in_url:
            setup.append(
                f"whether a session of '{account.label}' ends at logout was not tested: the "
                "account has no logged-in check, so nothing tells a signed-in page from a "
                "public one"
            )
        elif not logout_url:
            setup.append(
                "whether a session ends at logout was not tested: no logout address is "
                "known (set one in the account's login settings, or let a crawl find the "
                "link)"
            )
        elif not _check_tells(client, fresh, tells):
            setup.append(_PUBLIC_CHECK.format(label=account.label))
        else:
            finding = _after_logout(client, account, fresh, logout_url)
            if finding is not None:
                yield finding
    if RENEWAL in parts:
        # A sign-in with "remember me" ticked, where the form has such a box.
        yield from session_lifetime.remember_me(
            client, base_url, account, fresh, said=said, ran=ran
        )
    return False


def _waits_for_the_code(
    client: ScopedHttpClient,
    base_url: str,
    signed: list[tuple[Account, AuthSession]],
    said: list[str],
    setup: list[str],
    tells: dict[str, bool],
) -> Iterator[RawFinding]:
    """For each account whose login asks for a one-time code on a step of its
    own: whether it is signed in before the code is given."""
    for candidate, session in signed:
        steps = session.spec
        if (
            steps.totp_secret
            and steps.totp_step == "next"
            and steps.logged_in_url
            and not _check_tells(client, session, tells)
        ):
            setup.append(_PUBLIC_CHECK.format(label=candidate.label))
            continue
        if steps.totp_secret and steps.totp_step == "next" and not steps.logged_in_url:
            setup.append(
                f"whether '{candidate.label}' is signed in before the one-time code was not "
                "asked: the account has no logged-in check"
            )
            continue
        outcome = _before_the_code(client, candidate, base_url)
        if isinstance(outcome, str):
            said.append(outcome)
        elif outcome is not None:
            yield outcome
