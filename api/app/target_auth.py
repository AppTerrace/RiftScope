"""Glue between a stored :class:`~app.models.Target` and the scan-time auth
engine (:mod:`app.scanning.auth`): translate the API payload into the
non-secret config + encrypted secret that live on the target, and build a
ready-to-use :class:`~app.scanning.auth.AuthSpec` back out of them.
"""

from __future__ import annotations

from typing import Any, Protocol
from urllib.parse import urlsplit

from app.crypto import SecretDecryptError, decrypt_json
from app.enums import TargetAuthKind
from app.scanning import client_cert, login_steps, signing
from app.scanning.auth import AuthSpec, build_auth_spec, sign_in_hosts
from app.schemas import TargetAuthIn, TargetAuthOut

# The rank of a target's own account when its settings give none.
PRIMARY_RANK = 100


class Holder(Protocol):
    """What keeps a login: a target, for the account its scans run as, or one
    of its further accounts (app/target_identities.py). The same three
    columns either way."""

    auth_kind: Any
    auth_config: Any
    auth_secret_enc: Any
    auth_updated_at: Any


# The single secret field each kind stores, keyed by kind.
_SECRET_FIELD: dict[TargetAuthKind, str] = {
    TargetAuthKind.HEADER: "header_value",
    TargetAuthKind.COOKIE: "cookie",
    TargetAuthKind.API_KEY: "key",
    TargetAuthKind.FORM: "password",
    TargetAuthKind.BROWSER: "password",
    TargetAuthKind.DIGEST: "password",
    # (Kind "certificate" has none: its certificate and key are kept as any
    # login's are, below.)
}
# What a login keeps of a client certificate, among its secrets.
_CERTIFICATE_SECRETS = ("client_certificate", "client_key", "client_key_passphrase")


def _config_for(body: TargetAuthIn) -> dict:
    """The non-secret configuration to persist for a given input (no secrets)."""
    kind = body.kind
    config: dict = {}
    if body.logout_markers:
        config["logout_markers"] = body.logout_markers
    if (body.logout_url or "").strip():
        config["logout_url"] = (body.logout_url or "").strip()
    # The logged-in check is asked of every kind of credential, not only of a
    # form login: a pasted cookie expires, a key is revoked.
    if (body.logged_in_url or "").strip():
        config["logged_in_url"] = (body.logged_in_url or "").strip()
        config["logged_in_contains"] = body.logged_in_contains
    if body.logged_out_statuses:
        config["logged_out_statuses"] = body.logged_out_statuses
    if kind == TargetAuthKind.HEADER:
        config["header_name"] = (body.header_name or "Authorization").strip()
    elif kind == TargetAuthKind.API_KEY:
        config["name"] = (body.name or "").strip()
        config["location"] = body.location
    elif kind == TargetAuthKind.DIGEST:
        config["username"] = body.username
    elif kind == TargetAuthKind.BROWSER:
        config.update(
            {
                "login_url": (body.login_url or "").strip(),
                "username": body.username,
                "sign_in_hosts": list(sign_in_hosts(body.sign_in_hosts)),
            }
        )
        if body.totp_field.strip() or body.code_source == "person":
            # A browser finds the field itself: this only says a code is asked.
            config.update({"totp_field": "code", "totp_digits": body.totp_digits})
        if body.code_source == "person":
            config["code_source"] = "person"
    elif kind == TargetAuthKind.FORM:
        config.update(
            {
                "login_url": (body.login_url or "").strip(),
                "login_method": body.login_method,
                "login_format": body.login_format,
                "username_field": body.username_field,
                "password_field": body.password_field,
                "username": body.username,
                "logged_in_url": (body.logged_in_url or "").strip(),
                "logged_in_contains": body.logged_in_contains,
                "prefetch_login": body.prefetch_login,
                "extra_fields": body.extra_fields,
            }
        )
        if body.two_page_login:
            config["two_page_login"] = True
            if (body.password_url or "").strip():
                config["password_url"] = (body.password_url or "").strip()
        if body.totp_field.strip():
            config.update(
                {
                    "totp_field": body.totp_field.strip(),
                    "totp_step": body.totp_step,
                    "totp_url": (body.totp_url or "").strip(),
                    "totp_digits": body.totp_digits,
                }
            )
            if body.code_source == "person":
                config["code_source"] = "person"
        elif body.code_source == "person":
            raise ValueError("name the field the code a person types goes in")
    if (body.refresh_url or "").strip():
        config.update(
            {
                "refresh_url": (body.refresh_url or "").strip(),
                "refresh_format": body.refresh_format,
                "refresh_field": body.refresh_field.strip() or "refresh_token",
                "refresh_fields": body.refresh_fields,
            }
        )
        if kind != TargetAuthKind.BROWSER and body.sign_in_hosts:
            # A refresh address at an identity provider: named as a browser
            # login's sign-in hosts are.
            config["sign_in_hosts"] = list(sign_in_hosts(body.sign_in_hosts))
    return config


def to_storage(body: TargetAuthIn, target: Holder) -> tuple[TargetAuthKind, dict, dict]:
    """Translate an input into ``(kind, config, secret)`` for persistence.

    If ``body.secret`` is omitted on an edit that keeps the same kind, the stored
    secret is reused (so non-secret fields can be changed without re-entering a
    password). Validates the result by assembling an :class:`AuthSpec`, raising
    ``ValueError`` on any missing/invalid field.
    """
    kind = body.kind
    if kind == TargetAuthKind.NONE:
        return kind, {}, {}

    config = _config_for(body)
    # A target's own rank is kept with its settings (a further account has a
    # column for it): what was stored stands when an edit does not say.
    rank = body.rank if body.rank is not None else (target.auth_config or {}).get("rank")
    if isinstance(rank, int):
        config["rank"] = rank
    field = _SECRET_FIELD.get(kind, "")
    stored = _stored_secret(target)
    existing = stored if kind == target.auth_kind else {}
    secret: dict = {}
    if not field:
        pass  # a certificate alone: taken below
    elif body.secret is not None:
        secret = {field: body.secret}
    elif field in existing:
        secret = {field: existing[field]}
    else:
        raise ValueError("a secret value is required")
    _carried(body, config, secret, stored, existing)
    if config.get("totp_field") and config.get("code_source") != "person":
        # The second factor's shared secret: a second secret, kept beside the
        # first and, like it, kept as it is when an edit does not send it.
        if body.totp_secret is not None:
            secret["totp_secret"] = body.totp_secret
        elif "totp_secret" in existing:
            secret["totp_secret"] = existing["totp_secret"]
        else:
            raise ValueError("a one-time-code secret is required")

    if kind == TargetAuthKind.BROWSER:
        if body.recorded_login is None:
            # Not sent: what was recorded for this login stands.
            steps = login_steps.stored(target.auth_config) if kind == target.auth_kind else []
        elif not body.recorded_login.strip():
            steps = []
        else:
            host = (urlsplit(config["login_url"]).hostname or "").lower()
            steps = login_steps.from_recording(  # a refusal is a ValueError
                body.recorded_login,
                frozenset({host, *config["sign_in_hosts"]}) - {""},
                username=body.username,
                password=secret[field],
            )
        if steps:
            config["steps"] = steps

    # Validate by building the spec the scanner will actually use.
    build_auth_spec(kind=kind, config=config, secret=secret)
    return kind, config, secret


def _carried(body: TargetAuthIn, config: dict, secret: dict, stored: dict, existing: dict) -> None:
    """What a login may carry beside its kind — a client certificate, a
    signing rule, a refresh token — into ``config`` (what may be shown) and
    ``secret`` (what is encrypted). A secret an edit does not send again is
    the stored one: the certificate's and the signing rule's whatever the
    login's kind was before, the refresh token's only while the kind stays
    (it was issued with those credentials)."""
    given = body.client_certificate
    if given is not None:
        if (given.certificate or "").strip() or (given.key or "").strip():
            secret["client_certificate"] = (given.certificate or "").strip()
            secret["client_key"] = (given.key or "").strip()
            secret["client_key_passphrase"] = given.passphrase or ""
        elif stored.get("client_certificate"):
            secret.update({k: stored.get(k, "") for k in _CERTIFICATE_SECRETS})
            if given.passphrase is not None:
                secret["client_key_passphrase"] = given.passphrase
        else:
            raise ValueError("a client certificate and its key are required")
        try:
            config["client_certificate"] = client_cert.describe(secret["client_certificate"])
        except Exception as e:  # not a certificate at all: build_auth_spec says how
            if not secret["client_certificate"]:
                raise ValueError(
                    "a client certificate is a certificate and its private key, both"
                ) from e
            raise ValueError(
                "the client certificate is not PEM: it begins with -----BEGIN CERTIFICATE-----"
            ) from e
    if body.signing is not None:
        key = body.signing.secret
        if key is None:
            key = stored.get("signing_secret")
        if not key:
            raise ValueError("a signing secret is required")
        secret["signing_secret"] = key
        # Stored as the rule reads it: checked, and with nothing in it that
        # the menu does not have.
        config["signing"] = signing.rule_from(
            body.signing.model_dump(exclude={"secret"}), key
        ).config()
    if config.get("refresh_url"):
        token = body.refresh_token
        if token is None:
            token = existing.get("refresh_token")
        if token and token.strip():
            secret["refresh_token"] = token.strip()
        # Whether one is kept, for whoever looks at the settings.
        config["refresh_token_set"] = bool(secret.get("refresh_token"))


def _stored_secret(target: Holder) -> dict:
    try:
        return decrypt_json(target.auth_secret_enc)
    except SecretDecryptError:
        return {}


def spec_from_target(target: Holder) -> AuthSpec:
    """Build the scan-time auth spec from a target's stored config + secret."""
    return build_auth_spec(
        kind=target.auth_kind,
        config=target.auth_config or {},
        secret=_stored_secret(target),
    )


def rank_of(target: Holder) -> int:
    """The rank a login's own settings give it."""
    rank = (target.auth_config or {}).get("rank")
    return rank if isinstance(rank, int) and 0 <= rank <= 1000 else PRIMARY_RANK


def auth_out(target: Holder) -> TargetAuthOut:
    """A target's auth config for the API, with every secret value withheld."""
    return TargetAuthOut(
        kind=target.auth_kind,
        config=target.auth_config or {},
        secret_set=target.auth_secret_enc is not None,
        updated_at=target.auth_updated_at,
        rank=rank_of(target),
    )
