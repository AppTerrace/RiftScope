"""Glue between a stored :class:`~app.models.Target` and the scan-time auth
engine (:mod:`app.scanning.auth`): translate the API payload into the
non-secret config + encrypted secret that live on the target, and build a
ready-to-use :class:`~app.scanning.auth.AuthSpec` back out of them.
"""

from __future__ import annotations

from app.crypto import SecretDecryptError, decrypt_json
from app.enums import TargetAuthKind
from app.models import Target
from app.scanning.auth import AuthSpec, build_auth_spec
from app.schemas import TargetAuthIn, TargetAuthOut

# The single secret field each kind stores, keyed by kind.
_SECRET_FIELD: dict[TargetAuthKind, str] = {
    TargetAuthKind.HEADER: "header_value",
    TargetAuthKind.COOKIE: "cookie",
    TargetAuthKind.API_KEY: "key",
    TargetAuthKind.FORM: "password",
}


def _config_for(body: TargetAuthIn) -> dict:
    """The non-secret configuration to persist for a given input (no secrets)."""
    kind = body.kind
    config: dict = {}
    if body.logout_markers:
        config["logout_markers"] = body.logout_markers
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
    return config


def to_storage(body: TargetAuthIn, target: Target) -> tuple[TargetAuthKind, dict, dict]:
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
    field = _SECRET_FIELD[kind]
    existing = _stored_secret(target) if kind == target.auth_kind else {}
    if body.secret is not None:
        secret = {field: body.secret}
    elif field in existing:
        secret = {field: existing[field]}
    else:
        raise ValueError("a secret value is required")
    if config.get("totp_field"):
        # The second factor's shared secret: a second secret, kept beside the
        # first and, like it, kept as it is when an edit does not send it.
        if body.totp_secret is not None:
            secret["totp_secret"] = body.totp_secret
        elif "totp_secret" in existing:
            secret["totp_secret"] = existing["totp_secret"]
        else:
            raise ValueError("a one-time-code secret is required")

    # Validate by building the spec the scanner will actually use.
    build_auth_spec(kind=kind, config=config, secret=secret)
    return kind, config, secret


def _stored_secret(target: Target) -> dict:
    try:
        return decrypt_json(target.auth_secret_enc)
    except SecretDecryptError:
        return {}


def spec_from_target(target: Target) -> AuthSpec:
    """Build the scan-time auth spec from a target's stored config + secret."""
    return build_auth_spec(
        kind=target.auth_kind,
        config=target.auth_config or {},
        secret=_stored_secret(target),
    )


def auth_out(target: Target) -> TargetAuthOut:
    """A target's auth config for the API, with every secret value withheld."""
    return TargetAuthOut(
        kind=target.auth_kind,
        config=target.auth_config or {},
        secret_set=target.auth_secret_enc is not None,
        updated_at=target.auth_updated_at,
    )
