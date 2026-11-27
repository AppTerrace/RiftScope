"""Provider/mode selection, with the air-gap guard.

``current_mode`` resolves the effective AI mode from settings, honouring the master
switch and refusing a hosted model on an air-gapped host. ``model_provider`` builds the
backend for the model-backed modes; HEURISTIC and DISABLED have no provider (the agent
proposes deterministically / the layer is off).
"""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from urllib.parse import urlsplit

from app.ai.providers.anthropic import AnthropicProvider
from app.ai.providers.base import (
    MODEL_MODES,
    AiConfigError,
    AiDisabled,
    AiError,
    AiMode,
    Generation,
    InvalidModelOutput,
    ModelRefused,
    ModelTimeout,
    ModelTruncated,
    Provider,
    ProviderError,
    ProviderInfo,
)
from app.ai.providers.self_hosted import SelfHostedProvider

__all__ = [
    "AiConfigError",
    "AiDisabled",
    "AiError",
    "AiMode",
    "Generation",
    "InvalidModelOutput",
    "MODEL_MODES",
    "ModelRefused",
    "ModelTimeout",
    "ModelTruncated",
    "Provider",
    "ProviderError",
    "ProviderInfo",
    "current_mode",
    "model_provider",
]


def _raw_mode(settings) -> AiMode:
    try:
        return AiMode(settings.ai_mode)
    except ValueError as e:
        raise AiConfigError(f"unknown AI mode {settings.ai_mode!r}") from e


def current_mode(settings) -> AiMode:
    """The effective mode. Raises AiConfigError if the config is invalid for this host."""
    if not settings.ai_enabled:
        return AiMode.DISABLED
    mode = _raw_mode(settings)
    if mode == AiMode.ANTHROPIC and settings.air_gapped:
        raise AiConfigError(
            "the hosted (anthropic) model requires outbound internet and is not "
            "allowed on an air-gapped deployment — use a self-hosted model or the "
            "built-in proposer"
        )
    if mode == AiMode.ANTHROPIC and not (
        settings.ai_api_key or os.environ.get("ANTHROPIC_API_KEY")
    ):
        # Without one the SDK only fails when the first proposal is asked for,
        # and not as an error of its own that a caller would report.
        raise AiConfigError("the hosted (anthropic) model requires RS_AI_API_KEY to be set")
    if mode == AiMode.SELF_HOSTED and not settings.ai_base_url:
        raise AiConfigError("self-hosted AI requires RS_AI_BASE_URL to be set")
    if mode == AiMode.SELF_HOSTED and settings.air_gapped:
        outside = public_address_of(settings.ai_base_url)
        if outside:
            raise AiConfigError(
                "this installation is air-gapped, and the self-hosted model's address "
                f"(RS_AI_BASE_URL) is outside the network: {outside} — use a model on a "
                "private address, or the built-in proposer"
            )
    return mode


# host -> (when the answer goes stale, what was found): the mode is asked for
# with every proposal and every status, and a name is not looked up each time.
_ADDRESS_TTL = 60.0
_ADDRESSES: dict[str, tuple[float, str]] = {}


def public_address_of(base_url: str, resolve=socket.getaddrinfo) -> str:
    """Why the host of ``base_url`` is not inside the network ("" = it is):
    one of the addresses it resolves to is a public one. A name that does not
    resolve is not called public — the call to it then fails as it would
    anyway, and says so."""
    from app.scanning.policy import ip_category

    host = (urlsplit(base_url).hostname or "").strip("[]")
    if not host:
        return ""
    cached = _ADDRESSES.get(host)
    if cached is not None and cached[0] > time.monotonic():
        return cached[1]
    try:
        ipaddress.ip_address(host)
        found = [host]
    except ValueError:
        try:
            found = sorted({str(info[4][0]) for info in resolve(host, None)})
        except OSError:
            found = []
    public = [ip for ip in found if ip_category(ip) is None]
    why = f"{host} resolves to the public address {public[0]}" if public else ""
    _ADDRESSES[host] = (time.monotonic() + _ADDRESS_TTL, why)
    return why


def model_provider(settings) -> Provider:
    """Build the model backend for a model-backed mode."""
    mode = current_mode(settings)
    if mode == AiMode.SELF_HOSTED:
        return SelfHostedProvider(settings.ai_base_url, settings.ai_model, settings.ai_api_key)
    if mode == AiMode.ANTHROPIC:
        return AnthropicProvider(
            settings.ai_api_key,
            settings.ai_model,
            fallback=bool(getattr(settings, "ai_provider_fallback", False)),
        )
    raise AiConfigError(f"mode {mode} has no model provider")
