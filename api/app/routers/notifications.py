"""Notification channels and the delivery log (admin only).

Channels are global configuration, so managing them needs ``system:manage``.
A webhook's signing secret is write-only: it is encrypted at rest and the API
only ever says whether one is set. Audit entries name the channel and the
webhook's host, never the full URL (chat webhook URLs embed a token) or the
secret.

A webhook channel has a format (app/notify_layout.py): plain, Slack or Teams.
A Slack or Teams channel is not signed, since the service checks no signature
of ours: the API refuses a signing secret on one, and a change of format
that would leave one behind, so that no channel reads "signed" where
nothing checks.
"""

import re
import uuid
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

from app import audit, crypto, notify, notify_layout, outbound
from app.config import get_settings
from app.deps import DbSession, client_ip, require
from app.entitlements import Feature, require_feature
from app.models import NotificationChannel, NotificationDelivery, User
from app.rbac import Permission

router = APIRouter(prefix="/notifications", tags=["notifications"])

Admin = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]

_EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")
MAX_RECIPIENTS = 20


def _clean_name(v: str) -> str:
    v = " ".join(v.split())
    if not v:
        raise ValueError("Name is required")
    return v


def _clean_events(v: list[str]) -> list[str]:
    unknown = sorted(set(v) - set(notify.EVENTS))
    if unknown:
        raise ValueError(f"Unknown event(s): {', '.join(unknown)}")
    return [e for e in notify.EVENTS if e in v]  # stable order, no duplicates


def _clean_recipients(v: list[str]) -> list[str]:
    out: list[str] = []
    for raw in v:
        address = raw.strip()
        if not address:
            continue
        if len(address) > 320 or not _EMAIL_RE.match(address):
            raise ValueError(f"Not an email address: {address[:80]}")
        if address.lower() not in (a.lower() for a in out):
            out.append(address)
    return out


Format = Literal["plain", "slack", "teams"]


class ChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: Literal["webhook", "email"]
    # How a webhook's body is laid out; an email channel has the one.
    format: Format = "plain"
    url: str = Field(default="", max_length=2048)
    recipients: list[str] = Field(default_factory=list, max_length=MAX_RECIPIENTS)
    # Write-only. Create: optional. Update: omit (or null) to keep the stored
    # secret, send "" to remove it.
    secret: str | None = Field(default=None, max_length=200)
    events: list[str] = Field(min_length=1, max_length=20)
    enabled: bool = True

    _v_name = field_validator("name")(_clean_name)
    _v_events = field_validator("events")(_clean_events)
    _v_recipients = field_validator("recipients")(_clean_recipients)


class ChannelPatch(BaseModel):
    """Partial update; only the fields sent change."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    format: Format | None = None
    url: str | None = Field(default=None, max_length=2048)
    recipients: list[str] | None = Field(default=None, max_length=MAX_RECIPIENTS)
    secret: str | None = Field(default=None, max_length=200)
    events: list[str] | None = Field(default=None, min_length=1, max_length=20)
    enabled: bool | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        return None if v is None else _clean_name(v)

    @field_validator("events")
    @classmethod
    def _events(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_events(v)

    @field_validator("recipients")
    @classmethod
    def _recipients(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_recipients(v)


class ChannelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    kind: str
    format: str = "plain"
    url: str
    recipients: list[str]
    has_secret: bool
    events: list[str]
    enabled: bool
    # False for an email channel while no SMTP relay is configured.
    configured: bool = True
    created_at: datetime
    updated_at: datetime


class DeliveryOut(BaseModel):
    id: uuid.UUID
    channel_id: uuid.UUID
    channel_name: str
    channel_kind: str
    event: str
    status: str
    attempts: int
    max_attempts: int
    response_status: int | None
    last_error: str
    created_at: datetime
    last_attempt_at: datetime | None
    next_attempt_at: datetime | None
    delivered_at: datetime | None


class NotificationMetaOut(BaseModel):
    events: list[dict[str, str]]
    # The formats a webhook channel can have, plain first.
    formats: list[dict[str, str]] = Field(default_factory=list)
    smtp_configured: bool
    smtp_from: str
    allow_http: bool
    allow_private: bool
    max_attempts: int


def _channel_out(channel: NotificationChannel) -> ChannelOut:
    out = ChannelOut.model_validate(channel)
    out.configured = channel.kind != "email" or get_settings().smtp_configured
    return out


def _delivery_out(d: NotificationDelivery) -> DeliveryOut:
    return DeliveryOut(
        id=d.id,
        channel_id=d.channel_id,
        channel_name=d.channel.name,
        channel_kind=d.channel.kind,
        event=d.event,
        status=d.status,
        attempts=d.attempts,
        max_attempts=notify.MAX_ATTEMPTS,
        response_status=d.response_status,
        last_error=d.last_error,
        created_at=d.created_at,
        last_attempt_at=d.last_attempt_at,
        next_attempt_at=d.next_attempt_at if d.status == "pending" else None,
        delivered_at=d.delivered_at,
    )


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _check_destination(kind: str, url: str, recipients: list[str]) -> None:
    """A channel must have somewhere to send to, and a webhook URL must pass the
    SSRF guard now — not only when the first notification fails."""
    if kind == "webhook":
        if not url.strip():
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "A webhook channel needs a URL"
            )
        try:
            outbound.vet_url(url.strip())
        except outbound.OutboundBlocked as e:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, f"Webhook URL refused: {e}"
            ) from e
    elif not recipients:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "An email channel needs at least one recipient"
        )


def _check_format(kind: str, format: str, signed: bool) -> None:
    """A format is a webhook's, and a chat format is not signed: Slack and
    Teams check no signature of ours, and a secret kept on such a channel
    would say "signed" of requests nothing verifies."""
    if kind != "webhook":
        if format != notify_layout.PLAIN:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "Only a webhook channel has a format"
            )
        return
    if format in notify_layout.CHAT_FORMATS and signed:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"A {notify_layout.FORMAT_LABELS[format]} channel is not signed: the service checks "
            "no signature. Remove the signing secret, or keep the plain format",
        )


def _audit(
    db: DbSession, actor: User, request: Request, action: str, channel: NotificationChannel, **more
) -> None:
    details = {
        "name": channel.name,
        "kind": channel.kind,
        "events": list(channel.events or []),
        "enabled": channel.enabled,
        **more,
    }
    if channel.kind == "webhook":
        details["host"] = _host(channel.url)
        details["signed"] = channel.has_secret
        details["format"] = channel.format
    else:
        details["recipients"] = len(channel.recipients or [])
    audit.record(
        db,
        actor=actor,
        action=action,
        entity_type="notification_channel",
        entity_id=channel.id,
        ip=client_ip(request),
        details=details,
    )


def _get(db: DbSession, channel_id: uuid.UUID) -> NotificationChannel:
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Notification channel not found")
    return channel


@router.get("/meta", response_model=NotificationMetaOut)
def notification_meta(_: Admin) -> NotificationMetaOut:
    """What a channel can subscribe to, and whether email can be sent at all."""
    s = get_settings()
    return NotificationMetaOut(
        events=[{"id": k, "label": v} for k, v in notify.EVENTS.items()],
        formats=[{"id": k, "label": notify_layout.FORMAT_LABELS[k]} for k in notify_layout.FORMATS],
        smtp_configured=s.smtp_configured,
        smtp_from=s.smtp_from if s.smtp_configured else "",
        allow_http=s.notify_allow_http,
        allow_private=s.notify_allow_private,
        max_attempts=notify.MAX_ATTEMPTS,
    )


@router.get("/channels", response_model=list[ChannelOut])
def list_channels(_: Admin, db: DbSession) -> list[ChannelOut]:
    rows = db.scalars(select(NotificationChannel).order_by(NotificationChannel.created_at))
    return [_channel_out(c) for c in rows]


@router.post(
    "/channels",
    response_model=ChannelOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.NOTIFICATIONS)],
)
def create_channel(body: ChannelIn, actor: Admin, db: DbSession, request: Request) -> ChannelOut:
    url = body.url.strip() if body.kind == "webhook" else ""
    recipients = body.recipients if body.kind == "email" else []
    _check_destination(body.kind, url, recipients)
    secret = (body.secret or "").strip() if body.kind == "webhook" else ""
    _check_format(body.kind, body.format, bool(secret))
    channel = NotificationChannel(
        name=body.name,
        kind=body.kind,
        format=body.format,
        url=url,
        recipients=recipients,
        secret_enc=crypto.encrypt_json({"secret": secret}) if secret else None,
        has_secret=bool(secret),
        events=body.events,
        enabled=body.enabled,
        created_by=actor.id,
    )
    db.add(channel)
    db.flush()
    _audit(db, actor, request, "notification_channel.create", channel)
    db.commit()
    return _channel_out(channel)


@router.patch(
    "/channels/{channel_id}",
    response_model=ChannelOut,
    dependencies=[require_feature(Feature.NOTIFICATIONS)],
)
def update_channel(
    channel_id: uuid.UUID, body: ChannelPatch, actor: Admin, db: DbSession, request: Request
) -> ChannelOut:
    channel = _get(db, channel_id)
    fields = body.model_dump(exclude_unset=True)
    changed: list[str] = []
    if fields.get("name") is not None:
        channel.name = fields["name"]
        changed.append("name")
    if fields.get("events") is not None:
        channel.events = fields["events"]
        changed.append("events")
    if fields.get("enabled") is not None:
        channel.enabled = fields["enabled"]
        changed.append("enabled")
    if channel.kind == "webhook":
        if fields.get("url") is not None and fields["url"].strip() != channel.url:
            _check_destination("webhook", fields["url"], [])
            channel.url = fields["url"].strip()
            changed.append("url")
        if fields.get("secret") is not None:
            secret = fields["secret"].strip()
            channel.secret_enc = crypto.encrypt_json({"secret": secret}) if secret else None
            channel.has_secret = bool(secret)
            changed.append("secret")
        if fields.get("format") is not None and fields["format"] != channel.format:
            channel.format = fields["format"]
            changed.append("format")
        # Judged as the channel would stand after this change: a secret set
        # here on a Slack channel, or a format chosen over a secret kept.
        _check_format("webhook", channel.format, channel.has_secret)
    else:
        if fields.get("format") is not None:
            _check_format(channel.kind, fields["format"], False)
        if fields.get("recipients") is not None:
            recipients = fields["recipients"]
            _check_destination("email", "", recipients)
            channel.recipients = recipients
            changed.append("recipients")
    if changed:
        db.flush()
        _audit(db, actor, request, "notification_channel.update", channel, changed=changed)
        db.commit()
    return _channel_out(channel)


@router.delete("/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_channel(channel_id: uuid.UUID, actor: Admin, db: DbSession, request: Request) -> None:
    channel = _get(db, channel_id)
    _audit(db, actor, request, "notification_channel.delete", channel)
    db.delete(channel)  # its delivery log goes with it (ON DELETE CASCADE)
    db.commit()


@router.post(
    "/channels/{channel_id}/test",
    response_model=DeliveryOut,
    dependencies=[require_feature(Feature.NOTIFICATIONS)],
)
def test_channel(
    channel_id: uuid.UUID, actor: Admin, db: DbSession, request: Request
) -> DeliveryOut:
    """Send a test message now and report how it went (one attempt, no retries).
    Works on a disabled channel too, so it can be tried before it is switched on."""
    channel = _get(db, channel_id)
    delivery = notify.deliver_now(db, channel, actor.name or actor.email)
    _audit(
        db,
        actor,
        request,
        "notification_channel.test",
        channel,
        result=delivery.status,
    )
    db.commit()
    return _delivery_out(delivery)


@router.get("/deliveries", response_model=list[DeliveryOut])
def list_deliveries(
    _: Admin,
    db: DbSession,
    channel_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[DeliveryOut]:
    """The most recent deliveries, newest first: status, attempts and the last error."""
    stmt = select(NotificationDelivery).order_by(NotificationDelivery.created_at.desc())
    if channel_id is not None:
        stmt = stmt.where(NotificationDelivery.channel_id == channel_id)
    return [_delivery_out(d) for d in db.scalars(stmt.limit(limit))]
