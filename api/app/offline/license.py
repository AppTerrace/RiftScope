"""Signed license files.

A license is a small payload — org, target cap, enabled modules, issue/expiry
dates — signed with the vendor's Ed25519 key. It is verified fully offline. An
expired license keeps working for a 14-day grace period (so a key rotation or a
clock skew doesn't halt an air-gapped assessment) before mutating actions lock.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from datetime import date, timedelta
from enum import StrEnum

from app.offline import signing

GRACE_DAYS = 14
# A license is a few hundred bytes; anything much larger is not one.
MAX_LICENSE_BYTES = 64 * 1024


@dataclass
class License:
    license_id: str
    org: str
    target_cap: int  # 0 = unlimited
    modules: list[str]  # empty = all modules enabled
    issued_at: str  # ISO date
    expires_at: str  # ISO date
    grace_days: int = GRACE_DAYS

    def payload(self) -> dict:
        return {
            "license_id": self.license_id,
            "org": self.org,
            "target_cap": self.target_cap,
            "modules": sorted(self.modules),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "grace_days": self.grace_days,
        }


class LicenseState(StrEnum):
    VALID = "valid"
    GRACE = "grace"  # expired, but inside the grace window
    EXPIRED = "expired"
    INVALID = "invalid"  # bad signature / malformed


@dataclass
class LicenseStatus:
    state: LicenseState
    license: License | None
    days_to_expiry: int | None
    grace_days_left: int | None
    message: str

    @property
    def allows_mutations(self) -> bool:
        return self.state in (LicenseState.VALID, LicenseState.GRACE)


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def issue(lic: License, signer: signing.Signer) -> bytes:
    """Vendor-side: produce a signed .riftlicense file."""
    payload = _canon(lic.payload())
    signature = signer.sign(payload)
    wrapper = {
        "payload": payload.decode("utf-8"),
        "signature": base64.b64encode(signature).decode("ascii"),
        "key_id": signer.key_id(),
    }
    return json.dumps(wrapper, indent=2).encode("utf-8")


def _invalid(message: str) -> LicenseStatus:
    return LicenseStatus(LicenseState.INVALID, None, None, None, message)


def _text(value: object, max_len: int) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len or "\x00" in value:
        raise ValueError("bad text field")
    return value


def _whole(value: object, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise ValueError("bad integer field")
    return value


def _parse_payload(payload_str: str) -> License:
    """Build a License from a signed payload, or raise ValueError. Fields are
    held to the types and sizes the license_records table stores."""
    p = json.loads(payload_str)
    if not isinstance(p, dict):
        raise ValueError("payload is not an object")
    modules = p.get("modules", [])
    if not isinstance(modules, list):
        raise ValueError("modules is not a list")
    lic = License(
        license_id=_text(p.get("license_id"), 100),
        org=_text(p.get("org"), 200),
        target_cap=_whole(p.get("target_cap"), 0, 2_000_000_000),
        modules=[_text(m, 64) for m in modules],
        issued_at=_text(p.get("issued_at"), 10),
        expires_at=_text(p.get("expires_at"), 10),
        grace_days=_whole(p.get("grace_days", GRACE_DAYS), 0, 3650),
    )
    date.fromisoformat(lic.issued_at)
    date.fromisoformat(lic.expires_at)
    return lic


def verify(data: bytes, public_key_pem: bytes, today: date | None = None) -> LicenseStatus:
    """Verify a license's signature and compute its state (valid/grace/expired).

    ``today`` is the date expiry is judged against. The running service passes
    the later of the wall clock and the latest date it has ever observed (see
    offline/service.py), so setting the clock back does not revive a license.
    """
    today = today or date.today()
    if len(data) > MAX_LICENSE_BYTES:
        return _invalid("License file is too large")
    try:
        wrapper = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _invalid("License file is malformed")
    if not isinstance(wrapper, dict):
        return _invalid("License file is malformed")
    payload_str, signature_b64 = wrapper.get("payload"), wrapper.get("signature")
    if not isinstance(payload_str, str) or not isinstance(signature_b64, str):
        return _invalid("License file is malformed")
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return _invalid("License file is malformed")

    if not signing.verify(public_key_pem, payload_str.encode("utf-8"), signature):
        return _invalid("License signature does not verify against the trusted vendor key")
    try:
        lic = _parse_payload(payload_str)
    except (ValueError, TypeError):
        return _invalid("License payload is invalid")
    expires = date.fromisoformat(lic.expires_at)

    days_to_expiry = (expires - today).days
    # A licence that never expires in practice is written "9999-12-31": the day
    # after it, with any grace at all, is past the end of the calendar. That
    # was an unhandled error on installing it; the last day there is will do.
    try:
        grace_end = expires + timedelta(days=lic.grace_days)
    except OverflowError:
        grace_end = date.max
    if today <= expires:
        return LicenseStatus(
            LicenseState.VALID,
            lic,
            days_to_expiry,
            lic.grace_days,
            f"Licensed to {lic.org}; {days_to_expiry} day(s) remaining",
        )
    if today <= grace_end:
        grace_left = (grace_end - today).days
        return LicenseStatus(
            LicenseState.GRACE,
            lic,
            days_to_expiry,
            grace_left,
            f"License expired; {grace_left} day(s) of grace left — renew soon",
        )
    return LicenseStatus(
        LicenseState.EXPIRED,
        lic,
        days_to_expiry,
        0,
        "License expired and past its grace period; renew to resume testing",
    )


def cap_reached(current_targets: int, lic: License | None) -> bool:
    if lic is None or lic.target_cap <= 0:
        return False
    return current_targets >= lic.target_cap


def has_module(lic: License | None, name: str) -> bool:
    if lic is None or not lic.modules:
        return True  # unlicensed-by-module means all modules (open-core / dev)
    return name in lic.modules
