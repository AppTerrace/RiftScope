"""Signed license files.

A license is a small payload — org, target cap, enabled modules, issue/expiry
dates — signed with the vendor's Ed25519 key. It is verified fully offline. An
expired license keeps working for a 14-day grace period (so a key rotation or a
clock skew doesn't halt an air-gapped assessment) before mutating actions lock.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import date, timedelta
from enum import StrEnum

from app.offline import signing

GRACE_DAYS = 14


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


def verify(data: bytes, public_key_pem: bytes, today: date | None = None) -> LicenseStatus:
    """Verify a license's signature and compute its state (valid/grace/expired)."""
    today = today or date.today()
    try:
        wrapper = json.loads(data)
        payload_str = wrapper["payload"]
        signature = base64.b64decode(wrapper["signature"])
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return LicenseStatus(LicenseState.INVALID, None, None, None, "License file is malformed")

    if not signing.verify(public_key_pem, payload_str.encode("utf-8"), signature):
        return LicenseStatus(
            LicenseState.INVALID,
            None,
            None,
            None,
            "License signature does not verify against the trusted vendor key",
        )
    try:
        p = json.loads(payload_str)
        lic = License(
            license_id=str(p["license_id"]),
            org=str(p["org"]),
            target_cap=int(p["target_cap"]),
            modules=list(p.get("modules", [])),
            issued_at=str(p["issued_at"]),
            expires_at=str(p["expires_at"]),
            grace_days=int(p.get("grace_days", GRACE_DAYS)),
        )
        expires = date.fromisoformat(lic.expires_at)
    except (KeyError, ValueError, TypeError):
        return LicenseStatus(LicenseState.INVALID, None, None, None, "License payload is invalid")

    days_to_expiry = (expires - today).days
    grace_end = expires + timedelta(days=lic.grace_days)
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
