"""Signed license files.

A license is a small payload — org, edition, limits, issue/expiry dates —
signed with the vendor's key and verified fully offline. The ``signature``
field is the Ed25519 signature every build reads; a license signed with
another scheme, or with two, carries them in ``riftsig``
(app/offline/signing.py, docs/adr/0030-crypto-agility.md). An expired
license keeps working for a grace period (14 days by default) so a key rotation
or a clock skew does not halt an air-gapped assessment. What a license allows is
decided in app/entitlements.py; docs/licensing.md is the contract with the
Update Server that issues licenses.

Readers are tolerant: a payload field this build does not know is ignored, so a
license issued for a newer build still installs here.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from enum import StrEnum

from app.offline import schemes, signing

GRACE_DAYS = 14
# A license is a few hundred bytes; anything much larger is not one.
MAX_LICENSE_BYTES = 64 * 1024
FORMAT_V2 = "riftlicense/2"
# A perpetual license carries this expiry, so builds that predate terms read it as
# a license that does not end in practice.
PERPETUAL_EXPIRES = "2999-12-31"
INSTANCE_RE = re.compile(r"^rsi_[0-9a-f]{32}$")
# "activation": "required" — the license works fully only once bound to an
# installation; until then for this many days after it is first installed.
ACTIVATION_REQUIRED = "required"
ACTIVATION_GRACE_DAYS = 30
_ADD_ON_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
MAX_ADD_ONS = 20
MAX_LIMIT = 2_000_000_000
_V1_FIELDS = frozenset(
    {"license_id", "org", "target_cap", "modules", "issued_at", "expires_at", "grace_days"}
)


@dataclass
class License:
    license_id: str
    org: str
    target_cap: int  # 0 = unlimited
    modules: list[str]  # empty = all modules enabled
    issued_at: str  # ISO date
    expires_at: str  # ISO date
    grace_days: int = GRACE_DAYS
    # Editions (docs/licensing.md). None: a license issued before editions,
    # which keeps the meaning its modules and target cap always had.
    edition: str | None = None
    term: str = "subscription"
    limits: dict[str, int] = field(default_factory=dict)  # 0 = unlimited
    add_ons: list[str] = field(default_factory=list)
    instance: str | None = None  # the one installation this license works on
    activation: str | None = None  # "required": bind it to an installation (§8)
    updates_until: str | None = None  # ISO date; end of the update subscription

    @property
    def perpetual(self) -> bool:
        return self.term == "perpetual"

    def payload(self) -> dict:
        p: dict = {
            "license_id": self.license_id,
            "org": self.org,
            "target_cap": self.target_cap,
            "modules": sorted(self.modules),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "grace_days": self.grace_days,
        }
        if self.edition is not None:
            p["edition"] = self.edition
            p["term"] = self.term
            p["limits"] = dict(sorted(self.limits.items()))
            p["add_ons"] = sorted(self.add_ons)
        if self.instance:
            p["instance"] = self.instance
        if self.activation:
            p["activation"] = self.activation
        if self.updates_until is not None:
            p["updates"] = {"until": self.updates_until}
        if p.keys() - _V1_FIELDS:
            p["format"] = FORMAT_V2
        return p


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
    # The signature did not verify against the key it was checked with (another
    # trusted key may still verify it).
    bad_signature: bool = False
    # The id of the key whose signature verified ("" when none did).
    signed_by: str = ""

    @property
    def allows_mutations(self) -> bool:
        return self.state in (LicenseState.VALID, LicenseState.GRACE)


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def issue(lic: License, signer: signing.Signer) -> bytes:
    """Vendor-side: produce a signed .riftlicense file. A role key's
    certificate goes in the wrapper beside its signature
    (app/offline/hierarchy.py); a build from before role keys reads past it
    and refuses the license, as it would any key it does not know.

    A signer of one Ed25519 key writes what was always written. With a key of
    another scheme, or several keys, the wrapper gains ``riftsig``: every
    signature with its scheme. ``signature`` stays the Ed25519 one, so a build
    from before schemes had identifiers still reads the license by it."""
    payload = _canon(lic.payload())
    fields = signing.wrapper_fields(signer.signatures(payload))
    wrapper: dict = {
        "payload": payload.decode("utf-8"),
        **({"signature": fields.pop("signature")} if "signature" in fields else {}),
        "key_id": signer.key_id(),
        **fields,
    }
    return json.dumps(wrapper, indent=2).encode("utf-8")


def same_license(a: bytes, b: bytes) -> bool:
    """True iff two license files are one license from the same keys: the
    same bytes, or bytes that differ only in a signature of a scheme that
    signs anew each time.

    ML-DSA-65 is such a scheme: its signature of the same payload is
    different at every signing (docs/adr/0030-crypto-agility.md). The
    vendor's server signs a license bound to an installation when it is
    asked for it, so with a second key it answers two update checks with
    two files that are one license; installing the second would add a
    license record and an audit entry at every check. Anything else that
    differs (the payload, the key, a certificate, which schemes signed, the
    Ed25519 signature, which one key always makes the same for the same
    payload) makes them two licenses.

    Neither file is verified here: a caller that goes on to install the
    second one has it verified then."""
    if a.strip() == b.strip():
        return True
    left = _without_randomized_signatures(a)
    return left is not None and left == _without_randomized_signatures(b)


def _without_randomized_signatures(document: bytes) -> dict | None:
    """A license file's wrapper with the bytes of every signature of a scheme
    other than Ed25519 left out; None for what is not a license file."""
    if len(document) > MAX_LICENSE_BYTES:
        return None
    try:
        wrapper = json.loads(document.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(wrapper, dict):
        return None
    held = wrapper.get(signing.WRAPPER_FIELD)
    if isinstance(held, dict) and isinstance(held.get("signatures"), list):
        entries = [
            {k: v for k, v in e.items() if k != "signature" or e.get("alg") == schemes.DEFAULT}
            if isinstance(e, dict)
            else e
            for e in held["signatures"]
        ]
        wrapper[signing.WRAPPER_FIELD] = {**held, "signatures": entries}
    return wrapper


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


def _limits(raw: object) -> dict[str, int]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > 32:
        raise ValueError("limits is not an object")
    return {_text(k, 64): _whole(v, 0, MAX_LIMIT) for k, v in raw.items()}


def _add_ons(raw: object) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_ADD_ONS:
        raise ValueError("add_ons is not a list")
    out = []
    for a in raw:
        if not isinstance(a, str) or not _ADD_ON_RE.fullmatch(a):
            raise ValueError("bad add-on")
        out.append(a)
    return out


def _instance(raw: object) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not INSTANCE_RE.fullmatch(raw):
        raise ValueError("bad instance id")
    return raw


def _updates_until(raw: object) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("updates is not an object")
    until = raw.get("until")
    if until is None:
        return None
    until = _text(until, 10)
    date.fromisoformat(until)
    return until


def _parse_payload(payload_str: str) -> License:
    """Build a License from a signed payload, or raise ValueError. Fields are
    held to the types and sizes the license_records table stores; values this
    build does not know (a new term, limit or add-on) are kept for the
    entitlement layer to ignore."""
    p = json.loads(payload_str)
    if not isinstance(p, dict):
        raise ValueError("payload is not an object")
    modules = p.get("modules", [])
    if not isinstance(modules, list):
        raise ValueError("modules is not a list")
    edition = p.get("edition")
    term = p.get("term")  # null reads as absent, as in the Update Server's reader
    lic = License(
        license_id=_text(p.get("license_id"), 100),
        org=_text(p.get("org"), 200),
        target_cap=_whole(p.get("target_cap"), 0, MAX_LIMIT),
        modules=[_text(m, 64) for m in modules],
        issued_at=_text(p.get("issued_at"), 10),
        expires_at=_text(p.get("expires_at"), 10),
        grace_days=_whole(p.get("grace_days", GRACE_DAYS), 0, 3650),
        edition=None if edition is None else _text(edition, 32),
        term="subscription" if term is None else _text(term, 32),
        limits=_limits(p.get("limits")),
        add_ons=_add_ons(p.get("add_ons")),
        instance=_instance(p.get("instance")),
        activation=None if p.get("activation") is None else _text(p["activation"], 32),
        updates_until=_updates_until(p.get("updates")),
    )
    date.fromisoformat(lic.issued_at)
    date.fromisoformat(lic.expires_at)
    return lic


def _grace_end(expires: date, grace_days: int) -> date:
    """The last day of grace. A perpetual license expires on a date so far out
    that adding the grace period can pass the largest date there is."""
    try:
        return expires + timedelta(days=grace_days)
    except OverflowError:
        return date.max


def verify(
    data: bytes,
    public_key_pem: bytes | signing.Check,
    today: date | None = None,
    installation_id: str | None = None,
) -> LicenseStatus:
    """Verify a license's signature and compute its state (valid/grace/expired).

    ``public_key_pem`` is one public key, whose own signature the license must
    carry, or a check that knows every key the installation trusts, the role
    keys a root endorsed and what the vendor has revoked
    (app/offline/hierarchy.py).

    ``today`` is the date expiry is judged against. The running service passes
    the later of the wall clock and the latest date it has ever observed (see
    offline/service.py), so setting the clock back does not revive a license.
    ``installation_id`` is this install's id: a license bound to another
    installation is invalid here.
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
    payload_str = wrapper.get("payload")
    if not isinstance(payload_str, str):
        return _invalid("License file is malformed")
    try:
        # The ``riftsig`` envelope where the license has one (each signature
        # with its scheme), otherwise its ``signature``: Ed25519.
        signature = signing.sealed_in(wrapper)
    except ValueError:
        return _invalid("License file is malformed")

    not_trusted = "License signature does not verify against the trusted vendor key"
    if isinstance(public_key_pem, bytes):
        ok = signing.verify_sealed(public_key_pem, payload_str.encode("utf-8"), signature)
        signed_by, refusal = (signing.key_id(public_key_pem) if ok else ""), not_trusted
    else:
        hint = wrapper.get("key_id")
        try:
            signed_by = public_key_pem(
                payload_str.encode("utf-8"),
                signature,
                wrapper.get("certificate"),
                hint if isinstance(hint, str) else None,
            )
        except signing.SignatureRefused as e:
            signed_by = ""
            refusal = not_trusted if e.code == "signature" else f"This license {e.reason}"
    if not signed_by:
        status = _invalid(refusal)
        status.bad_signature = True
        return status
    try:
        lic = _parse_payload(payload_str)
    except (ValueError, TypeError):
        status = _invalid("License payload is invalid")
        status.signed_by = signed_by
        return status
    status = _state(lic, today, installation_id)
    status.signed_by = signed_by
    return status


def _state(lic: License, today: date, installation_id: str | None) -> LicenseStatus:
    """Where a license whose signature verified stands on ``today``."""
    if lic.instance and installation_id and lic.instance != installation_id:
        return LicenseStatus(
            LicenseState.INVALID,
            lic,
            None,
            None,
            f"This license is bound to installation {lic.instance}; this installation is "
            f"{installation_id}",
        )
    expires = date.fromisoformat(lic.expires_at)

    days_to_expiry = (expires - today).days
    grace_end = _grace_end(expires, lic.grace_days)
    if lic.perpetual and today <= expires:
        return LicenseStatus(
            LicenseState.VALID, lic, None, lic.grace_days, f"Perpetual license for {lic.org}"
        )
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
        "License expired and past its grace period; renew it to restore its edition",
    )
