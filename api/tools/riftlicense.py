#!/usr/bin/env python3
"""riftlicense — vendor-side tool to issue and verify RiftScope licenses.

Production licenses come from the Update Server; this tool is for development,
tests and emergencies. docs/licensing.md describes the format.

  riftlicense issue --key priv.pem --org "Acme Corp" --edition professional \\
      --seats 10 --targets 250 --add-ons mobile --expires 2027-01-01 -o acme.riftlicense
  riftlicense issue --key priv.pem --org "Acme Corp" --cap 50 \\
      --modules scanning,focus,reporting --expires 2027-01-01 -o legacy.riftlicense
  riftlicense verify --pub pub.pem acme.riftlicense
  riftlicense issue --key priv.pem --key ml-dsa-priv.pem --org "Acme Corp" …   # two signatures
  riftlicense verify --pub both-pubs.pem --schemes ed25519,ml-dsa-65 acme.riftlicense
  riftlicense key acme.riftlicense                       # the same license as a key to paste
                                                         # (its Ed25519 signature only)
  riftlicense activate --key priv.pem --license acme.riftlicense \\
      --request RSR1-… -o acme-bound.riftlicense         # offline activation by hand
"""

import argparse
import os
import sys
import uuid
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import signers  # noqa: E402

from app.entitlements import EDITION_FEATURES, EDITION_LIMITS, Edition, Limit  # noqa: E402
from app.offline import hierarchy, licensekey  # noqa: E402
from app.offline import license as lic_mod  # noqa: E402


def _csv(value: str | None) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()] if value else []


def _edition_fields(args: argparse.Namespace) -> dict:
    """The edition, its limits and what older builds read (modules, target cap)."""
    add_ons = _csv(args.add_ons)
    features = set(EDITION_FEATURES[Edition(args.edition)]) | set(add_ons)
    modules = ["reporting", "scanning"]
    modules += [m for m in ("focus", "mobile") if m in features]
    limits = {
        key: value
        for key, value in (
            ("seats", args.seats),
            ("active_targets", args.targets),
            ("concurrent_scans", args.concurrent),
            ("organizations", args.orgs),
        )
        if value is not None
    }
    expires = lic_mod.PERPETUAL_EXPIRES if args.term == "perpetual" else args.expires
    if not expires:
        raise SystemExit("--expires is required unless --term perpetual")
    return {
        "edition": args.edition,
        "term": args.term,
        "limits": limits,
        "add_ons": add_ons,
        "instance": args.instance,
        "modules": sorted(modules),
        "target_cap": limits.get(
            "active_targets", EDITION_LIMITS[Edition(args.edition)][Limit.ACTIVE_TARGETS]
        ),
        "expires_at": expires,
        "updates_until": args.updates_until or (None if args.term == "perpetual" else expires),
    }


def _issue(args: argparse.Namespace) -> int:
    signer = signers.load(args)
    if args.edition:
        fields = _edition_fields(args)
    else:
        if not args.expires:
            raise SystemExit("--expires is required")
        fields = {"target_cap": args.cap, "modules": _csv(args.modules), "expires_at": args.expires}
    if args.activation_required:
        fields["activation"] = lic_mod.ACTIVATION_REQUIRED
    lic = lic_mod.License(
        license_id=args.id or f"RS-{uuid.uuid4().hex[:12].upper()}",
        org=args.org,
        issued_at=(args.issued or date.today().isoformat()),
        grace_days=args.grace,
        **fields,
    )
    data = lic_mod.issue(lic, signer)
    with open(args.out, "wb") as fh:
        fh.write(data)
    print(
        f"Issued {args.out}  id={lic.license_id} org={lic.org!r} "
        f"edition={lic.edition or 'none (v1)'} term={lic.term} limits={lic.limits or '-'} "
        f"cap={lic.target_cap} modules={lic.modules or 'all'} expires={lic.expires_at} "
        f"key_id={signers.key_ids(signer)}"
    )
    return 0


def _key(args: argparse.Namespace) -> int:
    with open(args.license, "rb") as fh:
        print(licensekey.encode_license(fh.read()))
    return 0


def _activate(args: argparse.Namespace) -> int:
    """Bind a license to the installation an activation request names: the same
    payload with ``instance`` set, signed again. The Update Server does this and
    counts the seat; this is for development and emergencies."""
    signer = signers.load(args)
    with open(args.license, "rb") as fh:
        document = fh.read()
    text = args.request
    if text.startswith("@"):
        with open(text[1:], encoding="utf-8") as fh:
            text = fh.read()
    request = licensekey.decode_request(text)
    status = lic_mod.verify(document, signers.own_keys_check(signer))
    lic = status.license
    if lic is None:
        raise SystemExit(f"Cannot activate: {status.message}")
    if lic.license_id != request["license_id"]:
        raise SystemExit(
            f"The request is for {request['license_id']}, not this license ({lic.license_id})"
        )
    lic.instance = request["instance"]
    bound = lic_mod.issue(lic, signer)
    with open(args.out, "wb") as fh:
        fh.write(bound)
    print(f"Bound {lic.license_id} to {lic.instance} ({request['org']}): {args.out}")
    print(licensekey.encode_license(bound))
    return 0


def _verify(args: argparse.Namespace) -> int:
    with open(args.pub, encoding="utf-8") as fh:
        pub = signers.check_against(
            fh.read(), hierarchy.LICENSE, signers.required_schemes(args.schemes)
        )
    with open(args.license, "rb") as fh:
        data = fh.read()
    status = lic_mod.verify(data, pub)
    print(
        f"state={status.state.value}  signed_by={status.signed_by or '-'}  "
        f"signatures={pub.said() or '-'}  {status.message}"
    )
    return 0 if status.state != lic_mod.LicenseState.INVALID else 1


def main() -> int:
    ap = argparse.ArgumentParser(prog="riftlicense", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("issue", help="issue and sign a license")
    signers.add_arguments(i)
    i.add_argument("--org", required=True)
    i.add_argument("--edition", choices=["standard", "professional", "enterprise"])
    i.add_argument(
        "--term",
        default="subscription",
        choices=["subscription", "perpetual", "trial", "engagement"],
    )
    i.add_argument("--seats", type=int, help="tester seats (0 = unlimited)")
    i.add_argument("--targets", type=int, help="active targets (0 = unlimited)")
    i.add_argument("--concurrent", type=int, help="concurrent scans (0 = unlimited)")
    i.add_argument("--orgs", type=int, help="organizations (0 = unlimited)")
    i.add_argument("--add-ons", help="comma-separated add-ons, e.g. mobile")
    i.add_argument("--instance", help="bind to one installation (rsi_…)")
    i.add_argument("--updates-until", help="ISO date the update subscription ends")
    i.add_argument("--cap", type=int, default=0, help="v1: target cap (0 = unlimited)")
    i.add_argument("--modules", help="v1: comma-separated module keys; empty = all")
    i.add_argument("--issued", help="ISO date; defaults to today")
    i.add_argument("--expires", help="ISO expiry date (not for --term perpetual)")
    i.add_argument("--grace", type=int, default=lic_mod.GRACE_DAYS)
    i.add_argument("--id", help="license id; generated if omitted")
    i.add_argument("-o", "--out", required=True)
    i.add_argument(
        "--activation-required",
        action="store_true",
        help="the license works fully only once activated on one installation",
    )
    i.set_defaults(fn=_issue)

    k = sub.add_parser("key", help="print a license file as a license key")
    k.add_argument("license")
    k.set_defaults(fn=_key)

    a = sub.add_parser("activate", help="bind a license to an activation request")
    signers.add_arguments(a)
    a.add_argument("--license", required=True, help="the .riftlicense to bind")
    a.add_argument("--request", required=True, help="the RSR1-… text, or @file")
    a.add_argument("-o", "--out", required=True)
    a.set_defaults(fn=_activate)

    v = sub.add_parser("verify", help="verify a license")
    v.add_argument("--pub", required=True, help="the vendor's public key(s), PEM")
    v.add_argument(
        "--schemes",
        help="schemes the license must be signed with, as RS_SIGNATURE_SCHEMES would ask",
    )
    v.add_argument("license")
    v.set_defaults(fn=_verify)

    args = ap.parse_args()
    try:
        return int(args.fn(args))
    except signers.SignerError as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
