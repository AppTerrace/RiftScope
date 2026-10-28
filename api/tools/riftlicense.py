#!/usr/bin/env python3
"""riftlicense — vendor-side tool to issue and verify RiftScope licenses.

  riftlicense issue --key priv.pem --org "Acme Corp" --cap 50 \\
      --modules scanning,focus,reporting --expires 2027-01-01 -o acme.riftlicense
  riftlicense verify --pub pub.pem acme.riftlicense
"""

import argparse
import os
import sys
import uuid
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.offline import license as lic_mod  # noqa: E402
from app.offline import signing  # noqa: E402


def _issue(args: argparse.Namespace) -> int:
    with open(args.key, "rb") as fh:
        signer = signing.LocalSigner.from_pem(fh.read())
    lic = lic_mod.License(
        license_id=args.id or f"RS-{uuid.uuid4().hex[:12].upper()}",
        org=args.org,
        target_cap=args.cap,
        modules=[m.strip() for m in args.modules.split(",") if m.strip()] if args.modules else [],
        issued_at=(args.issued or date.today().isoformat()),
        expires_at=args.expires,
        grace_days=args.grace,
    )
    data = lic_mod.issue(lic, signer)
    with open(args.out, "wb") as fh:
        fh.write(data)
    print(
        f"Issued {args.out}  id={lic.license_id} org={lic.org!r} cap={lic.target_cap} "
        f"modules={lic.modules or 'all'} expires={lic.expires_at} key_id={signer.key_id()}"
    )
    return 0


def _verify(args: argparse.Namespace) -> int:
    with open(args.pub, "rb") as fh:
        pub = fh.read()
    with open(args.license, "rb") as fh:
        data = fh.read()
    status = lic_mod.verify(data, pub)
    print(f"state={status.state.value}  {status.message}")
    return 0 if status.state != lic_mod.LicenseState.INVALID else 1


def main() -> int:
    ap = argparse.ArgumentParser(prog="riftlicense", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("issue", help="issue and sign a license")
    i.add_argument("--key", required=True, help="Ed25519 private key PEM")
    i.add_argument("--org", required=True)
    i.add_argument("--cap", type=int, default=0, help="target cap (0 = unlimited)")
    i.add_argument("--modules", help="comma-separated module keys; empty = all")
    i.add_argument("--issued", help="ISO date; defaults to today")
    i.add_argument("--expires", required=True, help="ISO expiry date")
    i.add_argument("--grace", type=int, default=lic_mod.GRACE_DAYS)
    i.add_argument("--id", help="license id; generated if omitted")
    i.add_argument("-o", "--out", required=True)
    i.set_defaults(fn=_issue)

    v = sub.add_parser("verify", help="verify a license")
    v.add_argument("--pub", required=True)
    v.add_argument("license")
    v.set_defaults(fn=_verify)

    args = ap.parse_args()
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())
