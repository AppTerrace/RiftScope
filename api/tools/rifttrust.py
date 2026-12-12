#!/usr/bin/env python3
"""rifttrust — vendor-side tool for the key hierarchy and for revocation.

A root key is one an installation trusts as it is: built into a release, or
named in RS_VENDOR_PUBLIC_KEY. This tool is the only one that needs it. It
certifies role keys, which then sign day to day, and it signs the revocation
list. docs/adr/0024 has the design; signers.py says how the key is named.

  rifttrust certify --key root.pem --role-key content-pub.pem \\
      --roles bundle,package --not-after 2028-01-01 -o content-cert.json
  rifttrust revoke --key root.pem --number 4 \\
      --revoke-key 0123456789abcdef="lost with a laptop" \\
      --revoke-license RS-ACME0001="refunded" -o riftscope.riftrevocations
  rifttrust show --pub root-pub.pem content-cert.json
  rifttrust show --pub root-pub.pem riftscope.riftrevocations

A revocation list names everything revoked so far, not what is new: pass
``--from previous.riftrevocations`` to start from the last list. Its number
must be higher than the last one's.

A root endorses role keys of its own scheme only: an ML-DSA-65 role key needs
an ML-DSA-65 root (``riftbundle keygen --scheme ml-dsa-65``). ``certify`` may
be given a root of each scheme (``--key`` twice) and signs with the one of the
role key's scheme. ``revoke`` given a root of each signs the list with both:
an installation that requires both schemes takes no list with fewer.
"""

import argparse
import json
import os
import sys
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import signers  # noqa: E402

from app.offline import hierarchy, schemes, trust  # noqa: E402


def _roots(path: str) -> list[trust.TrustedKey]:  # the public keys in a PEM file
    return signers.public_keys(path)


def _certify(args: argparse.Namespace) -> int:
    root = signers.load(args)
    with open(args.role_key, "rb") as fh:
        public = fh.read()
    try:
        certificate = hierarchy.issue_certificate(
            root,
            public,
            [r.strip() for r in args.roles.split(",") if r.strip()],
            issued_at=date.fromisoformat(args.issued) if args.issued else None,
            not_after=date.fromisoformat(args.not_after) if args.not_after else None,
        )
    except ValueError as e:
        print(f"Not endorsed: {e}", file=sys.stderr)
        return 1
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(certificate, fh, indent=2)
    body = json.loads(certificate["certificate"])
    print(
        f"Wrote {args.out}: key {body['key_id']} for {', '.join(body['roles'])}, "
        f"until {body.get('not_after', 'revoked')}, endorsed by {certificate['key_id']}"
        f" ({certificate.get('alg', schemes.DEFAULT)})"
    )
    return 0


def _pairs(values: list[str] | None, what: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for value in values or []:
        ident, _, reason = value.partition("=")
        if not ident.strip():
            raise SystemExit(f"--revoke-{what} needs an id")
        out[ident.strip()] = reason.strip()
    return out


def _revoke(args: argparse.Namespace) -> int:
    root = signers.load(args)
    keys: dict[str, str] = {}
    licenses: dict[str, str] = {}
    if args.previous:
        with open(args.previous, "rb") as fh:
            raw = fh.read()
        own = [root.for_scheme(name) for name in root.signs_with()]
        roots = [
            trust.TrustedKey(k.public_key_pem(), k.key_id(), trust.CONFIGURED, k.scheme)
            for k in own
            if k is not None
        ]
        roots += _roots(args.pub) if args.pub else []
        try:
            before = hierarchy.read_revocations(raw, roots)
        except hierarchy.RevocationListError as e:
            print(f"Cannot start from {args.previous}: {e}", file=sys.stderr)
            return 1
        if args.number <= before.sequence:
            print(
                f"The new list's number must be above {before.sequence}, the number of "
                f"{args.previous}",
                file=sys.stderr,
            )
            return 1
        keys, licenses = dict(before.keys), dict(before.licenses)
    keys.update(_pairs(args.revoke_key, "key"))
    licenses.update(_pairs(args.revoke_license, "license"))
    try:
        signed = hierarchy.issue_revocations(
            root,
            args.number,
            keys=keys,
            licenses=licenses,
            issued_at=date.fromisoformat(args.issued) if args.issued else None,
        )
    except ValueError as e:
        print(f"No list written: {e}", file=sys.stderr)
        return 1
    with open(args.out, "wb") as fh:
        fh.write(signed)
    print(
        f"Wrote {args.out}: list {args.number}, {len(keys)} key(s) and {len(licenses)} "
        f"license(s) revoked, signed by {signers.key_ids(root)}"
    )
    return 0


def _show(args: argparse.Namespace) -> int:
    roots = _roots(args.pub)
    with open(args.file, "rb") as fh:
        raw = fh.read()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        print("NOT VERIFIED: not a certificate or a revocation list", file=sys.stderr)
        return 1
    if isinstance(document, dict) and "certificate" in document:
        try:
            key = hierarchy.read_certificate(document, roots)
        except hierarchy.SignatureRefused as e:
            print(f"NOT VERIFIED: what this key signs {e.reason}", file=sys.stderr)
            return 1
        ends = key.not_after.isoformat() if key.not_after else "revoked"
        print(
            f"OK  role key {key.key_id} for {', '.join(sorted(key.roles))}, issued "
            f"{key.issued_at.isoformat()}, until {ends}, endorsed by {key.root_key_id}"
        )
        return 0
    try:
        lst = hierarchy.read_revocations(raw, roots, signers.required_schemes(args.schemes) or None)
    except hierarchy.RevocationListError as e:
        print(f"NOT VERIFIED: {e}", file=sys.stderr)
        return 1
    by = lst.signed_by
    if list(lst.signers) != [schemes.DEFAULT]:
        by = ", ".join(f"{scheme}:{key}" for scheme, key in lst.signers.items())
    print(f"OK  list {lst.sequence} of {lst.issued_at.isoformat()}, signed by {by}")
    for key_id, reason in lst.keys.items():
        print(f"  key {key_id}: {reason or 'no reason given'}")
    for license_id, reason in lst.licenses.items():
        print(f"  license {license_id}: {reason or 'no reason given'}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="rifttrust", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("certify", help="a root's certificate for a role key")
    signers.add_arguments(c, certificate=False)
    c.add_argument("--role-key", required=True, help="the role key's public key PEM")
    c.add_argument(
        "--roles", required=True, help=f"comma-separated, from: {', '.join(hierarchy.ROLES)}"
    )
    c.add_argument("--issued", help="ISO date; defaults to today")
    c.add_argument("--not-after", help="ISO date the certificate ends; none if omitted")
    c.add_argument("-o", "--out", required=True)
    c.set_defaults(fn=_certify)

    r = sub.add_parser("revoke", help="sign a revocation list")
    signers.add_arguments(r, certificate=False)
    r.add_argument("--number", type=int, required=True, help="higher than the last list's")
    r.add_argument("--from", dest="previous", help="the last list: what it revoked stays revoked")
    r.add_argument("--pub", help="other root public keys the last list may be signed with")
    r.add_argument("--revoke-key", action="append", metavar="KEY_ID[=REASON]")
    r.add_argument("--revoke-license", action="append", metavar="LICENSE_ID[=REASON]")
    r.add_argument("--issued", help="ISO date; defaults to today")
    r.add_argument("-o", "--out", required=True)
    r.set_defaults(fn=_revoke)

    s = sub.add_parser("show", help="verify and print a certificate or a revocation list")
    s.add_argument("--pub", required=True, help="the root public key(s), PEM")
    s.add_argument(
        "--schemes",
        help="schemes a list must be signed with, as RS_SIGNATURE_SCHEMES would ask",
    )
    s.add_argument("file")
    s.set_defaults(fn=_show)

    args = ap.parse_args()
    try:
        return int(args.fn(args))
    except signers.SignerError as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
