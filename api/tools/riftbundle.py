#!/usr/bin/env python3
"""riftbundle — vendor-side tool to pack and verify RiftScope content bundles.

Signing uses an Ed25519 or an ML-DSA-65 key: a PEM file (--key), or a key
that stays in a KMS/HSM behind a signing program (--sign-command;
tools/signers.py). With --certificate the key is a role key a root endorsed
for bundles (tools/rifttrust.py). Two keys, one of each scheme, sign the same
bundle twice (--key a.pem --key b.pem): what an installation asks for when
RS_SIGNATURE_SCHEMES names both. The running RiftScope only verifies.

  riftbundle keygen --out-dir deploy/keys
  riftbundle keygen --scheme ml-dsa-65 --out-dir deploy/keys
  riftbundle pack --version 2026.10.27 --key priv.pem \\
      --nvd nvd-cve.json --nuclei nuclei-templates.tar.gz --cwe cwe-owasp.json \\
      --valid-days 90 --revocations riftscope.riftrevocations \\
      -o riftscope-2026.10.27.riftbundle
  riftbundle verify --pub pub.pem riftscope-2026.10.27.riftbundle
  riftbundle verify --pub both-pubs.pem --schemes ed25519,ml-dsa-65 \\
      riftscope-2026.10.27.riftbundle

--valid-days (or --not-after) is the bundle's last day of import: after it an
installation refuses the bundle. --revocations carries the vendor's current
revocation list to the installation.
"""

import argparse
import json
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import signers  # noqa: E402

from app.offline import bundle, hierarchy, schemes, signing  # noqa: E402


def _keygen(args: argparse.Namespace) -> int:
    signer = signing.LocalSigner.generate(args.scheme)
    os.makedirs(args.out_dir, exist_ok=True)
    # The Ed25519 pair keeps the names it always had.
    stem = "vendor" if args.scheme == schemes.DEFAULT else f"vendor-{args.scheme}"
    priv = os.path.join(args.out_dir, f"{stem}-private.pem")
    pub = os.path.join(args.out_dir, f"{stem}-public.pem")
    with open(priv, "wb") as fh:
        fh.write(signer.private_key_pem())
    with open(pub, "wb") as fh:
        fh.write(signer.public_key_pem())
    os.chmod(priv, 0o600)
    print(
        f"Wrote {priv} (keep secret / move to KMS) and {pub}  "
        f"scheme={args.scheme} key_id={signer.key_id()}"
    )
    return 0


def _pack(args: argparse.Namespace) -> int:
    signer = signers.load(args)
    not_after = args.not_after
    if args.valid_days is not None:
        if not_after:
            print("Give --valid-days or --not-after, not both", file=sys.stderr)
            return 2
        made = date.fromisoformat(args.date) if args.date else date.today()
        not_after = (made + timedelta(days=args.valid_days)).isoformat()
    revocations = None
    if args.revocations:
        with open(args.revocations, encoding="utf-8") as fh:
            revocations = json.load(fh)
    inputs: dict[str, str] = {}
    if args.nvd:
        inputs["nvd_cve"] = args.nvd
    if args.nuclei:
        inputs["nuclei_templates"] = args.nuclei
    if args.cwe:
        inputs["cwe_owasp"] = args.cwe
    if not inputs:
        print("Nothing to pack — provide at least one of --nvd/--nuclei/--cwe", file=sys.stderr)
        return 2
    try:
        manifest = bundle.pack(
            inputs,
            args.version,
            signer,
            args.out,
            created_at=args.date,
            not_after=not_after,
            revocations=revocations,
        )
        # Check the result the way an install will: manifest and signature first,
        # then exactly the listed files at their declared sizes.
        bundle.verify(
            args.out,
            signers.own_check(signer, hierarchy.BUNDLE),
            today=date.fromisoformat(manifest["created_at"]),
        ).close()
    except (bundle.BundleError, ValueError) as e:
        print(f"Could not pack the bundle: {e}", file=sys.stderr)
        return 1
    print(
        f"Packed {args.out}  version={manifest['bundle_version']} "
        f"key_id={signers.key_ids(signer)} counts={manifest['counts']} "
        f"not_after={manifest.get('not_after', 'none')}"
    )
    return 0


def _verify(args: argparse.Namespace) -> int:
    with open(args.pub, encoding="utf-8") as fh:
        pub = signers.check_against(
            fh.read(), hierarchy.BUNDLE, signers.required_schemes(args.schemes)
        )
    try:
        vb = bundle.verify(
            args.bundle,
            pub,
            installed_version=args.installed,
            today=date.fromisoformat(args.today) if args.today else None,
        )
    except bundle.BundleError as e:
        print(f"REJECTED: {e}", file=sys.stderr)
        return 1
    print(
        f"OK  version={vb.bundle_version}  signed_by={vb.signed_by}  "
        f"signatures={pub.said()}  "
        f"date={vb.manifest['created_at']}  "
        f"not_after={vb.manifest.get('not_after', 'none')}  counts={vb.manifest['counts']}"
    )
    vb.close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="riftbundle", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="generate a signing keypair")
    g.add_argument("--out-dir", default="keys")
    g.add_argument(
        "--scheme",
        default=schemes.DEFAULT,
        choices=schemes.known(),
        help="the signature scheme of the new key",
    )
    g.set_defaults(fn=_keygen)

    p = sub.add_parser("pack", help="pack and sign a bundle")
    p.add_argument("--version", required=True, help="bundle version, e.g. 2026.10.27")
    signers.add_arguments(p)
    p.add_argument("--date", help="ISO date; defaults to today")
    p.add_argument("--valid-days", type=int, help="days after --date the bundle may be imported")
    p.add_argument("--not-after", help="ISO date: the last day the bundle may be imported")
    p.add_argument("--revocations", help="the vendor's signed revocation list to carry")
    p.add_argument("--nvd")
    p.add_argument("--nuclei")
    p.add_argument("--cwe")
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(fn=_pack)

    v = sub.add_parser("verify", help="verify a bundle")
    v.add_argument("--pub", required=True, help="the vendor's public key(s), PEM")
    v.add_argument("--installed", help="currently installed version (reject downgrades)")
    v.add_argument("--today", help="ISO date to judge the bundle's expiry against")
    v.add_argument(
        "--schemes",
        help="schemes the bundle must be signed with, as RS_SIGNATURE_SCHEMES would ask",
    )
    v.add_argument("bundle")
    v.set_defaults(fn=_verify)

    args = ap.parse_args()
    try:
        return int(args.fn(args))
    except signers.SignerError as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
