#!/usr/bin/env python3
"""riftbundle — vendor-side tool to pack and verify RiftScope content bundles.

Signing uses an Ed25519 key. In production that key lives in a KMS/HSM; this CLI
uses a local PEM for development and self-managed deployments. The running
RiftScope only verifies, with the public key in RS_VENDOR_PUBLIC_KEY.

  riftbundle keygen --out-dir deploy/keys
  riftbundle pack --version 2026.10.27 --key priv.pem \\
      --nvd nvd-cve.json --nuclei nuclei-templates.tar.gz --cwe cwe-owasp.json \\
      -o riftscope-2026.10.27.riftbundle
  riftbundle verify --pub pub.pem riftscope-2026.10.27.riftbundle
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.offline import bundle, signing  # noqa: E402


def _keygen(args: argparse.Namespace) -> int:
    signer = signing.LocalSigner.generate()
    os.makedirs(args.out_dir, exist_ok=True)
    priv = os.path.join(args.out_dir, "vendor-private.pem")
    pub = os.path.join(args.out_dir, "vendor-public.pem")
    with open(priv, "wb") as fh:
        fh.write(signer.private_key_pem())
    with open(pub, "wb") as fh:
        fh.write(signer.public_key_pem())
    os.chmod(priv, 0o600)
    print(f"Wrote {priv} (keep secret / move to KMS) and {pub}  key_id={signer.key_id()}")
    return 0


def _pack(args: argparse.Namespace) -> int:
    with open(args.key, "rb") as fh:
        signer = signing.LocalSigner.from_pem(fh.read())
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
        manifest = bundle.pack(inputs, args.version, signer, args.out, created_at=args.date)
        # Check the result the way an install will: manifest and signature first,
        # then exactly the listed files at their declared sizes.
        bundle.verify(args.out, signer.public_key_pem()).close()
    except bundle.BundleError as e:
        print(f"Could not pack the bundle: {e}", file=sys.stderr)
        return 1
    print(
        f"Packed {args.out}  version={manifest['bundle_version']} "
        f"key_id={manifest['key_id']} counts={manifest['counts']}"
    )
    return 0


def _verify(args: argparse.Namespace) -> int:
    with open(args.pub, "rb") as fh:
        pub = fh.read()
    try:
        vb = bundle.verify(args.bundle, pub, installed_version=args.installed)
    except bundle.BundleError as e:
        print(f"REJECTED: {e}", file=sys.stderr)
        return 1
    print(
        f"OK  version={vb.bundle_version}  date={vb.manifest['created_at']}  "
        f"counts={vb.manifest['counts']}"
    )
    vb.close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="riftbundle", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="generate an Ed25519 keypair")
    g.add_argument("--out-dir", default="keys")
    g.set_defaults(fn=_keygen)

    p = sub.add_parser("pack", help="pack and sign a bundle")
    p.add_argument("--version", required=True, help="bundle version, e.g. 2026.10.27")
    p.add_argument("--key", required=True, help="Ed25519 private key PEM")
    p.add_argument("--date", help="ISO date; defaults to today")
    p.add_argument("--nvd")
    p.add_argument("--nuclei")
    p.add_argument("--cwe")
    p.add_argument("-o", "--out", required=True)
    p.set_defaults(fn=_pack)

    v = sub.add_parser("verify", help="verify a bundle")
    v.add_argument("--pub", required=True, help="Ed25519 public key PEM")
    v.add_argument("--installed", help="currently installed version (reject downgrades)")
    v.add_argument("bundle")
    v.set_defaults(fn=_verify)

    args = ap.parse_args()
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())
