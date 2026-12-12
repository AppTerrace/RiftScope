"""Which key a vendor tool signs with, and where that key is.

Two ways, chosen on the command line of ``riftbundle``, ``riftlicense`` and
``rifttrust``:

  --key priv.pem
      An Ed25519 private key in a file. For development, tests and a key its
      owner keeps on an offline machine.

  --sign-command '<program and arguments>' --public-key pub.pem
      The key stays in a KMS or an HSM. The program is run once per signature
      with the bytes to sign on its standard input, and answers on its standard
      output with the Ed25519 signature: the 64 bytes themselves, or their
      base64. It is run without a shell. Every answer is checked against
      ``pub.pem`` before it is used, so a program bound to another key, or to
      none, signs nothing.

Either way ``--certificate cert.json`` names the certificate a root issued for
the key (``rifttrust certify``): what it signs then carries that certificate,
and an installation accepts it for the roles the certificate names.

These tools are not part of a released image (docs/adr/0020, docs/adr/0024).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import shlex
import subprocess  # noqa: S404 - the program is the operator's own, run without a shell

from app.offline import hierarchy, signing, trust

SIGN_TIMEOUT_SECONDS = 60


class SignerError(Exception):
    pass


def add_arguments(parser: argparse.ArgumentParser, *, certificate: bool = True) -> None:
    parser.add_argument("--key", help="Ed25519 private key PEM file")
    parser.add_argument(
        "--sign-command",
        help="program that signs its standard input with a key held in a KMS or HSM",
    )
    parser.add_argument("--public-key", help="public key PEM of the --sign-command key")
    if certificate:
        parser.add_argument(
            "--certificate", help="the root's certificate for this key (rifttrust certify)"
        )


def command_signer(command: str, public_key_pem: bytes) -> signing.KmsSigner:
    """A signer whose private key is behind ``command``."""
    argv = shlex.split(command)
    if not argv:
        raise SignerError("--sign-command names no program")
    try:
        pem = hierarchy.normal_pem(public_key_pem)
    except ValueError as e:
        raise SignerError(f"--public-key is not an Ed25519 public key: {e}") from e

    def sign(data: bytes) -> bytes:
        try:
            done = subprocess.run(  # noqa: S603 - no shell; argv is the operator's
                argv, input=data, capture_output=True, timeout=SIGN_TIMEOUT_SECONDS, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SignerError(f"The signing program could not be run: {e}") from e
        if done.returncode != 0:
            said = done.stderr.decode("utf-8", "replace").strip()[:300]
            raise SignerError(f"The signing program ended {done.returncode}: {said}")
        answer = done.stdout
        if len(answer) != 64:
            try:
                answer = base64.b64decode(answer.strip(), validate=True)
            except (binascii.Error, ValueError):
                answer = b""
        if len(answer) != 64 or not signing.verify(pem, data, answer):
            raise SignerError(
                "The signing program did not answer with this public key's signature of "
                "what it was given"
            )
        return answer

    return signing.KmsSigner(sign, pem)


def check_against(public_keys_pem: str, role: str) -> signing.Check:
    """How a tool's ``verify`` reads a signature: the vendor key's own, or a
    role key's with a certificate one of these vendor keys signed, for
    ``role``. It knows no revocation list: an installation does."""
    roots = trust._keys(public_keys_pem, trust.CONFIGURED)  # noqa: SLF001
    if not roots:
        raise SignerError("--pub holds no Ed25519 public key")

    def check(
        data: bytes, signature: bytes, certificate: object = None, hint: str | None = None
    ) -> str:
        sig, cert = hierarchy.open_signature(signature, certificate)
        if cert is None:
            for root in trust.ordered(roots, hint):
                if signing.verify(root.pem, data, sig):
                    return root.key_id
            raise signing.SignatureRefused("signature", hierarchy.NOT_TRUSTED)
        key = hierarchy.read_certificate(cert, roots)
        if not signing.verify(key.pem, data, sig):
            raise signing.SignatureRefused("signature", hierarchy.NOT_TRUSTED)
        if role not in key.roles:
            raise signing.SignatureRefused(
                "role",
                f"was signed with key {key.key_id}, a key for {', '.join(sorted(key.roles))} "
                f"and not for {role}",
            )
        return key.key_id

    return check


def load(args: argparse.Namespace) -> signing.Signer:
    """The signer the command line names. Raises SignerError."""
    key, command = getattr(args, "key", None), getattr(args, "sign_command", None)
    if bool(key) == bool(command):
        raise SignerError("Name the signing key: --key, or --sign-command with --public-key")
    signer: signing.Signer
    if key:
        try:
            with open(key, "rb") as fh:
                signer = signing.LocalSigner.from_pem(fh.read())
        except (OSError, ValueError, TypeError) as e:
            raise SignerError(f"Cannot read the private key {key}: {e}") from e
    else:
        if not getattr(args, "public_key", None):
            raise SignerError("--sign-command needs --public-key")
        try:
            with open(args.public_key, "rb") as fh:
                public = fh.read()
        except OSError as e:
            raise SignerError(f"Cannot read {args.public_key}: {e}") from e
        signer = command_signer(command, public)
    path = getattr(args, "certificate", None)
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                certificate = json.load(fh)
            body = json.loads(certificate["certificate"])
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise SignerError(f"Cannot read the certificate {path}: {e}") from e
        if body.get("key_id") != signer.key_id():
            raise SignerError(
                f"The certificate is for key {body.get('key_id')}, not the signing key "
                f"({signer.key_id()})"
            )
        signer.certificate = certificate
    return signer
