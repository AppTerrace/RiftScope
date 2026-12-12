"""Which key a vendor tool signs with, and where that key is.

Two ways, chosen on the command line of ``riftbundle``, ``riftlicense`` and
``rifttrust``:

  --key priv.pem
      A private key in a file: Ed25519 (RFC 8032) or ML-DSA-65 (FIPS 204);
      the scheme is read from the key. For development, tests and a key its
      owner keeps on an offline machine.

  --sign-command '<program and arguments>' --public-key pub.pem
      The key stays in a KMS or an HSM. The program is run once per signature
      with the bytes to sign on its standard input, and answers on its standard
      output with the signature: the bytes themselves (64 for Ed25519, 3,309
      for ML-DSA-65), or their base64. It is run without a shell. Every answer
      is checked against ``pub.pem`` before it is used, so a program bound to
      another key, or to none, signs nothing.

Either way ``--certificate cert.json`` names the certificate a root issued for
the key (``rifttrust certify``): what it signs then carries that certificate,
and an installation accepts it for the roles the certificate names.

More than one signature
-----------------------
Each of these may be given more than once, one key per scheme: ``--key a.pem
--key b.pem``, or ``--sign-command`` and ``--public-key`` in pairs, in the
same order. What is signed then carries one signature per key over the same
bytes, in a ``riftsig/2`` envelope that names each one's scheme
(app/offline/signing.py). A certificate goes to the key it names, so
``--certificate`` may be repeated in any order. An installation says which
schemes it requires with ``RS_SIGNATURE_SCHEMES``.

These tools are not part of a released image (docs/adr/0020, docs/adr/0024).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import shlex
import subprocess  # noqa: S404 - the program is the operator's own, run without a shell

from app.offline import hierarchy, schemes, signing, trust

SIGN_TIMEOUT_SECONDS = 60
# The kinds of key these tools sign and verify with, for a message.
_KINDS = " or ".join(schemes.get(name).title for name in schemes.known())


class SignerError(Exception):
    pass


def add_arguments(parser: argparse.ArgumentParser, *, certificate: bool = True) -> None:
    parser.add_argument(
        "--key",
        action="append",
        help=f"private key PEM file ({_KINDS}); repeat for one signature per scheme",
    )
    parser.add_argument(
        "--sign-command",
        action="append",
        help="program that signs its standard input with a key held in a KMS or HSM",
    )
    parser.add_argument(
        "--public-key",
        action="append",
        help="public key PEM of the --sign-command key (one per --sign-command, in order)",
    )
    if certificate:
        parser.add_argument(
            "--certificate",
            action="append",
            help="the root's certificate for a signing key (rifttrust certify)",
        )


def command_signer(command: str, public_key_pem: bytes) -> signing.KmsSigner:
    """A signer whose private key is behind ``command``. The scheme, and so
    the size of the answer, is read from the public key."""
    argv = shlex.split(command)
    if not argv:
        raise SignerError("--sign-command names no program")
    try:
        scheme, pem = schemes.read_public_key(public_key_pem)
    except ValueError as e:
        raise SignerError(f"--public-key is not a public key of {_KINDS}: {e}") from e
    size = schemes.get(scheme).signature_bytes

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
        if len(answer) != size:
            try:
                answer = base64.b64decode(answer.strip(), validate=True)
            except (binascii.Error, ValueError):
                answer = b""
        if len(answer) != size or not signing.verify(pem, data, answer):
            # Said as it always was for an Ed25519 key.
            kind = "" if scheme == schemes.DEFAULT else f"{scheme} "
            raise SignerError(
                f"The signing program did not answer with this public key's {kind}signature "
                "of what it was given"
            )
        return answer

    return signing.KmsSigner(sign, pem)


class Checked:
    """How a tool's ``verify`` reads a signature (``check_against``). After
    a call, ``signers`` says which key made each signature: scheme -> key id."""

    def __init__(
        self, roots: list[trust.TrustedKey], role: str, required: tuple[str, ...] = ()
    ) -> None:
        self._roots, self._role, self._required = roots, role, required
        self.signers: dict[str, str] = {}

    def _one(self, data: bytes, part: signing.Part, hint: str | None) -> str:
        scheme = part.alg
        roots = [r for r in self._roots if r.scheme == scheme]
        if not roots:
            raise signing.SignatureRefused(
                "scheme",
                f"carries {_a(scheme)} signature, and --pub holds no {scheme} key to check it "
                "against: give every vendor public key",
            )
        if part.certificate is None:
            for root in trust.ordered(roots, hint):
                if schemes.verify(root.pem, data, part.signature, scheme):
                    return root.key_id
            raise signing.SignatureRefused("signature", _not_trusted(scheme))
        key = hierarchy.read_certificate(part.certificate, self._roots)
        if key.scheme != scheme or not schemes.verify(key.pem, data, part.signature, scheme):
            raise signing.SignatureRefused("signature", _not_trusted(scheme))
        if self._role not in key.roles:
            raise signing.SignatureRefused(
                "role",
                f"was signed with key {key.key_id}, a key for {', '.join(sorted(key.roles))} "
                f"and not for {self._role}",
            )
        return key.key_id

    def __call__(
        self, data: bytes, signature: bytes, certificate: object = None, hint: str | None = None
    ) -> str:
        parts = signing.open_signature(signature, certificate)
        for part in parts:
            if not schemes.is_known(part.alg):
                raise signing.SignatureRefused(
                    "scheme",
                    f"carries a signature of a scheme these tools do not know ({part.alg!s:.40}); "
                    f"they know {', '.join(schemes.known())}",
                )
        # Every signature there is has to hold: this is the vendor reading
        # its own work, and a bad signature beside a good one is a fault.
        signers = {part.alg: self._one(data, part, hint) for part in parts}
        missing = [name for name in self._required if name not in signers]
        if missing:
            raise signing.SignatureRefused(
                "scheme",
                f"has no {' and no '.join(missing)} signature: an installation that requires "
                f"{','.join(self._required)} (RS_SIGNATURE_SCHEMES) refuses it",
            )
        self.signers = signers
        return signers.get(schemes.DEFAULT) or next(iter(signers.values()))

    def said(self) -> str:
        """The signatures of the last document read, for a line of output."""
        return ",".join(f"{scheme}:{key}" for scheme, key in self.signers.items())


def _a(scheme: str) -> str:
    return f"an {scheme}" if scheme[:1] in "aeiou" else f"a {scheme}"


def _not_trusted(scheme: str) -> str:
    if scheme == schemes.DEFAULT:
        return hierarchy.NOT_TRUSTED
    return f"has {_a(scheme)} signature that does not verify against a trusted vendor key"


def required_schemes(text: str | None) -> tuple[str, ...]:
    """What ``--schemes`` asks a verified file to be signed with."""
    if not text:
        return ()
    try:
        return schemes.parse_required(text)
    except ValueError as e:
        raise SignerError(f"--schemes cannot be used: {e}") from e


def public_keys(path: str) -> list[trust.TrustedKey]:
    """The public keys in a PEM file. Raises SignerError where there is none."""
    try:
        with open(path, encoding="utf-8") as fh:
            found = trust._keys(fh.read(), trust.CONFIGURED)  # noqa: SLF001
    except (OSError, UnicodeDecodeError) as e:
        raise SignerError(f"Cannot read {path}: {e}") from e
    if not found:
        raise SignerError(f"{path} holds no public key of {_KINDS}")
    return found


def check_against(public_keys_pem: str, role: str, required: tuple[str, ...] = ()) -> Checked:
    """How a tool's ``verify`` reads a signature: the vendor key's own, or a
    role key's with a certificate one of these vendor keys signed, for
    ``role``; one or several, each held against the keys of its scheme.
    ``required`` names schemes the file must be signed with, as an
    installation's ``RS_SIGNATURE_SCHEMES`` would. It knows no revocation
    list: an installation does."""
    roots = trust._keys(public_keys_pem, trust.CONFIGURED)  # noqa: SLF001
    if not roots:
        raise SignerError(f"--pub holds no public key of {_KINDS}")
    return Checked(roots, role, required)


def own_check(signer: signing.Signer, role: str) -> signing.Check:
    """How a tool checks what it has just signed: one signature of each of
    its keys, each of them good, and a role key endorsed for ``role``."""

    def check(
        data: bytes, signature: bytes, certificate: object = None, hint: str | None = None
    ) -> str:
        parts = signing.open_signature(signature, certificate)
        if sorted(p.alg for p in parts) != sorted(signer.signs_with()):
            raise signing.SignatureRefused(
                "scheme", "does not carry one signature of each signing key"
            )
        for part in parts:
            own = signer.for_scheme(part.alg)
            if own is None or not signing.verify(own.public_key_pem(), data, part.signature):
                raise signing.SignatureRefused("signature", _not_trusted(part.alg))
            if own.certificate is not None:
                roles = json.loads(own.certificate["certificate"]).get("roles", [])
                if role not in roles:
                    raise signing.SignatureRefused(
                        "role",
                        f"was signed with a key endorsed for {', '.join(roles)}, not for {role}",
                    )
        return signer.key_id()

    return check


def own_keys_check(signer: signing.Signer) -> signing.Check:
    """How ``riftlicense activate`` reads the license it is to bind: every
    signature on it is of one of the keys it is about to be signed with
    again."""

    def check(
        data: bytes, signature: bytes, certificate: object = None, hint: str | None = None
    ) -> str:
        for part in signing.open_signature(signature, certificate):
            own = signer.for_scheme(part.alg)
            if own is None or not signing.verify(own.public_key_pem(), data, part.signature):
                raise signing.SignatureRefused("signature", _not_trusted(part.alg))
        return signer.key_id()

    return check


def _from_file(path: str) -> signing.Signer:
    try:
        with open(path, "rb") as fh:
            return signing.LocalSigner.from_pem(fh.read())
    except (OSError, ValueError, TypeError) as e:
        raise SignerError(f"Cannot read the private key {path}: {e}") from e


def _behind(command: str, public_key: str) -> signing.Signer:
    try:
        with open(public_key, "rb") as fh:
            public = fh.read()
    except OSError as e:
        raise SignerError(f"Cannot read {public_key}: {e}") from e
    return command_signer(command, public)


def _listed(value: object) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)  # type: ignore[call-overload]


def load(args: argparse.Namespace) -> signing.Signer:
    """The signer the command line names: one key, or one key per scheme.
    Raises SignerError."""
    files = _listed(getattr(args, "key", None))
    commands = _listed(getattr(args, "sign_command", None))
    publics = _listed(getattr(args, "public_key", None))
    if not files and not commands:
        raise SignerError("Name the signing key: --key, or --sign-command with --public-key")
    if len(commands) != len(publics):
        raise SignerError("--sign-command needs --public-key (one for each, in the same order)")
    found = [_from_file(path) for path in files]
    found += [_behind(command, public) for command, public in zip(commands, publics, strict=True)]
    for path in _listed(getattr(args, "certificate", None)):
        try:
            with open(path, encoding="utf-8") as fh:
                certificate = json.load(fh)
            body = json.loads(certificate["certificate"])
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise SignerError(f"Cannot read the certificate {path}: {e}") from e
        named = body.get("key_id") if isinstance(body, dict) else None
        owner = next((s for s in found if s.key_id() == named), None)
        if owner is None:
            raise SignerError(
                f"The certificate {path} is for key {named}, not the signing key "
                f"({', '.join(s.key_id() for s in found)})"
            )
        owner.certificate = certificate
    if len(found) == 1:
        return found[0]
    try:
        return signing.MultiSigner(found)
    except ValueError as e:
        raise SignerError(
            f"{e}. Give one key for each scheme ({', '.join(schemes.known())})"
        ) from e


def key_ids(signer: signing.Signer) -> str:
    """The id of each key a signer signs with, for a line of output: the one
    id of one Ed25519 key as before, otherwise scheme:id of each."""
    names = signer.signs_with()
    if names == (schemes.DEFAULT,):
        return signer.key_id()
    out = []
    for name in names:
        own = signer.for_scheme(name)
        out.append(f"{name}:{own.key_id() if own else '?'}")
    return ",".join(out)
