"""Every format this installation writes with a cryptographic algorithm in it:
the identifier it carries, the algorithms that identifier stands for, and the
place where the reader goes by it (docs/adr/0030-crypto-agility.md).

An algorithm that is to be replaced one day has to be named in the data, and
the reader has to go by the name. Otherwise the day it is replaced, nothing
can tell what was written before from what is written after. This table is
the list of those names. It adds no algorithm: each format still has one
form, except the vendor's signatures, which have two schemes
(app/offline/schemes.py).

The identifiers are taken from the modules that write them, so a changed
constant changes the table, and tests/test_crypto_formats.py holds each
"reader" to a function that exists and refuses an identifier it does not
know. ``python -m app.crypto_formats`` prints the table as it stands in the
decision record.

What is not here has no identifier in the data, and is listed as such in
the record: the digests kept in columns named for their algorithm
(``sha256``), the hash chain of the audit log, and the session token's
signature, which is another module's (app/security.py).
"""

from __future__ import annotations

from dataclasses import dataclass

from app import atrest, crypto, evidence_integrity, installation_key
from app.offline import hierarchy, licensekey, schemes, signing

_DERIVED = "HKDF (SHA-256) from the data key, then AES-256-GCM"
_VENDOR = "; ".join(s.title for s in map(schemes.get, schemes.known()))
_SCHEMES = ", ".join(f"`{name}`" for name in schemes.known())


@dataclass(frozen=True)
class Format:
    name: str  # what is stored or sent
    identifier: str  # as the data carries it …
    carried: str  # … and where in the data
    algorithms: str  # what the identifier stands for
    module: str  # where the reader goes by the identifier …
    reader: str  # … and the function that does
    unknown: str  # what the reader does with an identifier it does not know

    @property
    def where(self) -> str:
        return f"app/{self.module.removeprefix('app.').replace('.', '/')}.py"


FORMATS: tuple[Format, ...] = (
    Format(
        "Stored secret (a sign-in, a token, a second factor's seed)",
        crypto._ENVELOPE.decode(),
        "the start of the value: `rsk1.<key identifier>.`",
        "Fernet: AES-128-CBC with HMAC-SHA-256",
        "app.crypto",
        "decrypt_bytes",
        "refused: written by a later version",
    ),
    Format(
        "Evidence value, bytes",
        atrest.BYTES_MAGIC.decode(),
        "the first four bytes; the key identifier follows",
        _DERIVED,
        "app.atrest",
        "state_of_bytes",
        "counted as unreadable and left as it is",
    ),
    Format(
        "Evidence value, text",
        atrest.TEXT_MAGIC.rstrip("."),
        "the start of the value: `rse1.<key identifier>.`",
        _DERIVED,
        "app.atrest",
        "state_of_text",
        "counted as unreadable and left as it is",
    ),
    Format(
        "Backup file",
        atrest.STREAM_MAGIC.decode(),
        "the first four bytes; the key identifier follows",
        _DERIVED + ", in pieces",
        "app.atrest",
        "decrypt_stream",
        "refused: written by a later version",
    ),
    Format(
        "Digest of stored evidence",
        evidence_integrity.ALG,
        "the column `digest_alg` beside the digest",
        "SHA-256",
        "app.evidence_integrity",
        "standing",
        "said to be of an unknown algorithm; not checked",
    ),
    Format(
        "Vendor signature (bundle, definition package, delta, catalog, license file)",
        signing.SIGNATURE_FORMAT_V2,
        f"`format`, and `alg` on each signature: {_SCHEMES} "
        f"(`{signing.SIGNATURE_FORMAT}` and a bare signature mean `{schemes.ED25519}`)",
        _VENDOR,
        "app.offline.hierarchy",
        "verify_all",
        "refused: upgrade RiftScope first",
    ),
    Format(
        "Role certificate",
        hierarchy.CERT_FORMAT,
        f"`format`, and `alg` for the vendor key's signature (absent means `{schemes.ED25519}`)",
        _VENDOR,
        "app.offline.hierarchy",
        "read_certificate",
        "refused: upgrade RiftScope first",
    ),
    Format(
        "Revocation list",
        hierarchy.LIST_FORMAT,
        f"`format`; signed as a vendor signature (`{signing.WRAPPER_FIELD}`)",
        _VENDOR,
        "app.offline.hierarchy",
        "read_revocations",
        "refused: upgrade RiftScope first",
    ),
    Format(
        "License key (the pasted form of a license)",
        licensekey.KEY_PREFIX,
        "the first four characters, and a version byte inside",
        "Ed25519 (RFC 8032) only: the form has room for one signature of 64 bytes",
        "app.offline.licensekey",
        "decode_license",
        "refused: a newer kind of key",
    ),
    Format(
        "Statement signed by the installation (audit checkpoint, report manifest, risk acceptance)",
        installation_key.ALG,
        "`alg` inside the signed text",
        "Ed25519 (RFC 8032); the reader also checks "
        + ", ".join(a for a in installation_key.known_algs() if a != installation_key.ALG),
        "app.installation_key",
        "problem",
        "refused: upgrade RiftScope first",
    ),
)


def table() -> str:
    """The table as Markdown, as the decision record prints it."""
    lines = [
        "| Format | Identifier in the data | Algorithms | Where the reader goes by it "
        "| An identifier it does not know |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {f.name} | `{f.identifier}`: {f.carried} | {f.algorithms} "
        f"| `{f.where}`, `{f.reader}` | {f.unknown} |"
        for f in FORMATS
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    print(table())
