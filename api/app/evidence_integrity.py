"""Digests of stored evidence: the proof of a finding (a request and its
answer, ``finding_exchanges``) and what the scan's browser showed
(``finding_screenshots``).

A digest is taken when the evidence is stored and kept beside it with the
name of its algorithm. It is taken again whenever the evidence is read — a
finding's proof opened, a report built — and a difference is said, not
passed over: the row was changed after it was stored.

What a digest covers is what is stored. A request and its answer are masked
(secrets of the scan's own accounts) and cut to size before they are stored
(app/scanning/exchanges.py), so the digest is of the masked, cut text with
the lengths the full texts had — not of the bytes on the wire, which are
not kept. NIST SP 800-115 §7.4 asks that data be protected in storage and
that its handling be recorded; this is the part of that a stored row can
show for itself. Who may change a row at all is the database's to hold
(docs/adr/0011-evidence-integrity.md).

The canonical form is versioned (``v``): a change to what is covered is a
new version, and a row keeps the version it was stored under.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

# The algorithm's name as it is stored beside each digest. SHA-256 (FIPS
# 180-4); the version is of the canonical form below.
ALG = "sha-256/v1"

# Where a digest was taken (``digest_origin``).
AT_CAPTURE = "capture"  # when the scan, the retest or the import stored it
AT_MIGRATION = "migration"  # an older row, hashed as the migration found it

# The columns of one stored exchange a digest covers, in this order.
EXCHANGE_FIELDS = (
    "role",
    "who",
    "method",
    "url",
    "request_headers",
    "request_body",
    "request_body_bytes",
    "request_body_cut",
    "status",
    "response_headers",
    "response_body",
    "response_body_bytes",
    "response_body_cut",
    "elapsed_ms",
    "note",
    "position",
)


def _instant(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC).isoformat(timespec="microseconds")
    return str(value)


def _get(row: Any, name: str) -> Any:
    return row[name] if isinstance(row, Mapping) else getattr(row, name)


def exchange_content(row: Any, finding_id: Any) -> str:
    """The canonical text of one stored exchange: compact JSON, sorted keys.
    ``row`` is the stored row or the columns about to be stored."""
    content: dict[str, Any] = {name: _get(row, name) for name in EXCHANGE_FIELDS}
    content["finding_id"] = str(finding_id)
    content["sent_at"] = _instant(_get(row, "sent_at"))
    content["v"] = 1
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def exchange_digest(row: Any, finding_id: Any) -> str:
    return hashlib.sha256(exchange_content(row, finding_id).encode("utf-8")).hexdigest()


def screenshot_digest(data: bytes) -> str:
    """Of a picture's bytes as they are stored."""
    return hashlib.sha256(bytes(data)).hexdigest()


# How a digest is taken again, by the name stored beside it (``digest_alg``).
# A row is held to the algorithm it names, never to the one this version
# writes; a name that is not here cannot be checked, and is said to be
# unknown (``standing``), not passed off as a row without a digest.
_EXCHANGE_DIGESTS: dict[str, Callable[[Any, Any], str]] = {ALG: exchange_digest}
_PICTURE_DIGESTS: dict[str, Callable[[bytes], str]] = {ALG: screenshot_digest}

# What ``standing`` says of a stored row.
INTACT, CHANGED, NO_DIGEST, UNKNOWN_ALG = "intact", "changed", "no-digest", "unknown-algorithm"


def known_algs() -> tuple[str, ...]:
    """The names of the digests this version can take again."""
    return tuple(sorted(_EXCHANGE_DIGESTS.keys() & _PICTURE_DIGESTS.keys()))


def exchange_intact(row: Any) -> bool | None:
    """Whether a stored exchange is what was stored. None: it has no digest
    (nothing to compare with), or one of a form this version does not know."""
    again = _EXCHANGE_DIGESTS.get(row.digest_alg)
    if not row.digest or again is None:
        return None
    return bool(again(row, row.finding_id) == row.digest)


def screenshot_intact(row: Any) -> bool | None:
    again = _PICTURE_DIGESTS.get(row.digest_alg)
    if not row.digest or again is None:
        return None
    return bool(again(row.data) == row.digest)


def standing(row: Any, intact: bool | None) -> str:
    """In a word, what ``exchange_intact`` or ``screenshot_intact`` found of
    ``row``: a row with a digest of an algorithm this version does not know
    is told from one that has no digest."""
    if intact is None:
        return UNKNOWN_ALG if row.digest and row.digest_alg not in known_algs() else NO_DIGEST
    return INTACT if intact else CHANGED


def sealed(row: Mapping[str, Any], finding_id: Any) -> dict[str, Any]:
    """The columns of an exchange about to be stored, with its digest taken
    now: what every writer of ``finding_exchanges`` stores."""
    out = dict(row)
    out.setdefault("sent_at", None)
    out.setdefault("position", 0)
    out["digest"] = exchange_digest(out, finding_id)
    out["digest_alg"] = ALG
    out["digest_origin"] = AT_CAPTURE
    return out


def sealed_picture(data: bytes) -> dict[str, str]:
    """The digest columns of a screenshot about to be stored."""
    return {"digest": screenshot_digest(data), "digest_alg": ALG, "digest_origin": AT_CAPTURE}


# ── stored reports ───────────────────────────────────────────────────────────


def file_digest(data: bytes | None) -> str:
    """SHA-256 (hex) of a stored file's bytes; "" for none."""
    return hashlib.sha256(bytes(data)).hexdigest() if data is not None else ""


def report_digests(data: bytes, draft: bytes | None) -> dict[str, str]:
    """The digest columns of a report about to be stored: of the document as
    it will be released, and of the rendition marked "Draft"."""
    return {
        "sha256": file_digest(data),
        "draft_sha256": file_digest(draft),
        "digest_origin": AT_CAPTURE,
    }


def file_intact(data: bytes | None, digest: str) -> bool | None:
    """Whether a stored file is the one its digest was taken of. None: there
    is no digest to hold it to."""
    if not digest:
        return None
    return bool(file_digest(data) == digest)
