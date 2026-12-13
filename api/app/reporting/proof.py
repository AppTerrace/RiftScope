"""A finding's kept requests and answers as the reports carry and print them.

What is kept is masked before it is stored (app/scanning/exchanges.py); here
it is only laid out: a request and its answer as the text a person reads, and
— for paper — cut to a length a page can hold.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app import evidence_integrity
from app.reporting.i18n import t

# How much of a kept request and of its answer a printed report shows; the
# JSON export and the application show all that was kept.
PRINTED_REQUEST_LINES = 28
PRINTED_ANSWER_LINES = 44
PRINTED_LINE = 220


def printed(text: str, most: int) -> str:
    """``text`` as a printed report shows it: its first ``most`` lines, long
    lines cut, and a last line saying how much was left out."""
    lines = text.split("\n")
    shown = [line if len(line) <= PRINTED_LINE else line[:PRINTED_LINE] + " …" for line in lines]
    if len(shown) > most:
        shown = [*shown[:most], f"… {len(lines) - most} more line(s) kept, not printed"]
    return "\n".join(shown)


def exchange_dict(row: Any) -> dict:
    """A kept exchange as the reports carry it: its parts, and the request
    and the answer each as the text a person reads."""
    request = f"{row.method} {row.url}"
    for name, value in row.request_headers or []:
        request += f"\n{name}: {value}"
    if row.request_body:
        request += f"\n\n{row.request_body}"
        if row.request_body_cut:
            request += f"\n… cut: {row.request_body_bytes} bytes were sent"
    answer = f"HTTP {row.status}"
    for name, value in row.response_headers or []:
        for line in str(value).split("\n"):
            answer += f"\n{name}: {line}"
    if row.response_body:
        answer += f"\n\n{row.response_body}"
        if row.response_body_cut:
            answer += f"\n… cut: the answer was {row.response_body_bytes} characters long"
    return {
        "role": row.role,
        "who": row.who,
        "method": row.method,
        "url": row.url,
        "status": row.status,
        "note": row.note,
        "elapsed_ms": row.elapsed_ms,
        "request": request,
        "answer": answer,
        "at": row.created_at.isoformat() if row.created_at else None,
        # When it was sent (None: not recorded), the digest taken when it
        # was stored, and whether the row still matches it (None: it has no
        # digest to be held to).
        "sent_at": row.sent_at.isoformat() if row.sent_at else None,
        "digest": row.digest,
        "digest_alg": row.digest_alg,
        "digest_origin": row.digest_origin,
        "intact": evidence_integrity.exchange_intact(row),
    }


def integrity_line(kept: dict, lang: str) -> str:
    """What a printed report says under a kept request about the record
    itself: when it was sent, its digest, and — where the stored record no
    longer matches that digest — that it does not. "" where there is
    nothing to say (a report built from data of before digests)."""
    parts = []
    if kept.get("sent_at"):
        try:
            when = datetime.fromisoformat(kept["sent_at"]).astimezone(UTC)
            parts.append(t(lang, "proof.sent", when=when.strftime("%Y-%m-%d %H:%M:%S UTC")))
        except ValueError:
            pass
    if kept.get("digest"):
        key = (
            "proof.digest_migrated" if kept.get("digest_origin") == "migration" else "proof.digest"
        )
        parts.append(t(lang, key, digest=kept["digest"]))
    if kept.get("intact") is False:
        parts.append(t(lang, "proof.changed"))
    return " · ".join(parts)
