"""Ownership verification.

Three deterministic methods prove a tester is allowed to assess a target:

  - dns_txt:       a TXT record at _riftscope.<hostname> contains the token.
  - well_known:    GET <origin>/.well-known/riftscope-challenge.txt == token.
  - signed_letter: a signed authorization letter is uploaded, then a Lead or
                   Admin reviews and approves it.

The DNS resolver and HTTP fetcher are injected so this is deterministic and
testable without network access. None of this sends traffic to the target's
application surface; it reads a DNS record or a single static challenge file the
owner places, which is itself a proof of control.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

TOKEN_PREFIX = "riftscope-site-verification="  # noqa: S105  (public challenge marker, not a secret)
DNS_LABEL = "_riftscope"
WELL_KNOWN_PATH = "/.well-known/riftscope-challenge.txt"


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(24)


def dns_record_name(hostname: str) -> str:
    return f"{DNS_LABEL}.{hostname}"


def well_known_url(base_url: str) -> str:
    parts = urlsplit(base_url)
    return f"{parts.scheme}://{parts.netloc}{WELL_KNOWN_PATH}"


@dataclass
class CheckResult:
    ok: bool
    detail: str


class DnsResolver(Protocol):
    def txt_records(self, name: str) -> list[str]: ...


class HttpFetcher(Protocol):
    def get_text(self, url: str) -> tuple[int, str]: ...


class DnspythonResolver:
    def txt_records(self, name: str) -> list[str]:
        import dns.resolver  # imported lazily so tests need no network stack

        try:
            answers = dns.resolver.resolve(name, "TXT", lifetime=5.0)
        except Exception:
            return []
        out: list[str] = []
        for rdata in answers:
            # TXT values arrive as one or more quoted strings; join and strip quotes.
            out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
        return out


class HttpxFetcher:
    def get_text(self, url: str) -> tuple[int, str]:
        import httpx

        try:
            # No redirects: the challenge must live at the exact path on the origin.
            resp = httpx.get(url, timeout=5.0, follow_redirects=False)
        except httpx.HTTPError as e:
            return 0, str(e)
        return resp.status_code, resp.text[:4096]


def check_dns_txt(hostname: str, token: str, resolver: DnsResolver) -> CheckResult:
    name = dns_record_name(hostname)
    records = resolver.txt_records(name)
    if any(token in r for r in records):
        return CheckResult(True, f"Found matching TXT record at {name}")
    if records:
        return CheckResult(False, f"{name} has TXT records but none contain the token")
    return CheckResult(False, f"No TXT record found at {name}")


def check_well_known(base_url: str, token: str, fetcher: HttpFetcher) -> CheckResult:
    url = well_known_url(base_url)
    status, body = fetcher.get_text(url)
    if status == 0:
        return CheckResult(False, f"Could not fetch {url}: {body}")
    if status != 200:
        return CheckResult(False, f"{url} returned HTTP {status}")
    if token in body.strip():
        return CheckResult(True, f"Challenge file at {url} matches")
    return CheckResult(False, f"{url} did not contain the token")


# Default implementations; tests swap these out.
default_resolver: DnsResolver = DnspythonResolver()
default_fetcher: HttpFetcher = HttpxFetcher()
