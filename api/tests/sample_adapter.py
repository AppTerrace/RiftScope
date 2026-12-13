"""A sample engine adapter: the worked example of docs/plugin-contract.md,
part 2, and what tests/test_engine_contract.py registers.

It is the smallest thing that keeps the adapter contract
(app/scanning/engine_contract.py). Its "engine" is a few lines in this
process: it asks the target for the addresses it was handed and reports the
ones whose answer holds a marker. Everything it sends goes to the proxy it
was given, named in full, and to nothing else: that is the one way to the
target the contract allows.

It has no stored name (``engine = None``): the database holds engine names
as an enum, and a new one is a schema migration. So core runs it behind the
same proxy and limits as Nuclei and ZAP, hands its findings to whoever asked
for the results, and stores none of them.
"""

from __future__ import annotations

import http.client
from collections.abc import Callable
from urllib.parse import urlsplit

from app.enums import Confidence, Severity
from app.scanning.engine_contract import CONTRACT
from app.scanning.engines import EngineResult
from app.scanning.normalize import RawFinding

MARKER = b"sample-marker"


class SampleAdapter:
    contract = CONTRACT
    engine = None  # no stored name: its findings are not stored

    def __init__(self, *, method: str = "GET", heeds_halt: bool = True) -> None:
        self.method = method
        self.heeds_halt = heeds_halt
        self.given: dict = {}

    def is_available(self) -> bool:
        return True

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int | None = None,
        halt_check: Callable[[], bool] | None = None,
        on_progress: Callable[[dict], None] | None = None,
        auth_headers: dict[str, str] | None = None,
        rate_limit: int | None = None,
        urls: list[str] | None = None,
        excluded_paths: tuple[str, ...] = (),
        user_agent: str | None = None,
        allow_unsafe_methods: bool = False,
        request_timeout: float | None = None,
        severity_floor: Severity | None = None,
    ) -> EngineResult:
        self.given = {k: v for k, v in locals().items() if k != "self"}
        proxy = urlsplit(proxy_url)
        findings: list[RawFinding] = []
        asked = failed = 0
        detail = ""
        for address in [base_url.rstrip("/") + "/status", *(urls or [])]:
            if self.heeds_halt and halt_check is not None and halt_check():
                detail = "stopped by the kill switch"
                break
            asked += 1
            # To the proxy, with the address written out in full: the form a
            # forward proxy is asked in. No setting of this process can send
            # the request another way.
            connection = http.client.HTTPConnection(
                proxy.hostname or "", proxy.port, timeout=request_timeout or 5
            )
            try:
                connection.request(
                    self.method,
                    address,
                    headers={"User-Agent": user_agent or "sample", **(auth_headers or {})},
                )
                answer = connection.getresponse()
                body = answer.read(65536)
            except OSError:
                failed += 1
                continue
            finally:
                connection.close()
            if on_progress is not None:
                on_progress({"requests": asked})
            if answer.status != 200:
                failed += 1
            elif MARKER in body:
                findings.append(
                    RawFinding(
                        title="The sample marker is served",
                        description="The answer holds the marker the sample engine looks for.",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        cwe="CWE-200",
                        owasp_category="",
                        cvss_vector="",
                        endpoint=urlsplit(address).path or "/",
                        param="sample-marker",
                        evidence=f"Matched at {address}",
                    )
                )
        return EngineResult(
            self.engine,
            True,
            findings,
            detail or f"{asked} address(es) asked",
            asked,
            errors=failed,
        )
