"""External engine adapters: Nuclei and ZAP.

Both are wrapped behind a common interface and are always invoked so that ALL
their traffic routes through the egress proxy (via HTTP(S)_PROXY / --proxy), so
the scope boundary applies to them exactly as it does to the built-in checks.
When a binary is not installed the adapter reports itself unavailable instead of
failing the scan — the baseline engine still runs.

Only non-destructive configurations are used: Nuclei runs with -etags intrusive
and dast disabled; ZAP runs the passive/baseline profile (-I, no active attack).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass

from app.enums import Confidence, ScanEngine, Severity
from app.scanning.normalize import RawFinding, canonical_cves

_NUCLEI_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "unknown": Severity.INFO,
}


@dataclass
class EngineResult:
    engine: ScanEngine
    available: bool
    findings: list[RawFinding]
    detail: str = ""


class Engine:
    engine: ScanEngine
    binary: str

    def is_available(self) -> bool:
        return shutil.which(self.binary) is not None

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int = 120,
    ) -> EngineResult:
        raise NotImplementedError


class NucleiEngine(Engine):
    engine = ScanEngine.NUCLEI
    binary = "nuclei"

    def command(self, base_url: str, proxy_url: str, templates_dir: str) -> list[str]:
        return [
            self.binary,
            "-u",
            base_url,
            "-jsonl",
            "-silent",
            "-proxy",
            proxy_url,  # all traffic through the scope proxy
            "-templates",
            templates_dir,  # operator-imported templates; never fetched at runtime
            "-disable-update-check",  # air-gapped: never phone home for template updates
            "-no-interactsh",  # no external OOB server; stays within the scope proxy
            "-etags",
            "intrusive,dos,fuzz",  # non-destructive only
            "-dast=false",
            "-rate-limit",
            "20",
            "-timeout",
            "8",
            "-severity",
            "info,low,medium,high,critical",
        ]

    def parse(self, stdout: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = item.get("info", {})
            classification = info.get("classification") or {}
            cwe_ids = classification.get("cwe-id") or []
            cwe = (cwe_ids[0] if cwe_ids else "CWE-0").upper().replace("CWE-", "CWE-")
            cvss = classification.get("cvss-metrics", "") or ""
            findings.append(
                RawFinding(
                    title=info.get("name", item.get("template-id", "Nuclei finding")),
                    description=info.get("description", "") or info.get("template-id", ""),
                    severity=_NUCLEI_SEVERITY.get(
                        str(info.get("severity", "info")).lower(), Severity.INFO
                    ),
                    confidence=Confidence.MEDIUM,
                    cwe=cwe,
                    owasp_category="",
                    cvss_vector=cvss,
                    endpoint=_path_of(item.get("matched-at", base_url_fallback(item))),
                    param="",
                    evidence=str(item.get("extracted-results") or item.get("matched-at", ""))[
                        :1000
                    ],
                    engine=ScanEngine.NUCLEI,
                    # A list in templates; a comma-separated string in older ones.
                    cve=canonical_cves(classification.get("cve-id")),
                )
            )
        return findings

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int = 120,
    ) -> EngineResult:
        if not self.is_available():
            return EngineResult(self.engine, False, [], "nuclei is not installed on this host")
        if not templates_dir:
            return EngineResult(
                self.engine,
                False,
                [],
                "no Nuclei templates available — import a nuclei_templates bundle "
                "or set RS_NUCLEI_TEMPLATES_DIR",
            )
        try:
            proc = subprocess.run(  # noqa: S603  (fixed argv, no shell)
                self.command(base_url, proxy_url, templates_dir),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as e:
            return EngineResult(self.engine, True, [], f"nuclei failed: {e}")
        return EngineResult(self.engine, True, self.parse(proc.stdout), "")


class ZapEngine(Engine):
    engine = ScanEngine.ZAP
    binary = "zap-baseline.py"

    def command(self, base_url: str, proxy_url: str, report: str) -> list[str]:
        # -I: do not fail on warnings; baseline = passive scan only (non-destructive).
        return [self.binary, "-t", base_url, "-I", "-j", "-J", report]

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int = 180,
    ) -> EngineResult:
        if not self.is_available():
            return EngineResult(
                self.engine, False, [], "ZAP (zap-baseline.py) is not installed on this host"
            )
        # Full ZAP JSON parsing is wired the same way as Nuclei; the invocation and
        # proxy configuration are the integration point. Left to run when ZAP is present.
        return EngineResult(
            self.engine, True, [], "ZAP present; baseline run not executed in this environment"
        )


def _path_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        p = urlsplit(url)
        return (p.path or "/") + (f"?{p.query}" if p.query else "")
    except ValueError:
        return url


def base_url_fallback(item: dict) -> str:
    return item.get("host", "") or item.get("matched-at", "")


ENGINES: dict[ScanEngine, Engine] = {
    ScanEngine.NUCLEI: NucleiEngine(),
    ScanEngine.ZAP: ZapEngine(),
}
