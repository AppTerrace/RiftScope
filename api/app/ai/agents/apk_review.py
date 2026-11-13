"""APK code review agent — proposes findings from an app's decompiled code.

The deep analysis of an APK (app/apk/pipeline.py) decompiles it and keeps a
bounded choice of the app's own code with the analysis: the files with the most
security-relevant code, cut to the lines around it, numbered, secrets masked.
This agent reads those excerpts and proposes vulnerabilities, each tied to a
file and a line.

Like every agent it only proposes. A person reads the proposal in the AI
Console; approving it files the findings with the app's target, where they are
triaged like any other.

Decompiled code is the most hostile input an agent gets: an app's author
controls every string and comment in it. It goes to a model only inside the
data fences (app/ai/prompts.py), and what the model says about it is checked
against what was actually sent: a finding in a file that was not shown is
dropped, and the evidence stored is the line from our copy of the code, not
the model's quotation of it.
"""

from __future__ import annotations

import bisect
import hashlib
import re
import uuid
from collections import Counter

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, undefer

from app import audit
from app.ai.agents.base import Agent, AgentError, AgentInput, lock_row
from app.ai.redaction import redact
from app.ai.types import AgentKind
from app.config import get_settings
from app.enums import Confidence, ScanEngine, Severity
from app.models import ApkAnalysis
from app.rbac import Permission
from app.scanning.normalize import RawFinding

TEST_CLASS = "apk_ai_review"
MAX_FINDINGS = 60
# Code per model call: what one answer can reasonably be about.
BATCH_CHARS = 24_000
_FILE_LABEL = "file "
_CWE = re.compile(r"(?i)cwe-(\d{1,5})")
_NUMBERED = re.compile(r"^\s*(\d+): (.*)$", re.MULTILINE)
# One row of an excerpt (app/apk/decompile.py writes them): "   12: code".
_ROW = re.compile(r"^\s*(\d+): ?(.*)$")


class CodeFinding(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    cwe: str = Field(default="", max_length=20)
    file: str = Field(min_length=1, max_length=400)
    line: int | None = Field(default=None, ge=1, le=10_000_000)
    description: str = Field(default="", max_length=3000)
    evidence: str = Field(default="", max_length=1500)
    remediation: str = Field(default="", max_length=2000)

    @field_validator("cwe")
    @classmethod
    def _cwe(cls, v: str) -> str:
        m = _CWE.search(v or "")
        return f"CWE-{int(m.group(1))}" if m else ""


class ApkReviewOut(BaseModel):
    findings: list[CodeFinding] = Field(default_factory=list, max_length=MAX_FINDINGS)
    rationale: str = Field(default="", max_length=2000)
    # Set here, not by the model: how much was read, and what was left out.
    files_reviewed: int = 0
    dropped: int = 0
    partial: str = Field(default="", max_length=500)


# The built-in proposer: what can be said about a line of code with certainty
# enough to put in front of a person. (id, title, severity, CWE, pattern,
# what it means, what to do.)
_RULES: tuple[tuple[str, str, Severity, str, re.Pattern[str], str, str], ...] = tuple(
    (rid, title, sev, cwe, re.compile(pattern), meaning, fix)
    for rid, title, sev, cwe, pattern, meaning, fix in (
        (
            "trust-all",
            "Certificate validation is overridden",
            Severity.HIGH,
            "CWE-295",
            r"checkServerTrusted\s*\([^)]*\)\s*(?:throws [\w., ]+)?\s*\{\s*\}",
            "A TrustManager whose checkServerTrusted does nothing accepts any certificate, so "
            "anyone on the network path can read and change the app's traffic.",
            "Remove the custom TrustManager and use the platform's. To trust a private CA, "
            "declare it in the network security configuration.",
        ),
        (
            "hostname-all",
            "Host name verification is switched off",
            Severity.HIGH,
            "CWE-297",
            r"ALLOW_ALL_HOSTNAME_VERIFIER|verify\s*\([^)]*\)\s*\{\s*return true;",
            "A HostnameVerifier that always answers true accepts a valid certificate for any "
            "other site as this server's.",
            "Remove the custom HostnameVerifier; the default one checks the name.",
        ),
        (
            "ssl-error-proceed",
            "WebView continues after a TLS error",
            Severity.HIGH,
            "CWE-295",
            r"onReceivedSslError[\s\S]{0,400}?\.proceed\(\)",
            "Calling proceed() in onReceivedSslError loads the page although its certificate "
            "failed validation.",
            "Call handler.cancel() and show an error instead.",
        ),
        (
            "js-interface",
            "A JavaScript bridge is exposed to WebView content",
            Severity.MEDIUM,
            "CWE-749",
            r"addJavascriptInterface\s*\(",
            "addJavascriptInterface lets any page the WebView loads call the object's "
            "@JavascriptInterface methods. If the WebView can load content the app does not "
            "control, that content runs those methods.",
            "Load only the app's own content in this WebView, or remove the bridge; check "
            "the origin inside each exposed method.",
        ),
        (
            "webview-file-access",
            "WebView may read local files from page content",
            Severity.MEDIUM,
            "CWE-200",
            r"setAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true",
            "With file access from file URLs enabled, a page loaded from a file can read "
            "other local files, the app's private ones included.",
            "Leave these settings off (their default since API 16) and serve local content "
            "through WebViewAssetLoader.",
        ),
        (
            "weak-cipher",
            "A broken or weak cipher is used",
            Severity.MEDIUM,
            "CWE-327",
            r"Cipher\.getInstance\(\s*\"(?:DES|DESede|RC4|ARCFOUR|Blowfish|AES/ECB|AES\")",
            "DES, 3DES and RC4 are broken, and AES in ECB mode (the default when no mode is "
            "named) shows which blocks of the plaintext repeat.",
            "Use AES/GCM/NoPadding with a random nonce per message.",
        ),
        (
            "weak-hash",
            "MD5 or SHA-1 is used",
            Severity.LOW,
            "CWE-328",
            r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"",
            "MD5 and SHA-1 are not collision-resistant. That matters where the hash protects "
            "integrity, a signature or a password.",
            "Use SHA-256 for integrity, and a password hash (Argon2, bcrypt) for passwords.",
        ),
        (
            "sql-concat",
            "A SQL statement is built from text",
            Severity.MEDIUM,
            "CWE-89",
            r"(?:rawQuery|execSQL)\s*\(\s*(?:\"[^\"\n]*\"\s*\+|[A-Za-z_]\w*\s*\+|String\.format)",
            "A query assembled by joining strings takes whatever is in those strings as SQL. "
            "If any of it comes from outside the app — an intent, a deep link, a server — it "
            "is SQL injection.",
            "Pass the values as selection arguments (the ? placeholders) instead.",
        ),
        (
            "exec",
            "A system command is run",
            Severity.MEDIUM,
            "CWE-78",
            r"Runtime\.getRuntime\(\)\.exec\s*\(|new ProcessBuilder\s*\(",
            "Running a command with arguments that come from outside the app executes what "
            "the sender chose.",
            "Avoid shell commands; where one is needed, pass a fixed argument array and "
            "validate every value that goes into it.",
        ),
        (
            "dynamic-code",
            "Code is loaded at run time",
            Severity.MEDIUM,
            "CWE-494",
            r"new (?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)\s*\(",
            "Code loaded from a file or a download runs with the app's permissions. If "
            "another app or the network can change that file, it runs their code.",
            "Load code only from the app's private, non-writable storage, and verify its "
            "signature before loading.",
        ),
        (
            "world-readable",
            "A file or preference is world-readable or world-writable",
            Severity.MEDIUM,
            "CWE-732",
            r"MODE_WORLD_(?:READABLE|WRITEABLE)",
            "MODE_WORLD_READABLE and MODE_WORLD_WRITEABLE open the file to every app on "
            "the device.",
            "Use MODE_PRIVATE and share data through a content provider with permissions.",
        ),
        (
            "insecure-random",
            "java.util.Random is used where a secret may be generated",
            Severity.LOW,
            "CWE-330",
            r"new Random\s*\(",
            "java.util.Random is predictable. A token, key, nonce or password made from it "
            "can be guessed.",
            "Use java.security.SecureRandom for anything that must not be guessed.",
        ),
        (
            "log-secret",
            "A credential may be written to the log",
            Severity.LOW,
            "CWE-532",
            r"Log\.[dviwe]\s*\([^;\n]*(?i:password|passwd|token|secret|api[_-]?key)",
            "Log output is readable through adb and, on older Android versions, by other "
            "apps. A password or token written there is disclosed.",
            "Do not log credentials; strip logging from release builds.",
        ),
        (
            "cleartext-url",
            "A cleartext HTTP URL is used",
            Severity.LOW,
            "CWE-319",
            r"\"http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.|www\.w3\.org)[^\"\s]{4,}\"",
            "Traffic to an http:// address is not encrypted: anyone on the network path can "
            "read and change it.",
            "Use https:// and forbid cleartext in the network security configuration.",
        ),
    )
)


# What changes in a line of decompiled code from one build to the next without
# the code changing: the names an obfuscator hands out (one or two characters,
# or jadx's stand-ins for them — C0007g, f12a), and the spacing.
_RENAMED = re.compile(r"\b(?:[A-Za-z_$][A-Za-z0-9_$]?|[A-Za-z]{1,2}\d+[A-Za-z]*)\b")
_SPACE = re.compile(r"\s+")


def _flagged_line(f: dict) -> str:
    """The code of the line a finding points at, from its evidence (rows of
    "number: code" written by :meth:`ApkReviewAgent.finalize` from our own
    copy of the file). "" when the finding could not be placed on a line."""
    line = f.get("line")
    if not isinstance(line, int):
        return ""
    for row in str(f.get("evidence", "")).split("\n"):
        m = _ROW.match(row)
        if m and int(m.group(1)) == line:
            return m.group(2)
    return ""


def finding_key(f: dict) -> str:
    """What makes an approved finding the same finding in the next build: its
    weakness, and the code it was found in with what an obfuscator changes
    taken out. Not the file's path — R8 renames a2/b.java to a2/c.java between
    two builds of the same code — and not the title alone, which two places in
    one file can share. A finding that could not be placed on a line has only
    its title to go by."""
    cwe = f.get("cwe") or "cwe"
    code = _flagged_line(f)
    if code:
        text = _SPACE.sub(" ", _RENAMED.sub("_", code)).strip()
    else:
        text = "title:" + re.sub(r"[^a-z0-9]+", "-", str(f.get("title", "")).lower()).strip("-")
    digest = hashlib.sha256(f"{cwe}\x00{text}".encode()).hexdigest()[:16]
    return f"ai-review:{cwe}:{digest}"[:200]


def _path(label: str) -> str:
    return label[len(_FILE_LABEL) :] if label.startswith(_FILE_LABEL) else label


class _Code:
    """The code of a numbered excerpt as it was written: the same lines without
    the number in front of each, so that a rule can match code that runs over
    several lines — jadx puts the braces of an empty method on two — and still
    say which line it found it on."""

    def __init__(self, excerpt: str) -> None:
        self.numbers: list[int | None] = []
        self.lines: list[str] = []
        for row in excerpt.split("\n"):
            m = _ROW.match(row)
            # A row with no number is the mark of lines left out. It stays, so
            # that nothing matches across the gap as if the code were joined.
            self.numbers.append(int(m.group(1)) if m else None)
            self.lines.append(m.group(2) if m else row.strip())
        self.text = "\n".join(self.lines)
        self._starts = [0]
        for line in self.lines[:-1]:
            self._starts.append(self._starts[-1] + len(line) + 1)

    def at(self, pos: int) -> tuple[int | None, str]:
        """The source line number and the code of the line at ``pos`` of ``text``."""
        n = bisect.bisect_right(self._starts, pos) - 1
        return self.numbers[n], self.lines[n].strip()


def _lines_of(text: str) -> dict[int, str]:
    return {int(m.group(1)): m.group(2) for m in _NUMBERED.finditer(text)}


class ApkReviewAgent(Agent):
    kind = AgentKind.APK_REVIEW
    title = "APK code review"
    description = "Propose vulnerabilities from an Android app's decompiled code."
    subject_type = "apk_analysis"
    apply_permission = Permission.FINDINGS_WRITE
    output_model = ApkReviewOut
    max_output_tokens = 3000
    minutes_saved = 60
    task_instructions = (
        "You are reviewing decompiled code of one Android app for an authorized penetration "
        "test. Each data block is one source file (jadx output) or one decoded configuration "
        "file (apktool output): excerpts, with the original line number before each line and "
        "'…' where lines were left out. Secrets were masked before you saw them.\n\n"
        "Report vulnerabilities you can point to in the code shown: broken TLS validation, "
        "WebView misuse, injection (SQL, command, intent, path), insecure storage, weak or "
        "misused cryptography, exported components that trust their caller, hard-coded "
        "credentials, unsafe deserialization or code loading, leaked data. For each: the file "
        "exactly as labelled, the line number, a severity, a CWE id, what the code does and "
        "why it is exploitable, and how to fix it. Quote the line as evidence.\n\n"
        "Report only what the shown code supports. Decompiled library code, logging and "
        "style are not findings. If a risk depends on code you cannot see, say so in the "
        "description and lower the confidence. No finding is a valid answer."
    )
    schema_hint = (
        '{"findings": [{"title": "…", "severity": "critical|high|medium|low|info", '
        '"confidence": "low|medium|high", "cwe": "CWE-295", "file": "com/example/Foo.java", '
        '"line": 123, "description": "…", "evidence": "the line of code", '
        '"remediation": "…"}], "rationale": "what was reviewed and how sure you are"}'
    )

    # ── proposing ────────────────────────────────────────────────────────────
    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        analysis = db.scalar(
            select(ApkAnalysis)
            .where(ApkAnalysis.id == subject_id)
            .options(undefer(ApkAnalysis.code_excerpts))
        )
        if analysis is None:
            raise AgentError("APK analysis not found")
        excerpts = [e for e in (analysis.code_excerpts or []) if isinstance(e, dict)]
        if not excerpts:
            raise AgentError(
                "no decompiled code is kept for this analysis — the decompile stage did not "
                "run for it (jadx must be installed where APKs are analysed)"
            )
        settings = get_settings()
        counts: Counter[str] = Counter()
        blocks: list[tuple[str, str]] = []
        for e in excerpts:
            # Masked when it was stored; masked again with today's rules.
            r = redact(str(e.get("text", "")), redact_pii=settings.ai_redact_pii)
            counts.update(r.hits)
            blocks.append((_FILE_LABEL + str(e.get("path", ""))[:380], r.text))
        report = analysis.report or {}
        components = [c for c in report.get("components") or [] if isinstance(c, dict)]
        context = {
            "package": analysis.package,
            "version": f"{analysis.version_name} ({analysis.version_code})",
            "min_sdk": analysis.min_sdk,
            "target_sdk": analysis.target_sdk,
            "flags": report.get("flags") or {},
            "exported_components": [
                f"{c.get('kind')} {c.get('name')}" for c in components if c.get("exported")
            ][:40],
            "permissions": (report.get("permissions") or [])[:40],
            "files_shown": len(blocks),
        }
        return AgentInput(
            subject_id=analysis.id,
            project_id=analysis.project_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
        )

    def batches(self, inp: AgentInput) -> list[AgentInput]:
        groups: list[list[tuple[str, str]]] = [[]]
        size = 0
        for label, text in inp.data_blocks:
            if groups[-1] and size + len(text) > BATCH_CHARS:
                groups.append([])
                size = 0
            groups[-1].append((label, text))
            size += len(text)
        return [
            AgentInput(
                subject_id=inp.subject_id,
                project_id=inp.project_id,
                data_blocks=group,
                context={**inp.context, "files_shown": len(group)},
            )
            for group in groups
            if group
        ]

    def merge(self, parts: list[dict], inp: AgentInput, *, total: int, stopped: str = "") -> dict:
        findings: list[dict] = []
        for part in parts:
            findings.extend(part.get("findings") or [])
        rationale = " ".join(p.get("rationale", "") for p in parts if p.get("rationale"))
        partial = ""
        if len(parts) < total:
            partial = (
                f"{len(parts)} of {total} parts of the code were reviewed"
                + (f": {stopped}" if stopped else "")
            )[:500]
        return {
            "findings": findings[:MAX_FINDINGS],
            "rationale": rationale[:2000],
            "partial": partial,
        }

    def heuristic(self, inp: AgentInput) -> dict:
        findings: list[dict] = []
        for label, text in inp.data_blocks:
            source = _Code(text)
            for _rid, title, severity, cwe, pattern, meaning, fix in _RULES:
                m = pattern.search(source.text)
                if m is None:
                    continue
                line, code = source.at(m.start())
                findings.append(
                    {
                        "title": title,
                        "severity": severity.value,
                        # A pattern on one line: it says where to look.
                        "confidence": Confidence.LOW.value,
                        "cwe": cwe,
                        "file": _path(label),
                        "line": line,
                        "description": meaning,
                        "evidence": code[:1500],
                        "remediation": fix,
                    }
                )
        findings.sort(key=lambda f: (list(Severity).index(Severity(f["severity"])), f["file"]))
        return {
            "findings": findings[:MAX_FINDINGS],
            "rationale": (
                "Pattern rules over the chosen excerpts (the built-in proposer; no model "
                "read this code). Each match is a place to look, not a confirmed weakness."
            ),
        }

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        shown = {_path(label): text for label, text in inp.data_blocks}
        kept: list[dict] = []
        seen: set[tuple[str, str, int | None]] = set()
        dropped = 0
        for f in payload.get("findings") or []:
            path = str(f.get("file", "")).strip().lstrip("/")
            text = shown.get(path)
            if text is None:
                dropped += 1  # about a file that was not shown: not ours to file
                continue
            key = (path, str(f.get("title", "")).lower(), f.get("line"))
            if key in seen:
                continue
            seen.add(key)
            lines = _lines_of(text)
            line = f.get("line")
            if isinstance(line, int) and line in lines:
                # Our copy of the code is the evidence, not the model's quotation.
                around = [n for n in (line - 1, line, line + 1) if n in lines]
                f["evidence"] = "\n".join(f"{n}: {lines[n].rstrip()}" for n in around)[:1500]
            else:
                f["line"] = None
                f["confidence"] = Confidence.LOW.value  # it could not be placed
            f["file"] = path
            kept.append(f)
        payload["findings"] = kept[:MAX_FINDINGS]
        payload["files_reviewed"] = len(shown)
        payload["dropped"] = dropped
        return payload

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        findings = payload.get("findings") or []
        by = Counter(f["severity"] for f in findings)
        counts = ", ".join(f"{by[s.value]} {s.value}" for s in Severity if by.get(s.value))
        n = len(findings)
        app = inp.context.get("package", "the app")
        title = (
            f"{n} finding{'' if n == 1 else 's'} proposed in {app}"
            if n
            else f"Nothing to report in {app}"
        )
        summary = f"{payload.get('files_reviewed', 0)} files read" + (
            f"; {counts}" if counts else ""
        )
        if payload.get("partial"):
            summary += f". Incomplete: {payload['partial']}"
        if payload.get("dropped"):
            summary += f". {payload['dropped']} about files that were not shown were left out"
        rationale = str(payload.get("rationale", "") or "")
        return title, f"{summary}. {rationale}".strip()

    # ── applying ─────────────────────────────────────────────────────────────
    def apply(self, db: Session, proposal, actor) -> str:
        from app.apk import service as apk_service  # imports the scan runner

        analysis: ApkAnalysis | None = lock_row(db, ApkAnalysis, proposal.subject_id)
        if analysis is None:
            raise AgentError("the APK analysis no longer exists")
        by = f"{proposal.model} ({proposal.mode})" if proposal.model else proposal.mode
        raw: list[RawFinding] = []
        for f in proposal.proposed.get("findings") or []:
            where = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
            raw.append(
                RawFinding(
                    title=str(f["title"])[:300],
                    description=(
                        f"{f.get('description', '')}\n\n"
                        f"From a review of the app's decompiled code by {by}, approved by "
                        f"{actor.name or actor.email}."
                    ).strip(),
                    severity=Severity(f["severity"]),
                    confidence=Confidence(f.get("confidence") or Confidence.MEDIUM.value),
                    cwe=f.get("cwe") or "CWE-0",
                    owasp_category="",
                    cvss_vector="",
                    # Where it is (the file, the line) is evidence, not identity:
                    # both change with every build of unchanged code. It heads
                    # the evidence, which is refreshed each time it is seen.
                    endpoint=f"apk://{analysis.package}/code"[:2048],
                    param=finding_key(f),
                    evidence=f"{where}\n{f.get('evidence', '')}".strip()[:4000],
                    engine=ScanEngine.APK,
                    test_class=TEST_CLASS,
                    remediation=str(f.get("remediation", "")),
                )
            )
        new, reopened = apk_service.extend(
            db,
            analysis,
            TEST_CLASS,
            raw,
            complete=True,
            # A review reads a choice of the code. What it does not report is
            # not thereby fixed.
            sampled=True,
            detail="",
            notes=[
                f"{proposal.proposed.get('files_reviewed', 0)} chosen files reviewed by {by}; "
                "approved by a person"
            ],
        )
        audit.record(
            db,
            actor=actor,
            action="apk.review.apply",
            entity_type="apk_analysis",
            entity_id=analysis.id,
            project_id=analysis.project_id,
            target_id=analysis.target_id,
            details={
                "ai_proposal": str(proposal.id),
                "findings": len(raw),
                "new": len(new),
                "reopened": len(reopened),
                "mode": proposal.mode,
                "model": proposal.model,
            },
        )
        return f"apk_analysis:{analysis.id} ({len(raw)} findings, {len(new)} new)"
