"""Deterministic spec parsers.

Each parser turns a document into a list of ParsedFunction records. Structured
formats (OpenAPI, Postman) give precise endpoints, params and auth; prose
formats (Markdown, DOCX, PDF) are mined heuristically for `METHOD /path` lines
and spec tables, with role and data-sensitivity inferred from nearby text.

No network I/O, no code execution — parsing untrusted spec content must be
safe. JSON/YAML is loaded with safe loaders only.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import yaml

from app.enums import DataSensitivity, SpecFormat

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


class SpecParseError(ValueError):
    """The uploaded file could not be parsed as a usable spec."""


@dataclass
class ParsedFunction:
    name: str
    method: str
    path: str
    params: list[dict] = field(default_factory=list)
    role_required: str = ""
    data_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    business_rules: str = ""
    source_section: str = ""


# ── Data-sensitivity & role inference (shared) ───────────────────────────────

_SENSITIVITY_RULES: list[tuple[DataSensitivity, tuple[str, ...]]] = [
    (
        DataSensitivity.RESTRICTED,
        (
            "password",
            "passwd",
            "secret",
            "token",
            "credential",
            "api-key",
            "apikey",
            "payment",
            "card",
            "ssn",
            "social security",
            "billing",
            "bank",
            "iban",
            "private key",
            "mfa",
            "otp",
        ),
    ),
    (
        DataSensitivity.CONFIDENTIAL,
        (
            "user",
            "profile",
            "email",
            "address",
            "phone",
            "pii",
            "personal",
            "account",
            "customer",
            "order",
            "invoice",
            "patient",
            "medical",
            "dob",
            "date of birth",
            "identity",
            "passport",
        ),
    ),
    (
        DataSensitivity.INTERNAL,
        ("admin", "config", "internal", "setting", "metric", "audit", "log", "debug", "manage"),
    ),
]


def infer_sensitivity(text: str) -> DataSensitivity:
    low = text.lower()
    for level, needles in _SENSITIVITY_RULES:
        if any(n in low for n in needles):
            return level
    return DataSensitivity.PUBLIC


def infer_role(text: str) -> str:
    low = text.lower()
    if any(n in low for n in ("admin", "administrator", "superuser", "root")):
        return "admin"
    if any(n in low for n in ("public", "anonymous", "unauthenticated", "no auth", "no login")):
        return "public"
    if any(
        n in low
        for n in ("authenticated", "logged in", "logged-in", "bearer", "token", "oauth", "login")
    ):
        return "authenticated"
    return ""


# ── OpenAPI (2.0 / 3.x, JSON or YAML) ────────────────────────────────────────


def _openapi_params(raw: list) -> list[dict]:
    out: list[dict] = []
    for p in raw:
        if isinstance(p, dict) and p.get("name"):
            out.append(
                {
                    "name": str(p["name"]),
                    "in": str(p.get("in", "query")),
                    "required": bool(p.get("required", p.get("in") == "path")),
                }
            )
    return out


def _openapi_role(op: dict, doc: dict) -> str:
    security = op.get("security")
    if security is None:
        security = doc.get("security", [])
    if security == []:
        return "public"
    if not security:
        return ""
    scopes: list[str] = []
    for req in security:
        if isinstance(req, dict):
            for scheme_scopes in req.values():
                if isinstance(scheme_scopes, list):
                    scopes.extend(str(s) for s in scheme_scopes)
    if scopes:
        return ", ".join(dict.fromkeys(scopes))
    return "authenticated"


def parse_openapi(doc: dict) -> list[ParsedFunction]:
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise SpecParseError("OpenAPI document has no 'paths'")
    out: list[ParsedFunction] = []
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters", []) if isinstance(item.get("parameters"), list) else []
        for method, op in item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            own = op.get("parameters", []) if isinstance(op.get("parameters"), list) else []
            params = _openapi_params(shared + own)
            if op.get("requestBody"):
                params.append({"name": "body", "in": "body", "required": True})
            name = op.get("operationId") or op.get("summary") or f"{method.upper()} {path}"
            desc = (op.get("description") or op.get("summary") or "").strip()
            role = _openapi_role(op, doc)
            raw_tags = op.get("tags")
            tags: list = raw_tags if isinstance(raw_tags, list) else []
            section = f"{tags[0]} · {path}" if tags else path
            tag_text = " ".join(str(t) for t in tags)
            sens = infer_sensitivity(f"{path} {name} {desc} {role} {tag_text}")
            out.append(
                ParsedFunction(
                    name=str(name)[:300],
                    method=method.upper(),
                    path=str(path),
                    params=params,
                    role_required=role,
                    data_sensitivity=sens,
                    business_rules=desc,
                    source_section=str(section)[:500],
                )
            )
    return out


# ── Postman collection v2.x ──────────────────────────────────────────────────


def _postman_url(url) -> tuple[str, list[dict]]:
    if isinstance(url, str):
        parts = urlsplit(url)
        path = parts.path or "/"
        params = [
            {"name": kv.split("=", 1)[0], "in": "query", "required": False}
            for kv in parts.query.split("&")
            if kv
        ]
        return path, params
    if isinstance(url, dict):
        segs = url.get("path", [])
        if isinstance(segs, list):
            path = "/" + "/".join(str(s) for s in segs)
        else:
            path = str(url.get("raw", "/"))
        params = [
            {"name": str(q.get("key", "")), "in": "query", "required": not q.get("disabled")}
            for q in (url.get("query") or [])
            if isinstance(q, dict) and q.get("key")
        ]
        # Path variables like :id
        for seg in segs if isinstance(segs, list) else []:
            if isinstance(seg, str) and seg.startswith(":"):
                params.append({"name": seg[1:], "in": "path", "required": True})
        return path or "/", params
    return "/", []


def parse_postman(doc: dict) -> list[ParsedFunction]:
    if "item" not in doc:
        raise SpecParseError("Postman collection has no 'item' list")
    out: list[ParsedFunction] = []

    def walk(items: list, section: str) -> None:
        for it in items:
            if not isinstance(it, dict):
                continue
            if isinstance(it.get("item"), list):
                walk(it["item"], str(it.get("name", section)))
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method", "GET")).upper()
            path, params = _postman_url(req.get("url"))
            name = str(it.get("name") or f"{method} {path}")
            desc = ""
            d = req.get("description") or it.get("description")
            if isinstance(d, str):
                desc = d
            elif isinstance(d, dict):
                desc = str(d.get("content", ""))
            role = "authenticated" if req.get("auth") else infer_role(f"{name} {desc}")
            sens = infer_sensitivity(f"{path} {name} {desc} {section}")
            out.append(
                ParsedFunction(
                    name=name[:300],
                    method=method,
                    path=path,
                    params=params,
                    role_required=role,
                    data_sensitivity=sens,
                    business_rules=desc.strip(),
                    source_section=section[:500],
                )
            )

    walk(doc["item"], str(doc.get("info", {}).get("name", "Postman collection")))
    return out


# ── Prose: Markdown / DOCX / PDF ─────────────────────────────────────────────

_HEADING_RE = re.compile(r"^#{1,6}\s+(.*\S)\s*$")
_METHOD_PATH_RE = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b[\s:`]*?(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]*)",
    re.I,
)
_PATH_PARAM_RE = re.compile(r"[{:]([A-Za-z_][A-Za-z0-9_]*)\}?")


def _path_params(path: str) -> list[dict]:
    names = []
    for m in _PATH_PARAM_RE.finditer(path):
        n = m.group(1)
        if n not in names:
            names.append(n)
    return [{"name": n, "in": "path", "required": True} for n in names]


def _clean_path(path: str) -> str:
    # Drop trailing punctuation and query string for the stored endpoint.
    path = path.strip().rstrip(".,;)")
    return path.split("?", 1)[0] or "/"


def _row_cells(line: str) -> list[str]:
    return [c.strip().strip("`") for c in line.strip().strip("|").split("|")]


def parse_prose(text: str, default_section: str = "Specification") -> list[ParsedFunction]:
    out: list[ParsedFunction] = []
    seen: set[tuple[str, str]] = set()
    section = default_section

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue

        heading = _HEADING_RE.match(line.strip())
        if heading:
            section = heading.group(1)[:500]
            continue

        # Markdown/table rows: a method cell + a path cell, with extras as context.
        if "|" in line and line.count("|") >= 2:
            cells = _row_cells(line)
            methods_upper = {m.upper() for m in HTTP_METHODS}
            method_cell = next((c for c in cells if c.upper() in methods_upper), "")
            path_cell = next((c for c in cells if c.startswith("/")), "")
            if method_cell and path_cell:
                context = " ".join(c for c in cells if c not in (method_cell, path_cell))
                _add(
                    out,
                    seen,
                    method_cell.upper(),
                    path_cell,
                    name=context[:300] or f"{method_cell.upper()} {_clean_path(path_cell)}",
                    desc=context,
                    section=section,
                )
                continue

        # Prose: one or more "METHOD /path" mentions on the line.
        matches = _METHOD_PATH_RE.findall(line)
        if matches:
            remainder = _METHOD_PATH_RE.sub("", line).strip(" -–:\t")
            for method, path in matches:
                _add(
                    out,
                    seen,
                    method.upper(),
                    path,
                    name=remainder[:300] or f"{method.upper()} {_clean_path(path)}",
                    desc=remainder,
                    section=section,
                )
    return out


def _add(
    out: list[ParsedFunction],
    seen: set[tuple[str, str]],
    method: str,
    rawpath: str,
    *,
    name: str,
    desc: str,
    section: str,
) -> None:
    path = _clean_path(rawpath)
    key = (method, path)
    if key in seen:
        return
    seen.add(key)
    blob = f"{path} {name} {desc} {section}"
    out.append(
        ParsedFunction(
            name=name,
            method=method,
            path=path,
            params=_path_params(rawpath),
            role_required=infer_role(blob),
            data_sensitivity=infer_sensitivity(blob),
            business_rules=desc.strip(),
            source_section=section,
        )
    )


# ── Format extraction ────────────────────────────────────────────────────────


def _docx_to_text(data: bytes) -> str:
    import io

    from docx import Document as DocxDocument

    doc = DocxDocument(io.BytesIO(data))
    lines: list[str] = []
    for para in doc.paragraphs:
        txt = para.text.strip()
        if not txt:
            continue
        if para.style and para.style.name and para.style.name.lower().startswith("heading"):
            lines.append(f"# {txt}")
        else:
            lines.append(txt)
    for table in doc.tables:
        for row in table.rows:
            cells = [c.text.strip() for c in row.cells]
            lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _pdf_to_text(data: bytes) -> str:
    import io

    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


def _looks_json(sample: str) -> bool:
    return sample.lstrip()[:1] in ("{", "[")


def _load_structured(text: str) -> dict | None:
    """Parse as JSON, then YAML. Returns a dict or None if neither applies."""
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        obj = yaml.safe_load(text)
        return obj if isinstance(obj, dict) else None
    except yaml.YAMLError:
        return None


def detect_and_parse(
    filename: str, content_type: str, data: bytes
) -> tuple[SpecFormat, list[ParsedFunction]]:
    """Detect the spec format from filename/content and parse it into functions."""
    name = (filename or "").lower()

    # Binary formats are decided by extension.
    doc_section = filename or "Document"
    if name.endswith(".docx"):
        return SpecFormat.DOCX, parse_prose(_docx_to_text(data), default_section=doc_section)
    if name.endswith(".pdf"):
        return SpecFormat.PDF, parse_prose(_pdf_to_text(data), default_section=doc_section)

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise SpecParseError("File is not UTF-8 text; use .docx or .pdf for binary specs") from e

    # Structured JSON/YAML: OpenAPI or Postman.
    structured_ext = name.endswith((".json", ".yaml", ".yml"))
    if structured_ext or _looks_json(text):
        doc = _load_structured(text)
        if isinstance(doc, dict):
            if "openapi" in doc or "swagger" in doc:
                return SpecFormat.OPENAPI, parse_openapi(doc)
            if "item" in doc and "info" in doc:
                return SpecFormat.POSTMAN, parse_postman(doc)
            if "paths" in doc:  # OpenAPI without the version marker
                return SpecFormat.OPENAPI, parse_openapi(doc)
        if structured_ext:
            raise SpecParseError(
                "Structured file is neither a recognizable OpenAPI nor Postman document"
            )

    # Fall back to prose mining (Markdown / plain text).
    return SpecFormat.MARKDOWN, parse_prose(text, default_section=filename or "Specification")
