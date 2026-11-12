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
from collections.abc import Iterator
from dataclasses import dataclass, field

import yaml

from app.enums import DataSensitivity, SpecFormat

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

# Column sizes of catalog_functions (app/models.py); parser output is fitted to
# them so a long value is shortened or skipped here instead of failing the insert.
MAX_NAME = 300
MAX_METHOD = 10
MAX_PATH = 2048
MAX_ROLE = 100
MAX_SECTION = 500
MAX_RULES = 20_000
MAX_PARAMS = 200
MAX_PARAM_NAME = 200

# A YAML document may reuse a node through anchors and aliases, so a few hundred
# bytes can stand for billions of nodes once every alias is followed. Loading is
# cheap (aliases are shared); walking is not. Documents are rejected when the
# tree they expand to is larger than this.
MAX_YAML_NODES = 1_000_000
# What merge keys ("<<") may copy into mappings across one YAML document. Each
# merge copies the merged mapping's pairs; nested, the copies double.
MAX_YAML_MERGED_PAIRS = 100_000
# What a Word document's parts may inflate to. A .docx is a ZIP: 118 kB of it
# held 21 MB of XML and two minutes of parsing.
MAX_DOCX_INFLATED = 48 * 1024 * 1024
# How much of a line is carried as the context of the functions found on it.
MAX_LINE_CONTEXT = 2_000
# Functions read from one document; the catalog keeps fewer (routers/specs.py).
MAX_PARSED_FUNCTIONS = 5_000

_METHOD_RE = re.compile(r"^[A-Z][A-Z0-9_-]*$")
# NUL cannot be stored in a PostgreSQL text or JSONB value; lone surrogates
# cannot be encoded as UTF-8. Neither means anything in a spec.
_UNSTORABLE_RE = re.compile("[\x00\ud800-\udfff]")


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


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]")


def clean_text(value: str) -> str:
    """Drop characters the database cannot store (NUL, lone surrogates)."""
    return _UNSTORABLE_RE.sub("", value)


def _scalar(value: object, default: str = "") -> str:
    """A spec field as text, taken only from a string or a number.

    Anything else — a mapping or list where a name was expected — is ignored
    rather than stringified: ``str()`` of a nested structure built from YAML
    aliases can be gigabytes long.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return default


def _shorten(value: str, limit: int) -> str:
    value = value.strip()
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


def _fit_role(role: str) -> str:
    """Fit a role / scope list into its column, cutting at a scope boundary."""
    role = role.strip()
    if len(role) <= MAX_ROLE:
        return role
    kept: list[str] = []
    for scope in role.split(", "):
        if len(", ".join([*kept, scope])) > MAX_ROLE - 3:
            break
        kept.append(scope)
    return ", ".join(kept) + ", …" if kept else _shorten(role, MAX_ROLE)


def _fit_params(params: list[dict]) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for p in params:
        name = clean_text(_scalar(p.get("name"))).strip()[:MAX_PARAM_NAME]
        where = clean_text(_scalar(p.get("in"), "query")).strip()[:20] or "query"
        if not name or (name, where) in seen:
            continue
        seen.add((name, where))
        out.append({"name": name, "in": where, "required": bool(p.get("required"))})
        if len(out) >= MAX_PARAMS:
            break
    return out


def fit(fn: ParsedFunction) -> ParsedFunction | None:
    """Fit one parsed function to what the catalog can store, or return None
    when it has no usable endpoint (a method that is not an HTTP token, or a
    path too long to be one)."""
    method = clean_text(fn.method).strip().upper()
    path = clean_text(fn.path).strip()
    if not _METHOD_RE.match(method) or len(method) > MAX_METHOD:
        return None
    if not path or len(path) > MAX_PATH or _CONTROL_RE.search(path):
        return None  # a line break or control character is never part of a path
    name = _shorten(clean_text(fn.name), MAX_NAME) or f"{method} {path}"[:MAX_NAME]
    return ParsedFunction(
        name=name,
        method=method,
        path=path,
        params=_fit_params(fn.params),
        role_required=_fit_role(clean_text(fn.role_required)),
        data_sensitivity=fn.data_sensitivity,
        business_rules=_shorten(clean_text(fn.business_rules), MAX_RULES),
        source_section=_shorten(clean_text(fn.source_section), MAX_SECTION),
    )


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
        if not isinstance(p, dict):
            continue
        name = _scalar(p.get("name"))
        if not name:
            continue
        where = _scalar(p.get("in"), "query") or "query"
        required = p.get("required")
        out.append(
            {
                "name": name,
                "in": where,
                "required": required if isinstance(required, bool) else where == "path",
            }
        )
    return out


def _openapi_role(op: dict, doc: dict) -> str:
    security = op.get("security")
    if security is None:
        security = doc.get("security", [])
    if security == []:
        return "public"
    if not isinstance(security, list):
        return ""
    scopes: list[str] = []
    for req in security:
        if isinstance(req, dict):
            for scheme_scopes in req.values():
                if isinstance(scheme_scopes, list):
                    scopes.extend(s for s in map(_scalar, scheme_scopes) if s)
    if scopes:
        return ", ".join(dict.fromkeys(scopes))
    return "authenticated"


def parse_openapi(doc: dict) -> list[ParsedFunction]:
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise SpecParseError("OpenAPI document has no 'paths'")
    out: list[ParsedFunction] = []
    for raw_path, item in paths.items():
        path = _scalar(raw_path)
        if not path or not isinstance(item, dict):
            continue
        shared = item.get("parameters", []) if isinstance(item.get("parameters"), list) else []
        for method, op in item.items():
            if not isinstance(method, str) or method.lower() not in HTTP_METHODS:
                continue
            if not isinstance(op, dict):
                continue
            own = op.get("parameters", []) if isinstance(op.get("parameters"), list) else []
            params = _openapi_params(shared + own)
            if op.get("requestBody"):
                params.append({"name": "body", "in": "body", "required": True})
            summary = _scalar(op.get("summary"))
            name = _scalar(op.get("operationId")) or summary or f"{method.upper()} {path}"
            desc = (_scalar(op.get("description")) or summary).strip()
            role = _openapi_role(op, doc)
            raw_tags = op.get("tags")
            tags = [t for t in map(_scalar, raw_tags) if t] if isinstance(raw_tags, list) else []
            section = f"{tags[0]} · {path}" if tags else path
            tag_text = " ".join(tags[:20])
            sens = infer_sensitivity(f"{path} {name} {desc} {role} {tag_text}")
            out.append(
                ParsedFunction(
                    name=name,
                    method=method.upper(),
                    path=path,
                    params=params,
                    role_required=role,
                    data_sensitivity=sens,
                    business_rules=desc,
                    source_section=section,
                )
            )
    return out


# ── Postman collection v2.x ──────────────────────────────────────────────────

_POSTMAN_VAR_RE = re.compile(r"^\{\{[^{}]*\}\}")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_HOSTLIKE_RE = re.compile(r"^(?:localhost|[^/\s]+\.[^/\s]+|[^/\s]+:\d+)$")


def _postman_raw_url(raw: str) -> tuple[str, list[dict]]:
    """Split a Postman URL string into (path, query params).

    The host is usually a variable — ``{{baseUrl}}/users`` — which a URL parser
    takes for part of the path. Leading variables, a scheme and a host are all
    dropped so what is stored is the path the target serves: ``/users``.
    """
    rest, _, query = raw.strip().split("#", 1)[0].partition("?")
    scheme = _SCHEME_RE.match(rest)
    var = _POSTMAN_VAR_RE.match(rest)
    if scheme is not None:  # https://api.example.com/users
        rest = rest[scheme.end() :].partition("/")[2]
    elif var is not None and rest[var.end() :].startswith("://"):  # {{scheme}}://{{host}}/users
        rest = rest[var.end() + 3 :].partition("/")[2]
    elif var is not None:  # {{baseUrl}}/users
        rest = rest[var.end() :]
    elif not rest.startswith("/") and _HOSTLIKE_RE.match(rest.partition("/")[0]):
        rest = rest.partition("/")[2]  # api.example.com/users
    path = "/" + rest.lstrip("/")
    params = [
        {"name": kv.split("=", 1)[0], "in": "query", "required": False}
        for kv in query.split("&")[:MAX_PARAMS]
        if kv
    ]
    for seg in path.split("/"):
        if seg.startswith(":") and len(seg) > 1:
            params.append({"name": seg[1:], "in": "path", "required": True})
    return path, params


def _postman_url(url: object) -> tuple[str, list[dict]]:
    if isinstance(url, str):
        return _postman_raw_url(url)
    if not isinstance(url, dict):
        return "/", []
    segs = url.get("path")
    segments: list[str] = []
    if isinstance(segs, list):
        for seg in segs:
            # A segment is a string, or {"type": ..., "value": ...} in newer exports.
            segments.append(_scalar(seg.get("value") if isinstance(seg, dict) else seg))
        path = "/" + "/".join(segments)
        params: list[dict] = []
    elif isinstance(segs, str):
        path, params = "/" + segs.lstrip("/"), []
    else:
        path, params = _postman_raw_url(_scalar(url.get("raw"), "/"))
    query = url.get("query")
    if isinstance(query, list):  # the structured query list is the better source
        params = [p for p in params if p["in"] != "query"] + [
            {"name": _scalar(q.get("key")), "in": "query", "required": not q.get("disabled")}
            for q in query
            if isinstance(q, dict) and _scalar(q.get("key"))
        ]
    # Path variables like :id
    for seg in segments:
        if seg.startswith(":") and len(seg) > 1:
            params.append({"name": seg[1:], "in": "path", "required": True})
    return path or "/", params


def parse_postman(doc: dict) -> list[ParsedFunction]:
    if not isinstance(doc.get("item"), list):
        raise SpecParseError("Postman collection has no 'item' list")
    out: list[ParsedFunction] = []
    info = doc.get("info")
    root = _scalar(info.get("name") if isinstance(info, dict) else None) or "Postman collection"

    # Folders nest, so walk with an explicit stack: a deeply nested collection
    # must not hit the interpreter's recursion limit.
    stack: list[tuple[Iterator, str]] = [(iter(doc["item"]), root)]
    while stack:
        items, section = stack[-1]
        for it in items:
            if not isinstance(it, dict):
                continue
            if isinstance(it.get("item"), list):
                stack.append((iter(it["item"]), _scalar(it.get("name")) or section))
                break
            req = it.get("request")
            if isinstance(req, str):  # shorthand: the request is just its URL
                req = {"url": req}
            if not isinstance(req, dict):
                continue
            method = (_scalar(req.get("method")) or "GET").upper()
            path, params = _postman_url(req.get("url"))
            name = _scalar(it.get("name")) or f"{method} {path}"
            desc = ""
            d = req.get("description") or it.get("description")
            if isinstance(d, str):
                desc = d
            elif isinstance(d, dict):
                desc = _scalar(d.get("content"))
            role = "authenticated" if req.get("auth") else infer_role(f"{name} {desc}")
            sens = infer_sensitivity(f"{path} {name} {desc} {section}")
            out.append(
                ParsedFunction(
                    name=name,
                    method=method,
                    path=path,
                    params=params,
                    role_required=role,
                    data_sensitivity=sens,
                    business_rules=desc.strip(),
                    source_section=section,
                )
            )
        else:
            stack.pop()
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
        if len(out) >= MAX_PARSED_FUNCTIONS:
            break  # far past what a catalog holds: the rest is not read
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
            # The rest of the line is each function's context — up to a length:
            # carried whole, a line with thousands of mentions is read once per
            # mention (half a megabyte of them took eighteen seconds).
            remainder = _METHOD_PATH_RE.sub("", line).strip(" -–:\t")[:MAX_LINE_CONTEXT]
            for method, path in matches[: MAX_PARSED_FUNCTIONS - len(out)]:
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
    import zipfile

    from docx import Document as DocxDocument

    # Before anything parses it: what would it be, inflated? (zipfile reads no
    # more of an entry than it declares, so the declared sizes are the bound.)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            inflated = sum(info.file_size for info in archive.infolist())
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as e:
        raise SpecParseError("The file is not a Word document that can be read") from e
    if inflated > MAX_DOCX_INFLATED:
        raise SpecParseError(
            f"The Word document inflates to {inflated // (1024 * 1024)} MB; at most "
            f"{MAX_DOCX_INFLATED // (1024 * 1024)} MB is read"
        )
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


def check_node_budget(doc: object, budget: int = MAX_YAML_NODES) -> None:
    """Refuse a loaded document whose tree, with every alias followed, holds
    more than ``budget`` nodes. Shared (aliased) nodes are counted each time
    they are reached, which is what any later walk of the document would cost;
    a self-referencing alias never terminates and so always exceeds the budget.
    """
    seen = 0
    stack: list[object] = [doc]
    while stack:
        node = stack.pop()
        seen += 1
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list | tuple):
            stack.extend(node)
        if seen + len(stack) > budget:
            raise SpecParseError(
                "This YAML expands to more than "
                f"{budget:,} values through its anchors and aliases; it was not read"
            )


class _BoundedLoader(yaml.SafeLoader):
    """safe_load, with a limit on what merge keys copy.

    ``check_node_budget`` bounds a document after it is loaded — but a merge
    key ("<<: [*a, *a]") does its copying while it loads: each merge writes the
    merged pairs into the mapping, nested merges double them, and thirty levels
    in seven hundred bytes exhaust memory before the load returns."""

    def __init__(self, stream) -> None:
        super().__init__(stream)
        self._merged = 0

    def flatten_mapping(self, node) -> None:
        super().flatten_mapping(node)
        self._merged += len(node.value)
        if self._merged > MAX_YAML_MERGED_PAIRS:
            raise SpecParseError(
                "The YAML document copies more than "
                f"{MAX_YAML_MERGED_PAIRS:,} values through its merge keys; it was not read"
            )


def _load_structured(text: str) -> dict | None:
    """Parse as JSON, then YAML. Returns a dict or None if neither applies."""
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        obj = yaml.load(text, Loader=_BoundedLoader)  # noqa: S506 — a SafeLoader subclass
    except yaml.YAMLError:
        return None
    # JSON cannot share nodes; YAML can, and safe_load shares them cheaply.
    # Bound what the document expands to before anything walks it.
    check_node_budget(obj)
    return obj if isinstance(obj, dict) else None


def detect_and_parse(
    filename: str, content_type: str, data: bytes
) -> tuple[SpecFormat, list[ParsedFunction]]:
    """Detect the spec format from filename/content and parse it into functions,
    each fitted to what the catalog stores and unique by (method, path)."""
    fmt, parsed = _detect_and_parse(filename, content_type, data)
    out: list[ParsedFunction] = []
    seen: set[tuple[str, str]] = set()
    for raw in parsed:
        fn = fit(raw)
        if fn is None or (fn.method, fn.path) in seen:
            continue
        seen.add((fn.method, fn.path))
        out.append(fn)
    return fmt, out


def _detect_and_parse(
    filename: str, content_type: str, data: bytes
) -> tuple[SpecFormat, list[ParsedFunction]]:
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
