"""Deterministic spec parsers.

Each parser turns a document into a list of ParsedFunction records. Structured
formats (OpenAPI, Postman) give precise endpoints, params and auth; prose
formats (Markdown, DOCX, PDF) are mined heuristically for `METHOD /path` lines,
headings and spec tables, with the role taken from what is said of the
function itself and data-sensitivity inferred from nearby text. A SOAP
service's WSDL, a GraphQL schema file and a gRPC ``.proto`` have readers of
their own (app/specs/wsdl.py, graphql_sdl.py, proto.py).

What a description is, is decided by what it holds, not by what its file is
called (:func:`read`).

No network I/O, no code execution — parsing untrusted spec content must be
safe. JSON/YAML is loaded with safe loaders only, XML without a document type
(app/specs/xmlsafe.py), and the whole of it under a time limit
(app/specs/budget.py).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

import yaml

from app.enums import DataSensitivity, SpecFormat
from app.specs.budget import SpecParseError, TookTooLong, limit, tick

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


# How a function is spoken to. One that is not HTTP is listed in the catalog
# and is never approved for a Focus scan (app/routers/specs.py): the engine
# sends HTTP/1.1 requests and nothing else.
HTTP, GRPC, GRAPHQL = "http", "grpc", "graphql"
TRANSPORTS = frozenset({HTTP, GRPC, GRAPHQL})
# What a function's ``request`` may say, and how much of it.
MAX_TEMPLATE = 20_000
MAX_SECURITY = 10
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,60}$")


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
    transport: str = HTTP
    # The security schemes the description asks for: [{"name", "kind"}].
    security: list[dict] = field(default_factory=list)
    # Beside the parameters: {"kind", "media", "template", "headers", …}.
    request: dict = field(default_factory=dict)


@dataclass
class Where:
    """What a reader is told of the target: its host and the path of its base
    URL ("" for a target at the root). A function's path is stored relative
    to that base URL, which is what a scan joins it to."""

    host: str = ""
    path: str = ""


@dataclass
class Parsed:
    """What reading one description came to."""

    format: SpecFormat
    functions: list[ParsedFunction]
    # What a person should know about how it was read.
    warnings: list[str] = field(default_factory=list)
    # The reader stopped at its own cap: the description holds more.
    more: bool = False
    # A GraphQL schema as an introspection answer has it (app/specs/graphql_sdl.py).
    schema: dict | None = None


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


def _mapping(value: object) -> dict:
    """``value`` where it is a mapping, else an empty one."""
    return value if isinstance(value, dict) else {}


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


# Where a field of a request body is: a property of a JSON document, or a
# field of a form body. (A body whose fields are not known is one parameter
# called "body", as it always was.)
IN_BODY, IN_FORM = "body", "form"
BODY_PLACES = frozenset({IN_BODY, IN_FORM})
# Fields the catalog keeps and the engine does not write a body from yet: a
# part of a multipart form, a leaf element of an XML body (its place in the
# function's template), a field of a gRPC message, an argument of a GraphQL
# field. Kept apart from BODY_PLACES on purpose — a part sent as a JSON
# property would be a different request from the one described.
IN_MULTIPART, IN_XML, IN_MESSAGE, IN_ARGUMENT = "multipart", "xml", "message", "argument"
FIELD_PLACES = BODY_PLACES | {IN_MULTIPART, IN_XML, IN_MESSAGE, IN_ARGUMENT}
FIELD_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object"})
MAX_BODY_FIELDS = 60
MAX_BODY_DEPTH = 3
MAX_ENUM = 20
MAX_EXAMPLE = 200
# A field whose value is nobody's to keep or to show: its example is not
# stored, and a function that takes one is not sent a made-up one by a scan
# that signs in (app/scanning/api_attacks.py).
SECRET_FIELD = re.compile(
    r"pass(?:word|wd|phrase)?|secret|token|api[_-]?key|authori[sz]ation|credential|"
    r"\botp\b|\bpin\b|\bcvv\b|\bcvc\b|card[_-]?number|private[_-]?key|session",
    re.I,
)


def _number(value: object) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value != value or value in (float("inf"), float("-inf")):  # NaN, infinities
        return None
    return value if abs(value) < 10**15 else None


def _fit_field(p: dict, out: dict) -> None:
    """What a body field carries beside its name: its type, the rules the
    specification states for it, and a value it gives as an example — each
    taken only in the shape it is used in, and bounded."""
    kind = _scalar(p.get("type")).strip().lower()
    if kind in FIELD_TYPES:
        out["type"] = kind
    for key in ("min", "max"):
        number = _number(p.get(key))
        if number is not None:
            out[key] = number
    for key in ("min_length", "max_length"):
        length = p.get(key)
        if isinstance(length, int) and not isinstance(length, bool) and 0 <= length <= 1_000_000:
            out[key] = length
    options = p.get("enum")
    if isinstance(options, list):
        kept = [
            clean_text(_scalar(o))[:100] for o in options[:MAX_ENUM] if _scalar(o, "\0") != "\0"
        ]
        if kept:
            out["enum"] = kept
    fmt = clean_text(_scalar(p.get("format"))).strip().lower()[:30]
    if fmt:
        out["format"] = fmt
    if SECRET_FIELD.search(out["name"]):
        out["secret"] = True
        return
    example = p.get("example")
    if isinstance(example, bool):
        out["example"] = "true" if example else "false"
    elif isinstance(example, (str, int, float)):
        text = clean_text(str(example))
        # A collection's variable ({{token}}) is a placeholder, not a value.
        if text and len(text) <= MAX_EXAMPLE and "{{" not in text and not _CONTROL_RE.search(text):
            out["example"] = text


def _fit_params(params: list[dict]) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for p in params:
        name = clean_text(_scalar(p.get("name"))).strip()[:MAX_PARAM_NAME]
        where = clean_text(_scalar(p.get("in"), "query")).strip()[:20] or "query"
        if not name or (name, where) in seen:
            continue
        seen.add((name, where))
        fitted = {"name": name, "in": where, "required": bool(p.get("required"))}
        if where in FIELD_PLACES and not (where == IN_BODY and name == "body" and "type" not in p):
            _fit_field(p, fitted)
        elif where not in FIELD_PLACES and "example" in p and not SECRET_FIELD.search(name):
            # A value a description shows for a parameter (``?q=apple``).
            _fit_field({"example": p["example"]}, fitted)
        elif where == IN_BODY and _XML_MEDIA.match(_media_kind(p.get("media"))):
            # A body whose fields are not stated, and that is stated as XML.
            fitted["media"] = _media_kind(p.get("media"))
        out.append(fitted)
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
        transport=fn.transport if fn.transport in TRANSPORTS else HTTP,
        security=_fit_security(fn.security),
        request=_fit_request(fn.request),
    )


def _fit_security(schemes: list[dict]) -> list[dict]:
    out: list[dict] = []
    for scheme in schemes if isinstance(schemes, list) else []:
        if not isinstance(scheme, dict):
            continue
        name = clean_text(_scalar(scheme.get("name"))).strip()[:100]
        kind = clean_text(_scalar(scheme.get("kind"))).strip()[:60]
        entry = {"name": name, "kind": kind}
        if name and entry not in out and not _CONTROL_RE.search(name + kind):
            out.append(entry)
        if len(out) >= MAX_SECURITY:
            break
    return out


def _fit_request(request: dict) -> dict:
    """What is kept of a function's ``request``: short words about its body,
    a template that fits, and headers that are headers."""
    out: dict = {}
    if not isinstance(request, dict):
        return out
    for key, most in (("kind", 20), ("media", 100), ("input", 300), ("output", 300)):
        value = clean_text(_scalar(request.get(key))).strip()
        if value and len(value) <= most and not _CONTROL_RE.search(value):
            out[key] = value
    template = request.get("template")
    if isinstance(template, str) and 0 < len(template) <= MAX_TEMPLATE:
        out["template"] = clean_text(template)
    headers = request.get("headers")
    if isinstance(headers, dict):
        kept = {
            name: clean_text(value)[:300]
            for name, value in list(headers.items())[:5]
            if isinstance(name, str)
            and isinstance(value, str)
            and _HEADER_NAME_RE.match(name)
            and not _CONTROL_RE.search(value)
        }
        if kept:
            out["headers"] = kept
    return out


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
        param = {
            "name": name,
            "in": where,
            "required": required if isinstance(required, bool) else where == "path",
        }
        schema = _mapping(p.get("schema"))
        for held in (p.get("example"), schema.get("example"), schema.get("default")):
            if isinstance(held, (str, int, float)) and not isinstance(held, bool):
                param["example"] = held
                break
        out.append(param)
    return out


_UNKNOWN_BODY = {"name": "body", "in": IN_BODY, "required": True}
# A body that is an XML document: its media type is kept with the body
# ("media"), since its fields are not.
_XML_MEDIA = re.compile(r"^(?:application|text)/(?:[\w.+-]{0,60}\+)?xml$")


def _media_kind(media: object) -> str:
    """A media type as it is compared: without its parameters, lower-case."""
    return _scalar(media).split(";")[0].strip().lower()[:100]


def _resolved(schema: object, doc: dict, seen: frozenset[str] = frozenset()) -> dict:
    """A schema with its reference followed and its ``allOf`` parts taken
    together — within the document only, a few steps deep, never in a ring."""
    for _step in range(8):
        if not isinstance(schema, dict):
            return {}
        ref = schema.get("$ref")
        if not isinstance(ref, str):
            break
        if not ref.startswith("#/") or ref in seen or len(ref) > 300:
            return {}
        seen = seen | {ref}
        node: object = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            node = node.get(part) if isinstance(node, dict) else None
        schema = node
    if not isinstance(schema, dict):
        return {}
    parts = schema.get("allOf")
    if isinstance(parts, list):
        merged: dict = {k: v for k, v in schema.items() if k != "allOf"}
        properties: dict = (
            dict(merged.get("properties") or {})
            if isinstance(merged.get("properties"), dict)
            else {}
        )
        required = (
            [r for r in merged.get("required") or [] if isinstance(r, str)]
            if isinstance(merged.get("required"), list)
            else []
        )
        for part in parts[:10]:
            piece = _resolved(part, doc, seen)
            if isinstance(piece.get("properties"), dict):
                properties.update(piece["properties"])
            if isinstance(piece.get("required"), list):
                required += [r for r in piece["required"] if isinstance(r, str)]
            merged.setdefault("type", piece.get("type"))
        merged["properties"], merged["required"] = properties, required
        return merged
    return schema


def _type_of(schema: dict) -> str:
    kind = schema.get("type")
    if isinstance(kind, list):  # ["string", "null"]
        kind = next((k for k in kind if isinstance(k, str) and k != "null"), "")
    kind = _scalar(kind).lower()
    if kind in FIELD_TYPES:
        return kind
    if isinstance(schema.get("properties"), dict):
        return "object"
    return "string" if isinstance(schema.get("enum"), list) else ""


def _schema_field(name: str, where: str, required: bool, schema: dict) -> dict:
    """One field of a body as its schema states it."""
    out: dict = {"name": name, "in": where, "required": required, "type": _type_of(schema)}
    for ours, theirs in (
        ("min", "minimum"),
        ("max", "maximum"),
        ("min_length", "minLength"),
        ("max_length", "maxLength"),
        ("enum", "enum"),
        ("format", "format"),
    ):
        if theirs in schema:
            out[ours] = schema[theirs]
    for key in ("example", "default"):
        if isinstance(schema.get(key), (str, int, float, bool)):
            out["example"] = schema[key]
            break
    return out


def _schema_fields(schema: object, doc: dict, where: str) -> list[dict]:
    """The fields of a body whose schema is an object: its properties, and
    those of the objects in it, named by their path (``user.email``). Empty
    for a body that is not an object, or whose schema says nothing."""
    out: list[dict] = []
    # (schema, name so far, whether everything above is required, depth)
    stack: list[tuple[dict, str, bool, int]] = [(_resolved(schema, doc), "", True, 0)]
    while stack and len(out) < MAX_BODY_FIELDS:
        node, prefix, needed, depth = stack.pop(0)
        properties = node.get("properties")
        if not isinstance(properties, dict):
            continue
        required = node.get("required")
        required = [r for r in required if isinstance(r, str)] if isinstance(required, list) else []
        for raw_name, raw in list(properties.items())[:MAX_BODY_FIELDS]:
            name = _scalar(raw_name)
            if not name or "." in name or len(out) >= MAX_BODY_FIELDS:
                continue
            prop = _resolved(raw, doc)
            if prop.get("readOnly") is True:
                continue  # the server's to write, not the caller's to send
            must = needed and name in required
            if _type_of(prop) == "object" and isinstance(prop.get("properties"), dict):
                if depth + 1 < MAX_BODY_DEPTH and where == IN_BODY:
                    stack.append((prop, f"{prefix}{name}.", must, depth + 1))
                continue
            if where == IN_FORM and prop.get("format") == "binary":
                return []  # a file: the form is an upload, and not this module's
            out.append(_schema_field(f"{prefix}{name}", where, must, prop))
    return out


_XML_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,100}$")
MAX_XML_DEPTH = 5


def _media_place(media: object) -> tuple[str, str]:
    """(where the fields of a body of this media type are, the media type)."""
    kind = _scalar(media).split(";")[0].strip().lower()
    if kind == "application/json" or kind.endswith("+json"):
        return IN_BODY, kind
    if kind == "application/x-www-form-urlencoded":
        return IN_FORM, kind
    if kind == "multipart/form-data":
        return IN_MULTIPART, kind
    if kind in ("application/xml", "text/xml") or kind.endswith("+xml"):
        return IN_XML, kind
    return "", kind


def _multipart_fields(schema: object, doc: dict) -> list[dict]:
    """The parts of a multipart form: each property of its schema one part.
    A file is a part like the others, said to be one by its format."""
    node = _resolved(schema, doc)
    properties = node.get("properties")
    if not isinstance(properties, dict):
        return []
    required = node.get("required")
    required = [r for r in required if isinstance(r, str)] if isinstance(required, list) else []
    out: list[dict] = []
    for raw_name, raw in list(properties.items())[:MAX_BODY_FIELDS]:
        name = _scalar(raw_name)
        if not name:
            continue
        prop = _resolved(raw, doc)
        if prop.get("readOnly") is True:
            continue
        part = _schema_field(name, IN_MULTIPART, name in required, prop)
        if not part["type"]:
            part["type"] = "string"
        out.append(part)
    return out


def _xml_attr(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")


def _xml_body(schema: object, doc: dict, hint: str = "") -> tuple[list[dict], str]:
    """(the leaf elements of an XML body as fields, the body as a template
    with ``{{name}}`` where each field's value goes). A field is named by its
    path under the root (``ship.city``); an attribute, with an ``@``. Empty
    where the schema says nothing an element could be written from."""
    root = _resolved(schema, doc)
    if not isinstance(root.get("properties"), dict):
        return [], ""
    fields: list[dict] = []
    lines: list[str] = []

    def tag_of(name: str, node: dict) -> tuple[str, str]:
        """(the element's name as written, its namespace declaration)."""
        said = _mapping(node.get("xml"))
        tag = _scalar(said.get("name")) or name
        prefix = _scalar(said.get("prefix"))
        namespace = _scalar(said.get("namespace"))
        if not _XML_NAME_RE.match(tag):
            return "", ""
        declared = ""
        if namespace and len(namespace) <= 300 and not _CONTROL_RE.search(namespace):
            if prefix and _XML_NAME_RE.match(prefix):
                declared = f' xmlns:{prefix}="{_xml_attr(namespace)}"'
            else:
                prefix = ""
                declared = f' xmlns="{_xml_attr(namespace)}"'
        elif not _XML_NAME_RE.match(prefix or "x"):
            prefix = ""
        return (f"{prefix}:{tag}" if prefix else tag), declared

    def write(name: str, node: dict, path: str, depth: int, needed: bool, lists: int = 0) -> None:
        # ``lists``: how many lists deep — a list of lists of lists adds no
        # element of its own, so it is counted apart from the depth.
        if len(fields) >= MAX_BODY_FIELDS or lists > MAX_XML_DEPTH:
            return
        tag, declared = tag_of(name, node)
        if not tag:
            return
        pad = "  " * depth
        kind = _type_of(node)
        if kind == "array":
            item = _resolved(node.get("items"), doc)
            said = _mapping(node.get("xml"))
            if said.get("wrapped") is True and depth < MAX_XML_DEPTH:
                lines.append(f"{pad}<{tag}{declared}>")
                write(name, item, path, depth + 1, needed, lists + 1)
                lines.append(f"{pad}</{tag}>")
            else:
                each = {**item, "xml": item.get("xml") or node.get("xml")}
                write(name, each, path, depth, needed, lists + 1)
            return
        properties = node.get("properties")
        if kind == "object" and isinstance(properties, dict):
            if depth >= MAX_XML_DEPTH:
                return
            required = node.get("required")
            required = (
                [r for r in required if isinstance(r, str)] if isinstance(required, list) else []
            )
            attributes = ""
            children: list[tuple[str, dict, bool]] = []
            for raw_name, raw in list(properties.items())[:MAX_BODY_FIELDS]:
                child_name = _scalar(raw_name)
                if not child_name or "." in child_name:
                    continue
                child = _resolved(raw, doc)
                if child.get("readOnly") is True:
                    continue
                must = needed and child_name in required
                said = _mapping(child.get("xml"))
                if said.get("attribute") is True:
                    attr = _scalar(said.get("name")) or child_name
                    if _XML_NAME_RE.match(attr) and len(fields) < MAX_BODY_FIELDS:
                        field_name = f"{path}@{attr}" if path else f"@{attr}"
                        attributes += f' {attr}="{{{{{field_name}}}}}"'
                        fields.append(_schema_field(field_name, IN_XML, must, child))
                    continue
                children.append((child_name, child, must))
            lines.append(f"{pad}<{tag}{declared}{attributes}>")
            for child_name, child, must in children:
                write(
                    child_name,
                    child,
                    f"{path}.{child_name}" if path else child_name,
                    depth + 1,
                    must,
                )
            lines.append(f"{pad}</{tag}>")
            return
        field_name = path or name
        fields.append(_schema_field(field_name, IN_XML, needed, node))
        lines.append(f"{pad}<{tag}{declared}>{{{{{field_name}}}}}</{tag}>")

    write(hint or "root", root, "", 0, True)
    for f in fields:
        if not f["type"]:
            f["type"] = "string"
    template = "\n".join(lines)
    if not fields or len(template) > MAX_TEMPLATE:
        return [], ""
    return fields, template


def _ref_name(schema: object) -> str:
    """The name a schema is referred to by (``#/components/schemas/Order``):
    what its XML element is called where the schema does not say."""
    ref = schema.get("$ref") if isinstance(schema, dict) else None
    name = ref.rsplit("/", 1)[-1] if isinstance(ref, str) else ""
    return name if _XML_NAME_RE.match(name) else ""


def _openapi_body(op: dict, doc: dict, own: list) -> tuple[list[dict], dict]:
    """(the fields of the body a function takes, what else its request is
    made of) where its specification says: an OpenAPI 3 ``requestBody`` as
    JSON, as a form, as a multipart form or as XML, or the ``body`` /
    ``formData`` parameters of Swagger 2. One parameter called "body" where a
    body is taken and its fields are not stated."""
    body = _resolved(op.get("requestBody"), doc)
    if body:
        content = body.get("content")
        if isinstance(content, dict):
            offered = [
                (*_media_place(media), raw)
                for media, raw in list(content.items())[:20]
                if isinstance(raw, dict)
            ]
            # JSON or a form first: those the engine writes a body from.
            for where, _kind, raw in offered:
                if where in BODY_PLACES:
                    fields = _schema_fields(raw.get("schema"), doc, where)
                    if fields:
                        return fields, {}
            for where, kind, raw in offered:
                if where == IN_MULTIPART:
                    fields = _multipart_fields(raw.get("schema"), doc)
                    if fields:
                        return fields, {"kind": "multipart", "media": kind}
                if where == IN_XML:
                    schema = raw.get("schema")
                    fields, template = _xml_body(schema, doc, _ref_name(schema))
                    if fields:
                        return fields, {"kind": "xml", "media": kind, "template": template}
            # No fields could be read: where the body is stated as XML, its
            # media type is kept — the document is known for what it is, though
            # not field by field, and is sent whole (scanning/xml_entities.py).
            xml = next((kind for where, kind, _raw in offered if where == IN_XML), "")
            if xml:
                return [{**_UNKNOWN_BODY, "media": xml}], {"kind": "xml", "media": xml}
        return [dict(_UNKNOWN_BODY)], {}
    consumes = op.get("consumes") if isinstance(op.get("consumes"), list) else doc.get("consumes")
    places = [_media_place(m) for m in (consumes if isinstance(consumes, list) else [])[:20]]
    multipart = any(where == IN_MULTIPART for where, _ in places)
    fields = []
    consumed = [_media_kind(m) for m in (op.get("consumes") or doc.get("consumes") or [])[:20]]
    xml_only = next((k for k in consumed if _XML_MEDIA.match(k)), "")
    if any(k == "application/json" or k.endswith("+json") for k in consumed):
        xml_only = ""
    for p in own:
        if not isinstance(p, dict):
            continue
        where = _scalar(p.get("in"))
        if where == "body":  # Swagger 2: one parameter, its schema the body's
            if xml_only:
                schema = p.get("schema")
                found, template = _xml_body(schema, doc, _ref_name(schema))
                if found:
                    return found, {"kind": "xml", "media": xml_only, "template": template}
                # Taken as XML and as nothing else, its fields not stated: the
                # document is known for what it is (scanning/xml_entities.py).
                return [{**_UNKNOWN_BODY, "media": xml_only}], {"kind": "xml", "media": xml_only}
            return _schema_fields(p.get("schema"), doc, IN_BODY) or [dict(_UNKNOWN_BODY)], {}
        if where == "formData":
            is_file = _scalar(p.get("type")) == "file"
            multipart = multipart or is_file
            name = _scalar(p.get("name"))
            if name and len(fields) < MAX_BODY_FIELDS:
                part = _schema_field(name, IN_FORM, p.get("required") is True, p)
                if is_file:
                    part["type"], part["format"] = "string", "binary"
                fields.append(part)
    if fields and multipart:
        for part in fields:
            part["in"] = IN_MULTIPART
        return fields, {"kind": "multipart", "media": "multipart/form-data"}
    return fields, {}


def _openapi_role(op: dict, doc: dict) -> str:
    security = op.get("security")
    if security is None:
        security = doc.get("security", [])
    if security == []:
        return "public"
    if not isinstance(security, list):
        return ""
    if any(isinstance(req, dict) and not req for req in security):
        # OpenAPI 3.0.3, Operation Object, ``security``: "To make security
        # optional, an empty security requirement (``{}``) can be included in
        # the array." A function that may be called with no credentials is
        # one anybody may call, whatever else the list offers.
        return "public"
    scopes: list[str] = []
    for req in security:
        if isinstance(req, dict):
            for scheme_scopes in req.values():
                if isinstance(scheme_scopes, list):
                    scopes.extend(s for s in map(_scalar, scheme_scopes) if s)
    if scopes:
        return ", ".join(dict.fromkeys(scopes))
    return "authenticated"


def _security_kinds(doc: dict) -> dict[str, str]:
    """Each security scheme the document defines, and what kind it is: how a
    caller says who they are (``http bearer``, ``apiKey header``, ``oauth2``)."""
    components = doc.get("components")
    schemes = components.get("securitySchemes") if isinstance(components, dict) else None
    if not isinstance(schemes, dict):
        schemes = doc.get("securityDefinitions")  # Swagger 2
    out: dict[str, str] = {}
    for raw_name, raw in list(schemes.items())[:100] if isinstance(schemes, dict) else []:
        name = _scalar(raw_name)
        scheme = _resolved(raw, doc)
        kind = _scalar(scheme.get("type")).strip()
        if kind == "http":
            kind = f"http {_scalar(scheme.get('scheme')).strip().lower()}".strip()
        elif kind == "basic":
            kind = "http basic"
        elif kind == "apiKey":
            kind = f"apiKey {_scalar(scheme.get('in')).strip().lower()}".strip()
        if name:
            out[name] = kind[:60]
    return out


def _openapi_security(op: dict, doc: dict, kinds: dict[str, str]) -> list[dict]:
    """The schemes a function asks for, by name and kind. It says how a
    caller is known, not who may call: the role is read as it always was."""
    security = op.get("security")
    if security is None:
        security = doc.get("security")
    out: list[dict] = []
    for requirement in (security if isinstance(security, list) else [])[:20]:
        for raw_name in list(requirement)[:20] if isinstance(requirement, dict) else []:
            name = _scalar(raw_name)
            entry = {"name": name, "kind": kinds.get(name, "")}
            if name and entry not in out:
                out.append(entry)
    return out[:MAX_SECURITY]


_SERVER_VAR_RE = re.compile(r"\{([^{}/]{1,100})\}")


def _address(url: str) -> tuple[str, str] | None:
    """(host, path) of an address a description gives for its API: the host
    "" for an address without one, the path "" for the root."""
    url = url.split("#", 1)[0].split("?", 1)[0].strip()
    if len(url) > MAX_PATH:
        return None
    host, path = "", url
    if _SCHEME_RE.match(url) or url.startswith("//"):
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
        except ValueError:
            return None
        path = parts.path
        if "{" in host or "%7b" in host:
            host = ""  # a variable nobody gave a value: not a host anybody named
    segments = [segment for segment in path.split("/") if segment]
    return host, "/".join(["", *segments]) if segments else ""


def _server_address(server: object) -> tuple[str, str] | None:
    """One entry of an OpenAPI 3 ``servers`` list, its variables given their
    defaults."""
    if not isinstance(server, dict):
        return None
    variables = server.get("variables")

    def fill(match: re.Match[str]) -> str:
        variable = variables.get(match.group(1)) if isinstance(variables, dict) else None
        default = _scalar(variable.get("default")) if isinstance(variable, dict) else ""
        return default if default and len(default) <= 200 else match.group(0)

    url = _scalar(server.get("url")).strip()
    return _address(_SERVER_VAR_RE.sub(fill, url)) if len(url) <= MAX_PATH else None


def _pick_server(servers: object, where: Where) -> tuple[str, str] | None:
    """Of the servers a description lists, the one that is the target: the
    first with the target's host or with none; failing that, the first."""
    addresses = [
        address
        for server in (servers if isinstance(servers, list) else [])[:20]
        if (address := _server_address(server)) is not None
    ]
    for host, path in addresses:
        if not host or (where.host and host == where.host.lower()):
            return host, path
    return addresses[0] if addresses else None


def under_target(server_path: str, target_path: str) -> tuple[str, bool]:
    """(what to put before a function's path so that, joined to the target's
    base URL, it is the address the description means; whether the two do not
    fit). A scan asks ``base URL + path``, so the part of the server's path
    the target's base URL already ends in is not said twice."""
    server = [segment for segment in server_path.split("/") if segment]
    target = [segment for segment in target_path.split("/") if segment]
    if server[: len(target)] == target:  # /api/v1 under a target at /api: v1
        return "/".join(["", *server[len(target) :]]) if len(server) > len(target) else "", False
    if server and target[-len(server) :] == server:  # a target at /app/api, a server at /api
        return "", False
    # Neither holds the other: the path is kept, and somebody is told.
    return ("/".join(["", *server]) if server else ""), True


class _Placing:
    """Where the functions of one description go under one target, and what
    is said about it once: a host that is not the target's, a base path that
    does not fit the target's base URL."""

    def __init__(self, where: Where | None, warnings: list[str] | None) -> None:
        self.where = where or Where()
        self.warnings = warnings
        self.hosts: list[str] = []
        self.misfits: list[str] = []
        self._known: dict[tuple[str, str], str] = {}

    def prefix(self, address: tuple[str, str] | None) -> str:
        if address is None:
            return ""
        if address not in self._known:
            host, path = address
            target = self.where.host.lower()
            if host and host != target and host not in self.hosts and len(self.hosts) < 20:
                self.hosts.append(host)
            before, misfit = under_target(path, self.where.path)
            if misfit and (path or "/") not in self.misfits and len(self.misfits) < 20:
                self.misfits.append(path or "/")
            self._known[address] = before
        return self._known[address]

    def note_host(self, host: str) -> None:
        host = host.lower()
        foreign = host and host != self.where.host.lower()
        if foreign and host not in self.hosts and len(self.hosts) < 20:
            self.hosts.append(host)

    def say(self) -> None:
        if self.warnings is None:
            return
        if self.hosts:
            named = ", ".join(_shorten(clean_text(h), 100) for h in self.hosts[:5])
            more = f" and {len(self.hosts) - 5} more" if len(self.hosts) > 5 else ""
            self.warnings.append(
                f"This description names {'a host' if len(self.hosts) == 1 else 'hosts'} that "
                f"{'is' if len(self.hosts) == 1 else 'are'} not the target's"
                + (f" ({self.where.host})" if self.where.host else "")
                + f": {named}{more}. The paths were kept and the host was not: every function "
                "is asked of the target."
            )
        if self.misfits:
            named = ", ".join(_shorten(clean_text(m), 200) for m in self.misfits[:5])
            self.warnings.append(
                f"This description puts its API at {named}, which does not fit the path of "
                f"the target's base URL ({self.where.path or '/'}). Its functions are asked "
                "under the target's base URL: check that the two mean the same place."
            )


def parse_openapi(
    doc: dict, where: Where | None = None, warnings: list[str] | None = None
) -> list[ParsedFunction]:
    """The functions of an OpenAPI document. Its ``servers`` (3.x) or
    ``host`` and ``basePath`` (2.0) are applied: a function's path is the
    server's path joined to its own, relative to the base URL of the target
    (``where``). A host is never taken from the document."""
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise SpecParseError("OpenAPI document has no 'paths'")
    placing = _Placing(where, warnings)
    kinds = _security_kinds(doc)
    whole: tuple[str, str] | None
    if isinstance(doc.get("servers"), list):
        whole = _pick_server(doc["servers"], placing.where)
    elif "basePath" in doc or "host" in doc:  # Swagger 2
        host = _scalar(doc.get("host")).strip().lower().rsplit("@", 1)[-1]
        base = _address(_scalar(doc.get("basePath")).strip() or "/")
        whole = (
            (host.split(":", 1)[0] if not host.startswith("[") else host, base[1]) if base else None
        )
    else:
        whole = None
    out: list[ParsedFunction] = []
    for raw_path, item in paths.items():
        tick()
        path = _scalar(raw_path)
        if not path or not isinstance(item, dict):
            continue
        shared = item.get("parameters", []) if isinstance(item.get("parameters"), list) else []
        for method, op in item.items():
            if not isinstance(method, str) or method.lower() not in HTTP_METHODS:
                continue
            if not isinstance(op, dict):
                continue
            # The nearest ``servers`` is the one that counts: the operation's,
            # then its path's, then the document's.
            address = whole
            for nearer in (op.get("servers"), item.get("servers")):
                if isinstance(nearer, list) and nearer:
                    address = _pick_server(nearer, placing.where)
                    break
            before = placing.prefix(address)
            own = op.get("parameters", []) if isinstance(op.get("parameters"), list) else []
            params = [
                p for p in _openapi_params(shared + own) if p["in"] not in ("body", "formData")
            ]
            body, request = _openapi_body(op, doc, shared + own)
            params += body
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
                    path=before + ("/" + path.lstrip("/") if before else path),
                    params=params,
                    role_required=role,
                    data_sensitivity=sens,
                    business_rules=desc,
                    source_section=section,
                    security=_openapi_security(op, doc, kinds),
                    request=request,
                )
            )
    placing.say()
    return out


# ── Postman collection v2.x ──────────────────────────────────────────────────

_POSTMAN_VAR_RE = re.compile(r"^\{\{[^{}]*\}\}")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
# A host name is at most 253 characters, and a port five: what is longer is
# not one, and is not handed to the expression at all — matched against a
# long run without a dot, "something.something" is tried from every position.
MAX_HOSTLIKE = 300
_HOSTLIKE_RE = re.compile(r"^(?:localhost|[^/\s.]+\.[^/\s]+|[^/\s:]+:\d+)$")

# A place in a path that stands for a value: ``:id`` (Express, Postman) and
# ``<id>`` or ``<int:id>`` (Flask) are written ``{id}``, which is the one form
# a scan fills in. Only a whole segment: ``/files:upload`` is a name.
_COLON_SEGMENT_RE = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_]*)(?=[/<]|$)")
_ANGLE_SEGMENT_RE = re.compile(
    r"(?<=/)<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>(?=[/<]|$)"
)
_BRACE_PARAM_RE = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)\}(?!\})")


def braced(path: str) -> str:
    """``path`` with its ``:id`` and ``<id>`` segments written ``{id}``."""
    return _ANGLE_SEGMENT_RE.sub(r"{\1}", _COLON_SEGMENT_RE.sub(r"{\1}", path))


def _placeholders(path: str) -> list[dict]:
    return [
        {"name": name, "in": "path", "required": True}
        for name in dict.fromkeys(_BRACE_PARAM_RE.findall(path))
    ]


def _query_params(query: str) -> list[dict]:
    """The parameters a query string names, each with the value it was
    written with as its example."""
    out: list[dict] = []
    for pair in query.split("&")[:MAX_PARAMS]:
        name, _, value = pair.partition("=")
        if not name:
            continue
        param: dict = {"name": name, "in": "query", "required": False}
        if value and len(value) <= 3 * MAX_EXAMPLE:
            param["example"] = unquote(value)
        out.append(param)
    return out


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
    elif not rest.startswith("/"):
        first = rest.partition("/")[0]
        if len(first) <= MAX_HOSTLIKE and _HOSTLIKE_RE.match(first):
            rest = rest.partition("/")[2]  # api.example.com/users
    path = braced("/" + rest.lstrip("/"))
    return path, _query_params(query) + _placeholders(path)


def _postman_url(url: object) -> tuple[str, list[dict]]:
    if isinstance(url, str):
        return _postman_raw_url(url)
    if not isinstance(url, dict):
        return "/", []
    segs = url.get("path")
    if isinstance(segs, list):
        # A segment is a string, or {"type": ..., "value": ...} in newer exports.
        segments = [_scalar(seg.get("value") if isinstance(seg, dict) else seg) for seg in segs]
        path = braced("/" + "/".join(segments))
        params: list[dict] = _placeholders(path)
    elif isinstance(segs, str):
        path = braced("/" + segs.lstrip("/"))
        params = _placeholders(path)
    else:
        path, params = _postman_raw_url(_scalar(url.get("raw"), "/"))
    query = url.get("query")
    if isinstance(query, list):  # the structured query list is the better source
        listed = []
        for q in query:
            if not isinstance(q, dict) or not _scalar(q.get("key")):
                continue
            param = {
                "name": _scalar(q.get("key")),
                "in": "query",
                "required": not q.get("disabled"),
            }
            if _scalar(q.get("value")):
                param["example"] = _scalar(q.get("value"))
            listed.append(param)
        params = [p for p in params if p["in"] != "query"] + listed
    return path or "/", params


MAX_RAW_BODY = 200_000


def _json_fields(value: object, prefix: str = "", depth: int = 0) -> list[dict]:
    """The fields of an example JSON body: each property with the type of
    the value it was given, and that value as its example."""
    out: list[dict] = []
    if not isinstance(value, dict):
        return out
    for raw_name, held in list(value.items())[:MAX_BODY_FIELDS]:
        name = _scalar(raw_name)
        if not name or "." in name:
            continue
        if isinstance(held, dict):
            if depth + 1 < MAX_BODY_DEPTH:
                out += _json_fields(held, f"{prefix}{name}.", depth + 1)
            continue
        kind = (
            "boolean"
            if isinstance(held, bool)
            else "integer"
            if isinstance(held, int)
            else "number"
            if isinstance(held, float)
            else "array"
            if isinstance(held, list)
            else "string"
        )
        field_: dict = {"name": f"{prefix}{name}", "in": IN_BODY, "required": False, "type": kind}
        if isinstance(held, (str, int, float, bool)):
            field_["example"] = held
        out.append(field_)
    return out[:MAX_BODY_FIELDS]


def _postman_body(body: object) -> list[dict]:
    """The fields of a request's body as a collection holds it: an example
    JSON document, or the pairs of a form. A collection states no rules —
    only what was sent once."""
    if not isinstance(body, dict):
        return []
    mode = _scalar(body.get("mode"))
    if mode == "raw":
        raw = body.get("raw")
        if not isinstance(raw, str) or not raw.strip():
            return []
        if len(raw) <= MAX_RAW_BODY and raw.lstrip()[:1] == "{":
            try:
                doc = json.loads(raw)
            except (ValueError, RecursionError):
                doc = None
            fields = _json_fields(doc)
            if fields:
                return fields
        options = body.get("options")
        said = options.get("raw") if isinstance(options, dict) else None
        language = _scalar(said.get("language")) if isinstance(said, dict) else ""
        if language.lower() == "xml" or raw.lstrip()[:5].lower() == "<?xml":
            return [{**_UNKNOWN_BODY, "media": "application/xml"}]
        return [dict(_UNKNOWN_BODY)]
    if mode == "urlencoded":
        pairs = body.get("urlencoded")
        fields = [
            {
                "name": _scalar(pair.get("key")),
                "in": IN_FORM,
                "required": False,
                "type": "string",
                "example": _scalar(pair.get("value")),
            }
            for pair in (pairs if isinstance(pairs, list) else [])[:MAX_BODY_FIELDS]
            if isinstance(pair, dict) and _scalar(pair.get("key")) and not pair.get("disabled")
        ]
        return fields or [dict(_UNKNOWN_BODY)]
    if mode == "formdata":
        # A multipart form: each part a field, a file said to be one.
        parts = body.get("formdata")
        fields = []
        for part in (parts if isinstance(parts, list) else [])[:MAX_BODY_FIELDS]:
            if not isinstance(part, dict) or not _scalar(part.get("key")) or part.get("disabled"):
                continue
            field_: dict = {
                "name": _scalar(part.get("key")),
                "in": IN_MULTIPART,
                "required": False,
                "type": "string",
            }
            if _scalar(part.get("type")) == "file":
                field_["format"] = "binary"
            else:
                field_["example"] = _scalar(part.get("value"))
            fields.append(field_)
        return fields or [dict(_UNKNOWN_BODY)]
    return [dict(_UNKNOWN_BODY)] if mode in ("file", "graphql") else []


_POSTMAN_AUTH = {
    "bearer": "http bearer",
    "basic": "http basic",
    "digest": "http digest",
    "apikey": "apiKey",
    "oauth1": "oauth1",
    "oauth2": "oauth2",
}


def _postman_security(auth: object) -> list[dict]:
    kind = _scalar(auth.get("type")).strip().lower() if isinstance(auth, dict) else ""
    if not kind or kind == "noauth":
        return []
    return [{"name": kind, "kind": _POSTMAN_AUTH.get(kind, kind)}]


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
            tick()
            path, params = _postman_url(req.get("url"))
            fields = _postman_body(req.get("body"))
            params = params + fields
            multipart = any(f.get("in") == IN_MULTIPART for f in fields)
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
                    security=_postman_security(req.get("auth")),
                    request=(
                        {"kind": "multipart", "media": "multipart/form-data"} if multipart else {}
                    ),
                )
            )
        else:
            stack.pop()
    return out


# ── A browser's recording (HAR 1.2) ──────────────────────────────────────────

MAX_HAR_ENTRIES = 50_000
_NUMBER_SEGMENT = re.compile(r"^\d{1,19}$")
_UUID_SEGMENT = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
_OPAQUE_SEGMENT = re.compile(r"^(?=.*\d)[0-9a-fA-F]{16,}$")
# What a page is furnished with: files, not functions.
_FURNITURE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|otf|map|webp|avif|mp4|webm|mp3|"
    r"wasm|pdf|zip)$",
    re.I,
)
_SENT_SIGNED_IN = frozenset({"authorization", "cookie", "x-api-key", "x-auth-token"})


def _templated(path: str) -> tuple[str, list[dict]]:
    """A recorded path as the path of a function: a segment that names one
    object — a number, a UUID, a long hexadecimal id — becomes a placeholder,
    so that ``/orders/17`` and ``/orders/18`` are one function."""
    segments: list[str] = []
    params: list[dict] = []
    for segment in path.split("/"):
        kind = (
            "id"
            if _NUMBER_SEGMENT.match(segment)
            else "uuid"
            if _UUID_SEGMENT.match(segment)
            else "key"
            if _OPAQUE_SEGMENT.match(segment)
            else ""
        )
        if not kind:
            segments.append(segment)
            continue
        name = kind if not any(p["name"] == kind for p in params) else f"{kind}{len(params) + 1}"
        params.append({"name": name, "in": "path", "required": True})
        segments.append("{" + name + "}")
    return "/".join(segments) or "/", params


def _shape_only(fields: list[dict]) -> list[dict]:
    """The fields of a recorded body without what was in them: a recording
    holds what a person typed, and none of it is kept."""
    return [{k: v for k, v in f.items() if k != "example"} for f in fields]


def _har_body(post: object) -> list[dict]:
    if not isinstance(post, dict):
        return []
    kind = _scalar(post.get("mimeType")).split(";")[0].strip().lower()
    text = post.get("text")
    if kind == "application/json" or kind.endswith("+json"):
        if isinstance(text, str) and len(text) <= MAX_RAW_BODY and text.lstrip()[:1] == "{":
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
            fields = _shape_only(_json_fields(doc))
            if fields:
                return fields
        return [dict(_UNKNOWN_BODY)]
    if kind == "application/x-www-form-urlencoded":
        pairs = post.get("params")
        names = [
            _scalar(p.get("name"))
            for p in (pairs if isinstance(pairs, list) else [])
            if isinstance(p, dict)
        ]
        if not names and isinstance(text, str) and len(text) <= MAX_RAW_BODY:
            names = [pair.split("=", 1)[0] for pair in text.split("&")]
        fields = [
            {"name": name, "in": IN_FORM, "required": False, "type": "string"}
            for name in dict.fromkeys(names[:MAX_BODY_FIELDS])
            if name
        ]
        return fields or [dict(_UNKNOWN_BODY)]
    if _XML_MEDIA.match(kind):
        return [{**_UNKNOWN_BODY, "media": kind}]
    return [dict(_UNKNOWN_BODY)] if kind or text else []


def parse_har(doc: dict, host: str = "") -> list[ParsedFunction]:
    """The functions a recording shows: one for each method and path the
    browser asked ``host`` for (every host, when none is given), a path that
    names an object taken as a placeholder. Kept of a request: its method,
    its path, the names of its query parameters and of the fields of its
    body, and whether it was sent signed in. Not kept: any value — of a
    parameter, a field, a header or a cookie — and nothing of an answer."""
    log = doc.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise SpecParseError("This recording has no 'log.entries' (expecting a HAR file)")
    host = host.strip().lower()
    found: dict[tuple[str, str], ParsedFunction] = {}
    for number, entry in enumerate(entries[:MAX_HAR_ENTRIES]):
        if number % 500 == 0:
            tick()
        request = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(request, dict):
            continue
        method = _scalar(request.get("method")).upper()
        if method.lower() not in HTTP_METHODS or method in ("OPTIONS", "HEAD"):
            continue
        try:
            parts = urlsplit(_scalar(request.get("url")))
            asked = (parts.hostname or "").lower()
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or (host and asked != host):
            continue
        if _FURNITURE.search(parts.path) or len(parts.path) > MAX_PATH:
            continue
        path, params = _templated(parts.path or "/")
        query = request.get("queryString")
        names = [
            _scalar(q.get("name"))
            for q in (query if isinstance(query, list) else [])
            if isinstance(q, dict)
        ] or [pair.split("=", 1)[0] for pair in parts.query.split("&") if pair]
        params += [{"name": n, "in": "query", "required": False} for n in names[:MAX_PARAMS] if n]
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            params += _har_body(request.get("postData"))
        headers = request.get("headers")
        signed_in = any(
            isinstance(h, dict) and _scalar(h.get("name")).lower() in _SENT_SIGNED_IN
            for h in (headers if isinstance(headers, list) else [])[:200]
        )
        known = found.get((method, path))
        if known is None:
            if len(found) >= MAX_PARSED_FUNCTIONS:
                continue
            found[(method, path)] = ParsedFunction(
                name=f"{method} {path}",
                method=method,
                path=path,
                params=params,
                role_required="authenticated" if signed_in else "",
                data_sensitivity=infer_sensitivity(f"{path} {' '.join(p['name'] for p in params)}"),
                business_rules="",
                source_section="Recording",
            )
            continue
        # The same function asked again: what this request names beside.
        have = {(p["name"], p["in"]) for p in known.params}
        stated = any(p["in"] in BODY_PLACES and p.get("type") for p in known.params)
        for p in params:
            if (p["name"], p["in"]) in have or (stated and p["in"] in BODY_PLACES):
                continue
            known.params.append(p)
        if signed_in and not known.role_required:
            known.role_required = "authenticated"
    return list(found.values())


# ── Prose: Markdown / DOCX / PDF ─────────────────────────────────────────────

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
_PATH_CHARS = r"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}<>-]"
_AUTHORITY = r"https?://[A-Za-z0-9.\-\[\]:{}_@%]+"
# "METHOD /path", or "METHOD https://host/path": the address a function is
# written with. The host of a full address is read, reported and never kept.
_METHOD_PATH_RE = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b[\s:`*]*?"
    r"((?:" + _AUTHORITY + r")?/" + _PATH_CHARS + r"*|" + _AUTHORITY + r")",
    re.I,
)
_WRITES = frozenset({"POST", "PUT", "PATCH"})
_QUERY_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,100}$")
# A value written where a real one would go: not an example of one.
_NOT_A_VALUE_RE = re.compile(r"^(?:[{<:\[].*|.*[}>\]]|\.{2,}|…|x+|\*+)$", re.I)
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,99}$")
_SEPARATOR_CELL_RE = re.compile(r"^:?-*:?$")

# What a short line, a sub-heading or the words before a table or a code block
# say the thing under them is.
_AUTH_WORDS = (
    r"(?:roles?|required roles?|auth(?:entication|orization|orisation)?|access|permissions?|"
    r"security|scopes?)"
)
# "Role: admin", "Requires a signed-in user", "Authentication required" — a
# line that is about who may call. Not every line that begins with such a
# word: "Access tokens are returned in the body" is about the answer.
_AUTH_LABEL_RE = re.compile(
    r"^" + _AUTH_WORDS + r"\s*(?:[:\-–—]|$)|^requires?\b|"
    r"^(?:auth\w*|log[- ]?in|sign[- ]?in) (?:is )?required\b",
    re.I,
)
# The label alone: what it announces is on the next line.
_BARE_AUTH_LABEL_RE = re.compile(r"^" + _AUTH_WORDS + r"\s*:?\s*$", re.I)
# A function that is the way in: "log in" in its description says what it
# does, not who may call it.
_SIGN_IN_PATH_RE = re.compile(
    r"/(?:log[-_]?in|sign[-_]?in|sign[-_]?up|register|auth(?:enticate)?|token|sessions?)/?$",
    re.I,
)
_RESPONSE_LABEL_RE = re.compile(
    r"\b(?:responses?|returns?|reply|replies|output|results?|answers?|errors?|status codes?)\b",
    re.I,
)
_REQUEST_LABEL_RE = re.compile(
    r"\b(?:request|body|payload|input|parameters?|params|fields?|arguments?)\b", re.I
)
_SIGNED_IN_RE = re.compile(
    r"requires? (?:auth|log|sign)|auth\w* (?:is )?required|signed[- ]in|log(?:ged)?[- ]in", re.I
)

# The columns of a table of endpoints, and of a table of fields.
_METHOD_COLUMNS = frozenset({"method", "verb", "http method", "http verb"})
_PATH_COLUMNS = frozenset({"path", "endpoint", "url", "uri", "route", "resource"})
_ROLE_COLUMNS = frozenset(
    {"role", "roles", "auth", "access", "permission", "permissions", "authorization", "scope"}
)
_NAME_COLUMNS = frozenset(
    {"field", "name", "parameter", "param", "property", "key", "attribute", "argument"}
)
_TYPE_COLUMNS = frozenset({"type", "data type", "datatype", "format"})
_REQUIRED_COLUMNS = frozenset({"required", "mandatory", "required?", "req"})
_OPTIONAL_COLUMNS = frozenset({"optional", "optional?"})
_IN_COLUMNS = frozenset({"in", "location", "where", "place"})
_EXAMPLE_COLUMNS = frozenset({"example", "sample", "e.g."})
_YES = frozenset({"yes", "y", "true", "required", "mandatory", "✓", "✔", "x", "1", "always"})
_PROSE_TYPES = {
    "string": "string", "str": "string", "text": "string", "uuid": "string", "date": "string",
    "datetime": "string", "email": "string", "url": "string", "enum": "string",
    "int": "integer", "integer": "integer", "long": "integer", "int32": "integer",
    "int64": "integer", "number": "number", "float": "number", "double": "number",
    "decimal": "number", "numeric": "number", "bool": "boolean", "boolean": "boolean",
    "array": "array", "list": "array", "object": "object", "json": "object", "map": "object",
    "dict": "object",
}  # fmt: skip
_PLACES = {
    "query": "query", "querystring": "query", "query string": "query", "path": "path",
    "url": "path", "header": "header", "headers": "header", "cookie": "cookie",
    "body": IN_BODY, "json": IN_BODY, "form": IN_FORM, "formdata": IN_FORM,
    "form data": IN_FORM,
}  # fmt: skip
_CURL_DATA_RE = re.compile(r"""(?:-d|--data(?:-raw|-binary)?)\s+'(\{[^']{0,20000}\})'""")
# Lines of a function's own block that are read; a block that goes on past
# this is a chapter, not a description of one function.
MAX_BLOCK_LINES = 400


def _row_cells(line: str) -> list[str]:
    return [c.strip().strip("`") for c in line.strip().strip("|").split("|")]


def _role_of(text: str) -> str:
    """The role a function's own words give it."""
    return infer_role(text) or ("authenticated" if _SIGNED_IN_RE.search(text) else "")


def _label(text: str) -> str:
    """What a short line announces: "auth", "response", "query", "path",
    "header", "form", "request" — or "" for a line that is just a line."""
    if len(text) > 160:
        return ""
    said = re.sub(r"[*_`]", "", text).strip().lstrip("#>-–• ").strip().lower()
    if not said or len(said) > 120:
        return ""
    if _AUTH_LABEL_RE.match(said):
        return "auth"
    said = said.rstrip(": ")
    if _RESPONSE_LABEL_RE.search(said):
        return "response"
    if "query" in said:
        return "query"
    if re.search(r"\b(?:path|url|uri|route) (?:param|variable|arg)", said):
        return "path"
    if re.search(r"\bheaders?\b", said):
        return "header"
    if re.search(r"\bform\b", said):
        return "form"
    return "request" if _REQUEST_LABEL_RE.search(said) else ""


def _prose_target(raw: str) -> tuple[str, list[dict], str]:
    """(path, parameters, host) of an address as a sentence writes it: the
    path with its placeholders in braces, the names of its query parameters
    with the values they were written with, and the host of a full address."""
    raw = raw.strip()
    host = ""
    if raw[:4].lower() == "http":
        authority, _, tail = raw.split("://", 1)[1].partition("/")
        host = authority.rsplit("@", 1)[-1].lower()
        host = host[: host.find("]") + 1] if host.startswith("[") else host.split(":", 1)[0]
        if "{" in host:
            host = ""  # a variable, not a host anybody named
        raw = "/" + tail
    raw = raw.split("#", 1)[0].rstrip(".,;:*'!")
    while raw.endswith(")") and raw.count(")") > raw.count("("):
        raw = raw[:-1].rstrip(".,;:*'!")
    path, _, query = raw.partition("?")
    path = braced(path)
    stray = re.search(r"[<>]", path)  # the start of markup, not of a placeholder
    if stray is not None:
        path, query = path[: stray.start()], ""
    path = path or "/"
    params = _placeholders(path)
    for pair in query.split("&")[:MAX_PARAMS]:
        name, _, value = pair.partition("=")
        name = unquote(name).strip()
        if not _QUERY_NAME_RE.match(name):
            continue
        param: dict = {"name": name, "in": "query", "required": False}
        value = unquote(value).strip()
        if value and len(value) <= MAX_EXAMPLE and not _NOT_A_VALUE_RE.match(value):
            param["example"] = value
        params.append(param)
    return path, params, host


class _Prose:
    """One reading of a description written for people.

    A function is found where its method and address are written: on a line,
    in a row of a table, in a heading (``### GET /users/{id}``) or in a code
    block. What follows it, up to the next function or the next section, is
    its own block, and is read for three things: what it says of who may call
    it (a line that begins "Role:", "Auth:", "Requires …"), a table of its
    fields, and an example of its request body.

    Its role is taken from its own line or its own block. Never from the
    heading of the section it stands in: a chapter called "Administration"
    does not make what is listed under it the administrator's."""

    def __init__(self, default_section: str) -> None:
        self.section = default_section
        self.found: dict[tuple[str, str], ParsedFunction] = {}
        self.hosts: list[str] = []
        self.more = False
        # The function whose block is being read, the level of the heading it
        # was written in (0: not in a heading), and how far into it.
        self.current: ParsedFunction | None = None
        self.level = 0
        self.block_lines = 0
        # What the last label said comes next.
        self.mode = ""
        self.table: dict | None = None
        self.fence: str | None = None
        self.fenced: list[str] = []
        self.fenced_chars = 0
        self.body_taken: set[int] = set()

    # ── functions ────────────────────────────────────────────────────────────

    def add(
        self, method: str, raw: str, *, name: str, desc: str, role: str, example: bool = False
    ) -> None:
        """``example``: written in a code block — where a request shown for
        the function being described (``PUT /items/7`` under ``PUT
        /items/{id}``) is that function, not another."""
        if len(self.found) >= MAX_PARSED_FUNCTIONS:
            self.more = True
            return
        path, params, host = _prose_target(raw)
        if host and host not in self.hosts and len(self.hosts) < 20:
            self.hosts.append(host)
        described = self.current
        if example and described is not None and described.method == method:
            wanted, shown = described.path.split("/"), path.split("/")
            if len(wanted) == len(shown) and all(
                w == s or (s and w.startswith("{") and w.endswith("}"))
                for w, s in zip(wanted, shown, strict=True)
            ):
                self._merge(described, [p for p in params if p["in"] == "query"], strong=False)
                return
        if role == "authenticated" and _SIGN_IN_PATH_RE.search(path):
            role = ""
        self.mode, self.block_lines = "", 0
        known = self.found.get((method, path))
        if known is not None:
            # Written again — in a list first, then with its details: what is
            # said here is added to what is known of it.
            self.current = known
            known.role_required = known.role_required or role
            known.business_rules = known.business_rules or desc.strip()
            self._merge(known, params, strong=False)
            return
        fn = ParsedFunction(
            name=name or f"{method} {path}",
            method=method,
            path=path,
            params=params,
            role_required=role,
            business_rules=desc.strip(),
            source_section=self.section,
        )
        self.found[(method, path)] = fn
        self.current = fn

    @staticmethod
    def _merge(fn: ParsedFunction, params: list[dict], *, strong: bool) -> None:
        """Add ``params`` to what ``fn`` takes. One that is known already is
        left as it is, unless what is said now is ``strong`` (a table states
        a field; an example only shows one)."""
        have = {(p["name"], p["in"]): p for p in fn.params}
        for param in params:
            key = (param["name"], param["in"])
            if key not in have:
                if len(fn.params) < MAX_PARAMS:
                    fn.params.append(param)
                    have[key] = param
            elif strong:
                have[key].update({k: v for k, v in param.items() if v not in ("", None)})

    def _mentions(self, line: str, level: int = 0, example: bool = False) -> bool:
        """The functions written on ``line``; whether there was any."""
        matches = _METHOD_PATH_RE.findall(line)
        if not matches:
            return False
        described = self.current
        # The rest of the line is each function's context — up to a length:
        # carried whole, a line with thousands of mentions is read once per
        # mention (half a megabyte of them took eighteen seconds).
        remainder = _METHOD_PATH_RE.sub("", line).strip(" -–:\t`*|#")[:MAX_LINE_CONTEXT]
        role = _role_of(remainder)
        for method, raw in matches[: MAX_PARSED_FUNCTIONS + 1 - len(self.found)]:
            self.add(
                method.upper(),
                raw,
                name=remainder[:300],
                desc=remainder,
                role=role,
                example=example,
            )
        if self.current is not described or not example:
            self.level = level
        return True

    # ── lines ────────────────────────────────────────────────────────────────

    def line(self, raw_line: str) -> None:
        line = raw_line.rstrip()
        stripped = line.strip()
        if self.fence is not None:
            if stripped.startswith(self.fence):
                self.fence = None
                self._close_fence()
            elif self.fenced_chars <= MAX_RAW_BODY:
                self.fenced.append(line)
                self.fenced_chars += len(line) + 1
            return
        if stripped[:3] in ("```", "~~~"):
            self.fence, self.fenced, self.fenced_chars = stripped[:3], [], 0
            self.table = None
            return
        if not stripped:
            self.table = None
            return
        heading = _HEADING_RE.match(stripped)
        if heading:
            self.table = None
            self._heading(len(heading.group(1)), heading.group(2))
            return
        if "|" in line and line.count("|") >= 2:
            if not self._row(line):
                self._mentions(line)
            return
        self.table = None
        if self._mentions(line):
            return
        self._said(stripped)

    def _heading(self, level: int, text: str) -> None:
        if self._mentions(text, level):
            return
        if self.current is not None and self.level and level > self.level:
            # A part of the function's own description ("#### Request body"):
            # a heading under the heading the function was written in.
            self.mode = _label(text)
            return
        self.current, self.level, self.mode = None, 0, ""
        self.section = text[:500]

    def _said(self, text: str) -> None:
        """A line of text under a function: a label, a statement of who may
        call it, or its description."""
        fn = self.current
        if fn is None:
            return
        self.block_lines += 1
        if self.block_lines > MAX_BLOCK_LINES:
            self.current, self.mode = None, ""
            return
        label = _label(text)
        if label == "auth" or self.mode == "auth":
            role = _role_of(text) or ("public" if re.search(r"\bnone\b", text, re.I) else "")
            if role:
                fn.role_required = fn.role_required or role
            bare = re.sub(r"[*_`]", "", text).strip().lstrip("#>-–• ")
            # "Authorization:" alone — who may call is said on the next line.
            self.mode = "auth" if label == "auth" and _BARE_AUTH_LABEL_RE.match(bare) else ""
            return
        if label:
            self.mode = label
        elif not fn.business_rules:
            fn.business_rules = text[:MAX_LINE_CONTEXT]

    # ── tables ───────────────────────────────────────────────────────────────

    def _row(self, line: str) -> bool:
        """One row of a table; whether it was taken (False: read as a line)."""
        cells = _row_cells(line)
        if all(_SEPARATOR_CELL_RE.match(c) for c in cells):
            return True
        methods = {m.upper() for m in HTTP_METHODS}
        method_cell = next((c for c in cells if c.upper() in methods), "")
        path_cell = next((c for c in cells if c.startswith(("/", "http://", "https://"))), "")
        if self.table is None:
            self.table = self._header(cells) if not (method_cell and path_cell) else {"kind": ""}
            if self.table["kind"]:
                return True  # the row that names the columns
        table = self.table
        if table["kind"] == "fields":
            self._field(cells, table)
            return True
        if method_cell and path_cell:
            context = " ".join(c for c in cells if c not in (method_cell, path_cell))
            role_at = table.get("role")
            said_role = cells[role_at] if role_at is not None and role_at < len(cells) else context
            self.add(
                method_cell.upper(),
                path_cell,
                name=context[:300],
                desc=context,
                role=_role_of(said_role),
            )
            self.level = 0
            return True
        return False

    def _header(self, cells: list[str]) -> dict:
        low = [c.strip("*_ ").lower() for c in cells]

        def column(names: frozenset[str]) -> int | None:
            return next((i for i, c in enumerate(low) if c in names), None)

        if column(_METHOD_COLUMNS) is not None and column(_PATH_COLUMNS) is not None:
            return {"kind": "endpoints", "role": column(_ROLE_COLUMNS)}
        name_at = column(_NAME_COLUMNS)
        described = [
            column(c) for c in (_TYPE_COLUMNS, _REQUIRED_COLUMNS, _OPTIONAL_COLUMNS, _IN_COLUMNS)
        ]
        if name_at is None or all(d is None for d in described):
            return {"kind": ""}
        fn = self.current
        # Whose fields, and where they go: said by the words before the table,
        # else by the function's method — a body for one that writes.
        skip = fn is None or self.mode in ("response", "auth")
        place = {"query": "query", "path": "path", "header": "header", "form": IN_FORM}.get(
            self.mode, IN_BODY if fn is not None and fn.method in _WRITES else "query"
        )
        return {
            "kind": "fields",
            "skip": skip,
            "place": place,
            "name": name_at,
            "type": column(_TYPE_COLUMNS),
            "required": column(_REQUIRED_COLUMNS),
            "optional": column(_OPTIONAL_COLUMNS),
            "in": column(_IN_COLUMNS),
            "example": column(_EXAMPLE_COLUMNS),
        }

    def _field(self, cells: list[str], table: dict) -> None:
        fn = self.current
        if table["skip"] or fn is None:
            return

        def cell(key: str) -> str:
            at = table.get(key)
            return cells[at].strip() if at is not None and at < len(cells) else ""

        name = cell("name").strip("*_` ")
        starred = cell("name").rstrip("` ").endswith("*")
        if not _FIELD_NAME_RE.match(name):
            return
        where = _PLACES.get(cell("in").lower(), table["place"])
        if not cell("in") and "{" + name + "}" in fn.path:
            where = "path"  # the table lists the value its address names
        if where in BODY_PLACES and fn.method not in _WRITES:
            return
        said = cell("type").lower().strip("*_` ")
        kind = "array" if said.endswith("[]") or said.startswith(("array", "list")) else ""
        kind = kind or _PROSE_TYPES.get(re.split(r"[\s(<,|]", said, maxsplit=1)[0], "string")
        required = starred or cell("required").lower().strip("*_` ") in _YES
        if table.get("optional") is not None:
            required = starred or cell("optional").lower().strip("*_` ") not in _YES
        param: dict = {"name": name, "in": where, "required": required or where == "path"}
        if where in BODY_PLACES:
            param["type"] = kind
        example = cell("example").strip("`")
        if example and not _NOT_A_VALUE_RE.match(example):
            param["example"] = example
        if where in BODY_PLACES:
            stated = sum(1 for p in fn.params if p["in"] in BODY_PLACES)
            if stated >= MAX_BODY_FIELDS:
                return
        self._merge(fn, [param], strong=True)

    # ── code blocks ──────────────────────────────────────────────────────────

    def _take_body(self, fn: ParsedFunction, text: str) -> bool:
        """An example of ``fn``'s request body: its fields, each with the type
        of the value it was given. One example a function; a table says more
        and is not overwritten."""
        if fn.method not in _WRITES or id(fn) in self.body_taken or len(text) > MAX_RAW_BODY:
            return False
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return False
        fields = _json_fields(doc)
        if not fields:
            return False
        self.body_taken.add(id(fn))
        self._merge(fn, fields, strong=False)
        return True

    def _close_fence(self) -> None:
        lines, self.fenced = self.fenced, []
        if self.fenced_chars > MAX_RAW_BODY:
            return  # longer than any example: not read
        text = "\n".join(lines)
        if text.lstrip()[:1] in ("{", "["):
            # A JSON document: an example, and never a place to look for
            # functions in. The request's, unless the words before it say it
            # is the answer's or a parameter list's.
            if self.current is not None and self.mode in ("", "request"):
                self._take_body(self.current, text)
            self.mode = ""
            return
        # Anything else — an HTTP request, a curl command, a list of routes —
        # is read for the functions written in it, and a request for its body.
        last = -1
        for at, line in enumerate(lines):
            if line.lstrip()[:1] == "{" and last != -1:
                break
            if self._mentions(line, example=True):
                last = at
                curl = _CURL_DATA_RE.search(line)
                if curl is not None and self.current is not None:
                    self._take_body(self.current, curl.group(1))
        else:
            return
        if self.current is not None:
            self._take_body(self.current, "\n".join(lines[at:]))

    def done(self) -> list[ParsedFunction]:
        if self.fence is not None:  # a block nobody closed
            self.fence = None
            self._close_fence()
        for fn in self.found.values():
            named = " ".join(p["name"] for p in fn.params[:MAX_PARAMS])
            fn.data_sensitivity = infer_sensitivity(
                f"{fn.path} {fn.name} {fn.business_rules} {fn.source_section} {named}"
            )
        return list(self.found.values())


def read_prose(text: str, default_section: str = "Specification") -> _Prose:
    """Read a description written for people; the functions are its
    :meth:`_Prose.done`, the hosts it named its ``hosts``."""
    reader = _Prose(default_section)
    for number, raw_line in enumerate(text.splitlines()):
        if number % 200 == 0:
            tick()
        if reader.more:
            break  # far past what a catalog holds: the rest is not read
        reader.line(raw_line)
    return reader


def parse_prose(text: str, default_section: str = "Specification") -> list[ParsedFunction]:
    return read_prose(text, default_section).done()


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
    for number, para in enumerate(doc.paragraphs):
        if number % 200 == 0:
            tick()
        txt = para.text.strip()
        if not txt:
            continue
        if para.style and para.style.name and para.style.name.lower().startswith("heading"):
            lines.append(f"# {txt}")
        else:
            lines.append(txt)
    for table in doc.tables:
        tick()
        for row in table.rows:
            cells = [c.text.strip() for c in row.cells]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")  # one table ends where the next begins
    return "\n".join(lines)


def _pdf_to_text(data: bytes) -> str:
    import io

    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    pages: list[str] = []
    for page in reader.pages:
        tick()
        pages.append(page.extract_text() or "")
    return "\n".join(pages)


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
    """safe_load, with a limit on what merge keys copy and on how long it
    takes.

    ``check_node_budget`` bounds a document after it is loaded — but a merge
    key ("<<: [*a, *a]") does its copying while it loads: each merge writes the
    merged pairs into the mapping, nested merges double them, and thirty levels
    in seven hundred bytes exhaust memory before the load returns."""

    def __init__(self, stream) -> None:
        super().__init__(stream)
        self._merged = 0
        self._composed = 0

    def flatten_mapping(self, node) -> None:
        # What a merge key copies in is what is counted: the pairs a mapping
        # has once it is flattened, less those it was written with. (Counting
        # every pair of every mapping refused a large description that used
        # no merge key at all.)
        written = sum(1 for key, _value in node.value if key.tag != "tag:yaml.org,2002:merge")
        super().flatten_mapping(node)
        self._merged += len(node.value) - written
        if self._merged > MAX_YAML_MERGED_PAIRS:
            raise SpecParseError(
                "The YAML document copies more than "
                f"{MAX_YAML_MERGED_PAIRS:,} values through its merge keys; it was not read"
            )

    def compose_node(self, parent, index):
        # Loading is the reader's own loop here: megabytes of YAML are read a
        # node at a time, and the time limit is asked about between them.
        self._composed += 1
        if self._composed % 2000 == 0:
            tick()
        return super().compose_node(parent, index)


def _load_structured(text: str) -> dict | None:
    """Parse as JSON, then YAML. Returns a dict or None if neither applies."""
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except (json.JSONDecodeError, ValueError, RecursionError):
        pass
    try:
        obj = yaml.load(text, Loader=_BoundedLoader)  # noqa: S506 — a SafeLoader subclass
    except (yaml.YAMLError, RecursionError):
        return None
    except TookTooLong as e:
        # YAML is read by a loader written in Python, a few hundred kilobytes
        # a second: megabytes of it meet the limit where JSON would not.
        raise TookTooLong(f"{e}. (A large description is read much faster as JSON.)") from e
    # JSON cannot share nodes; YAML can, and safe_load shares them cheaply.
    # Bound what the document expands to before anything walks it.
    check_node_budget(obj)
    return obj if isinstance(obj, dict) else None


# How much of a text is looked at to tell what it is.
SNIFF_CHARS = 64 * 1024
# A YAML description says so on a line of its own, at the margin.
_YAML_SPEC_RE = re.compile(r"^(?:(?:openapi|swagger)[ \t]*:[ \t]*\S|paths[ \t]*:[ \t]*$)", re.M)
_WSDL_NAMESPACES = ("http://schemas.xmlsoap.org/wsdl/", "http://www.w3.org/ns/wsdl")
# A GraphQL schema and a .proto file are known by how they begin (comments
# aside) and by holding what they are for: a type, a service.
_SDL_FIRST_RE = re.compile(
    r'^(?:"|schema\b|extend\s|directive\s+@|(?:type|input|enum|scalar|interface|union)\s+\w)'
)
_SDL_HOLDS_RE = re.compile(r"^\s*(?:(?:extend\s+)?type\s+\w+[^{\n]*\{|schema\s*[@{])", re.M)
_PROTO_FIRST_RE = re.compile(r"^(?:syntax|edition|package|import|option|service|message)\b")
_PROTO_HOLDS_RE = re.compile(r"^\s*service\s+\w+\s*\{", re.M)


def _first_line(head: str, comment: str) -> str:
    """The first line of ``head`` that is neither empty nor a comment."""
    for line in head.splitlines()[:400]:
        line = line.strip()
        if line and not line.startswith(comment):
            return line
    return ""


def _introspected(doc: dict) -> dict | None:
    """The schema of a GraphQL introspection answer saved as a file."""
    data = doc.get("data") if isinstance(doc.get("data"), dict) else doc
    schema = data.get("__schema") if isinstance(data, dict) else None
    return schema if isinstance(schema, dict) and isinstance(schema.get("types"), list) else None


def read(
    filename: str,
    content_type: str,
    data: bytes,
    host: str = "",
    *,
    where: Where | None = None,
) -> Parsed:
    """Tell what kind of description ``data`` is — by what it holds, its name
    only a hint — and read it into functions, each fitted to what the catalog
    stores and unique by (method, path). Under a time limit: a description
    that takes too long is refused, with the others (:class:`SpecParseError`).

    ``host``: the target's own, for a recording — which holds requests to
    every site a page talked to, and only the target's are its functions.
    ``where``: the target's host and the path of its base URL, for a
    description that says where its API is (OpenAPI's ``servers``, a WSDL's
    address): paths are stored relative to the target's base URL, and a host
    that is not the target's is reported and never kept."""
    with limit():
        if (filename or "").lower().endswith(".har"):
            try:
                doc = json.loads(data)
            except (ValueError, RecursionError) as e:
                raise SpecParseError("This .har file is not a HAR recording (not JSON)") from e
            if not isinstance(doc, dict):
                raise SpecParseError("This .har file is not a HAR recording")
            parsed = Parsed(SpecFormat.HAR, parse_har(doc, host))
            # A recording holds whole paths; a function's is stored relative
            # to the target's base URL, like any other description's.
            base = "/" + "/".join(s for s in (where or Where()).path.split("/") if s)
            outside = 0
            for recorded in parsed.functions if base != "/" else []:
                if recorded.path == base or recorded.path.startswith(base + "/"):
                    recorded.path = recorded.path[len(base) :] or "/"
                else:
                    outside += 1
            if outside:
                parsed.warnings.append(
                    f"{outside} recorded function(s) are not under the path of the target's "
                    f"base URL ({base}). They are asked under it all the same: check them "
                    "before approving."
                )
        else:
            parsed = _detect_and_parse(filename, content_type, data, where or Where())
        out: list[ParsedFunction] = []
        seen: set[tuple[str, str]] = set()
        for number, raw in enumerate(parsed.functions):
            if number % 1000 == 0:
                tick()
            fn = fit(raw)
            if fn is None or (fn.method, fn.path) in seen:
                continue
            seen.add((fn.method, fn.path))
            out.append(fn)
        parsed.functions = out
        parsed.warnings = [_shorten(clean_text(w), 600) for w in parsed.warnings[:20]]
        return parsed


def detect_and_parse(
    filename: str, content_type: str, data: bytes, host: str = ""
) -> tuple[SpecFormat, list[ParsedFunction]]:
    """:func:`read`, for a caller that wants the kind and the functions only."""
    parsed = read(filename, content_type, data, host)
    return parsed.format, parsed.functions


def _prose(fmt: SpecFormat, text: str, section: str, where: Where) -> Parsed:
    """A description written for people. Its reader does not know the target:
    the hosts of the full addresses it saw are compared here, and those that
    are not the target's are reported. Their paths were kept either way."""
    reader = read_prose(text, default_section=section)
    parsed = Parsed(fmt, reader.done(), more=reader.more)
    placing = _Placing(where, parsed.warnings)
    for host in reader.hosts:
        placing.note_host(host)
    placing.say()
    return parsed


def _detect_and_parse(filename: str, content_type: str, data: bytes, where: Where) -> Parsed:
    name = (filename or "").lower()

    # Binary formats: by what the file begins with, else by its name.
    doc_section = filename or "Document"
    if data[:5] == b"%PDF-" or name.endswith(".pdf"):
        return _prose(SpecFormat.PDF, _pdf_to_text(data), doc_section, where)
    if name.endswith(".docx") or data[:4] == b"PK\x03\x04":
        return _prose(SpecFormat.DOCX, _docx_to_text(data), doc_section, where)

    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise SpecParseError("File is not UTF-8 text; use .docx or .pdf for binary specs") from e
    head = text[:SNIFF_CHARS]
    warnings: list[str] = []

    # A SOAP service's description.
    if name.endswith(".wsdl") or (
        head.lstrip()[:1] == "<" and any(ns in head for ns in _WSDL_NAMESPACES)
    ):
        from app.specs import wsdl

        return Parsed(SpecFormat.WSDL, wsdl.parse(data, where, warnings), warnings)

    # A gRPC service's definitions.
    if name.endswith(".proto") or (
        _PROTO_FIRST_RE.match(_first_line(head, "//")) and _PROTO_HOLDS_RE.search(head)
    ):
        from app.specs import proto

        functions, more = proto.parse(text)
        return Parsed(SpecFormat.GRPC, functions, [proto.NOT_SENT], more)

    # A GraphQL schema, as a file.
    if name.endswith((".graphql", ".graphqls", ".gql")) or (
        _SDL_FIRST_RE.match(_first_line(head, "#")) and _SDL_HOLDS_RE.search(head)
    ):
        from app.specs import graphql_sdl

        schema = graphql_sdl.parse(text)
        return Parsed(
            SpecFormat.GRAPHQL, graphql_sdl.functions(schema), [graphql_sdl.HOW_USED], schema=schema
        )

    # Structured JSON/YAML: OpenAPI or Postman — whatever the file is called.
    structured_ext = name.endswith((".json", ".yaml", ".yml"))
    if structured_ext or _looks_json(text) or _YAML_SPEC_RE.search(head):
        doc = _load_structured(text)
        if isinstance(doc, dict):
            if "openapi" in doc or "swagger" in doc:
                return Parsed(SpecFormat.OPENAPI, parse_openapi(doc, where, warnings), warnings)
            if "item" in doc and "info" in doc:
                return Parsed(SpecFormat.POSTMAN, parse_postman(doc))
            if "paths" in doc:  # OpenAPI without the version marker
                return Parsed(SpecFormat.OPENAPI, parse_openapi(doc, where, warnings), warnings)
            answered = _introspected(doc)
            if answered is not None:
                from app.specs import graphql_sdl

                schema = graphql_sdl.bounded(answered)
                return Parsed(
                    SpecFormat.GRAPHQL,
                    graphql_sdl.functions(schema),
                    [graphql_sdl.HOW_USED],
                    schema=schema,
                )
        if structured_ext:
            raise SpecParseError(
                "Structured file is neither a recognizable OpenAPI nor Postman document"
            )

    # Fall back to prose mining (Markdown / plain text).
    return _prose(SpecFormat.MARKDOWN, text, filename or "Specification", where)
