"""A SOAP service's description (WSDL 1.1), read into functions.

A WSDL says what a service's operations are, what each takes, and where the
service is. Each operation of a SOAP binding that a service's port offers
becomes one function:

  - sent by **POST** to the path of the port's address. Every operation of a
    port shares that address, so the operation's name is written after it as
    a fragment (``/soap/orders#GetOrder``) — a fragment is never sent, and it
    keeps the functions apart in the catalog;
  - with its **SOAPAction** (SOAP 1.1: a header; SOAP 1.2: a parameter of the
    content type), kept in the function's ``request``;
  - with an **envelope template**: the envelope, the operation's element and
    the elements under it as the schema in the WSDL states them, with
    ``{{name}}`` where each leaf element's value goes. Each of those leaves
    is one field of the function (``in: xml``), named by its path under the
    operation's element (``order.id``).

The file is untrusted: it is parsed without a document type, so no entity is
declared, expanded or fetched (app/specs/xmlsafe.py), and nothing it refers to
— an imported schema, an included file — is followed. An element whose type
is defined elsewhere is kept as one field.

Not read: WSDL 2.0, and bindings that are not SOAP (plain HTTP GET and POST
bindings describe what a browser's form would send).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # noqa: S405 — trees built by app.specs.xmlsafe only

from app.specs import xmlsafe
from app.specs.budget import SpecParseError, tick
from app.specs.parsers import (
    IN_XML,
    MAX_BODY_FIELDS,
    MAX_PARSED_FUNCTIONS,
    MAX_TEMPLATE,
    ParsedFunction,
    Where,
    _address,
    _Placing,
    infer_sensitivity,
)

WSDL = "http://schemas.xmlsoap.org/wsdl/"
WSDL2 = "http://www.w3.org/ns/wsdl"
XSD = "http://www.w3.org/2001/XMLSchema"
SOAP11 = "http://schemas.xmlsoap.org/wsdl/soap/"
SOAP12 = "http://schemas.xmlsoap.org/wsdl/soap12/"
ENVELOPE = {
    SOAP11: "http://schemas.xmlsoap.org/soap/envelope/",
    SOAP12: "http://www.w3.org/2003/05/soap-envelope",
}
MAX_DEPTH = 5
_XSD_TYPES = {
    "string": "string", "normalizedString": "string", "token": "string", "anyURI": "string",
    "date": "string", "dateTime": "string", "time": "string", "base64Binary": "string",
    "hexBinary": "string", "QName": "string", "duration": "string", "ID": "string",
    "int": "integer", "integer": "integer", "long": "integer", "short": "integer",
    "byte": "integer", "unsignedInt": "integer", "unsignedLong": "integer",
    "unsignedShort": "integer", "unsignedByte": "integer", "positiveInteger": "integer",
    "nonNegativeInteger": "integer", "negativeInteger": "integer",
    "nonPositiveInteger": "integer", "decimal": "number", "float": "number",
    "double": "number", "boolean": "boolean",
}  # fmt: skip


def _local(qname: str | None) -> str:
    """The name of a reference (``tns:GetOrder``) without its prefix."""
    return (qname or "").rsplit(":", 1)[-1].strip()


def _children(element: ET.Element, namespace: str, name: str) -> list[ET.Element]:
    return [child for child in element if child.tag == f"{{{namespace}}}{name}"]


_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,99}$")


def _name_ok(name: str) -> bool:
    """Whether ``name`` can be written as an element's name as it stands."""
    return _NAME_RE.match(name) is not None


def _attr(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")


class _Schemas:
    """The elements and types the WSDL's own schemas define, by name."""

    def __init__(self, root: ET.Element) -> None:
        self.elements: dict[str, tuple[ET.Element, str, bool]] = {}
        self.types: dict[str, ET.Element] = {}
        for types in _children(root, WSDL, "types"):
            for schema in _children(types, XSD, "schema"):
                namespace = schema.get("targetNamespace", "")
                qualified = schema.get("elementFormDefault") == "qualified"
                for child in schema:
                    name = child.get("name", "")
                    if not name:
                        continue
                    if child.tag == f"{{{XSD}}}element":
                        self.elements.setdefault(name, (child, namespace, qualified))
                    elif child.tag in (f"{{{XSD}}}complexType", f"{{{XSD}}}simpleType"):
                        self.types.setdefault(name, child)

    def content(self, element: ET.Element) -> ET.Element | None:
        """The complex type an element is of: its own, or the one it names."""
        own = _children(element, XSD, "complexType")
        if own:
            return own[0]
        named = self.types.get(_local(element.get("type")))
        return named if named is not None and named.tag == f"{{{XSD}}}complexType" else None

    def members(self, complex_type: ET.Element) -> list[ET.Element]:
        """The elements a complex type holds, in order: those of its sequence,
        its ``all`` or its choice, and of the type it extends."""
        out: list[ET.Element] = []
        stack = [complex_type]
        steps = 0
        while stack and steps < 200:
            steps += 1
            node = stack.pop(0)
            for child in node:
                kind = xmlsafe.local(child.tag)
                if child.tag == f"{{{XSD}}}element":
                    out.append(child)
                elif kind in ("sequence", "all", "choice", "complexContent"):
                    stack.append(child)
                elif kind == "extension":
                    base = self.types.get(_local(child.get("base")))
                    if base is not None and steps < 100:
                        stack.append(base)
                    stack.append(child)
        return out


class _Envelope:
    """One operation's envelope as a template, and its leaves as fields."""

    def __init__(self, schemas: _Schemas) -> None:
        self.schemas = schemas
        self.fields: list[dict] = []
        self.lines: list[str] = []

    def leaf(self, tag: str, path: str, kind: str, required: bool, depth: int) -> None:
        self.fields.append({"name": path, "in": IN_XML, "required": required, "type": kind})
        self.lines.append(f"{'  ' * depth}<{tag}>{{{{{path}}}}}</{tag}>")

    def element(
        self,
        element: ET.Element,
        path: str,
        depth: int,
        required: bool,
        seen: frozenset[str],
        declared: str = "",
        tag: str = "",
    ) -> None:
        """Write one element of the schema: itself where it is a leaf, its
        members where it holds any."""
        if len(self.fields) >= MAX_BODY_FIELDS:
            return
        ref = _local(element.get("ref"))
        if ref and ref in self.schemas.elements:
            element = self.schemas.elements[ref][0]
        name = tag or element.get("name", "") or ref
        if not _name_ok(name.rsplit(":", 1)[-1]):
            return
        needed = required and element.get("minOccurs", "1") != "0"
        type_name = _local(element.get("type"))
        content = self.schemas.content(element)
        members = self.schemas.members(content) if content is not None else []
        if content is None or (type_name and type_name in seen) or depth >= MAX_DEPTH:
            if path:  # the operation's own element is not a field
                kind = _XSD_TYPES.get(type_name, "string" if content is None else "object")
                self.leaf(name, path, kind, needed, depth)
            else:
                self.lines.append(f"{'  ' * depth}<{name}{declared}/>")
            return
        if type_name:
            seen = seen | {type_name}
        self.lines.append(f"{'  ' * depth}<{name}{declared}>")
        for member in members[:MAX_BODY_FIELDS]:
            member_name = member.get("name", "") or _local(member.get("ref"))
            if member_name:
                self.element(
                    member,
                    f"{path}.{member_name}" if path else member_name,
                    depth + 1,
                    needed,
                    seen,
                )
        self.lines.append(f"{'  ' * depth}</{name}>")


def _body(
    operation: str,
    message: ET.Element | None,
    schemas: _Schemas,
    style: str,
    body_namespace: str,
    target_namespace: str,
) -> tuple[list[str], list[dict]]:
    """The lines of what goes in the envelope's body, and its fields."""
    writer = _Envelope(schemas)
    parts = _children(message, WSDL, "part") if message is not None else []
    if style == "rpc":
        # The operation is an element of its own, and each part one under it.
        namespace = body_namespace or target_namespace
        opened = f'ns:{operation} xmlns:ns="{_attr(namespace)}"' if namespace else operation
        writer.lines.append(f"    <{opened}>")
        for part in parts[:MAX_BODY_FIELDS]:
            name = part.get("name", "")
            if not _name_ok(name):
                continue
            named = schemas.types.get(_local(part.get("type")))
            if named is not None and named.tag == f"{{{XSD}}}complexType":
                stand_in = ET.Element(
                    f"{{{XSD}}}element", {"name": name, "type": part.get("type", "")}
                )
                writer.element(stand_in, name, 3, True, frozenset())
            else:
                kind = _XSD_TYPES.get(_local(part.get("type")), "string")
                writer.leaf(name, name, kind, True, 3)
        writer.lines.append(f"    </{'ns:' + operation if namespace else operation}>")
        return writer.lines, writer.fields
    # Document style: each part names an element of the schema (as a rule
    # one, named for the operation, that wraps what the operation takes).
    for part in parts[:5]:
        known = schemas.elements.get(_local(part.get("element")))
        if known is None:
            name = _local(part.get("element")) or part.get("name", "")
            if _name_ok(name):
                writer.lines.append(f"    <{name}/>")
            continue
        element, namespace, qualified = known
        name = element.get("name", "")
        if qualified or not namespace:
            # Its children are in the schema's namespace too: one default
            # declaration covers them.
            declared = f' xmlns="{_attr(namespace)}"' if namespace else ""
            writer.element(element, "", 2, True, frozenset(), declared)
        else:
            # Only the element itself is in the namespace; what is under it
            # is in none.
            declared = f' xmlns:ns="{_attr(namespace)}"'
            writer.element(element, "", 2, True, frozenset(), declared, tag=f"ns:{name}")
    return writer.lines, writer.fields


def parse(data: bytes, where: Where | None = None, warnings: list[str] | None = None) -> list:
    """The functions of a WSDL 1.1 document: one for each operation of each
    SOAP binding a service's port offers. ``where`` and ``warnings`` as for
    an OpenAPI document (app/specs/parsers.py): the path of the port's
    address is kept, relative to the target's base URL, and its host is not."""
    root = xmlsafe.parse(data)
    if xmlsafe.namespace(root.tag) == WSDL2:
        raise SpecParseError("This is a WSDL 2.0 description; WSDL 1.1 is the one that is read")
    if root.tag != f"{{{WSDL}}}definitions":
        raise SpecParseError(
            "This XML is not a WSDL 1.1 description (its root is not wsdl:definitions)"
        )
    target_namespace = root.get("targetNamespace", "")
    schemas = _Schemas(root)
    messages = {m.get("name", ""): m for m in _children(root, WSDL, "message")}
    port_types = {p.get("name", ""): p for p in _children(root, WSDL, "portType")}
    bindings = {b.get("name", ""): b for b in _children(root, WSDL, "binding")}
    placing = _Placing(where, warnings)
    out: list[ParsedFunction] = []
    seen: set[str] = set()
    for service in _children(root, WSDL, "service"):
        for port in _children(service, WSDL, "port"):
            soap = next((ns for ns in (SOAP11, SOAP12) if _children(port, ns, "address")), "")
            binding = bindings.get(_local(port.get("binding")))
            if not soap or binding is None:
                continue
            address = _address(_children(port, soap, "address")[0].get("location", "").strip())
            before = placing.prefix(address)
            path = before or "/"
            said = _children(binding, soap, "binding")
            style = (said[0].get("style") if said else "") or "document"
            port_type = port_types.get(_local(binding.get("type")))
            described = {
                op.get("name", ""): op
                for op in (_children(port_type, WSDL, "operation") if port_type is not None else [])
            }
            for bound in _children(binding, WSDL, "operation"):
                tick()
                name = bound.get("name", "")
                if not _name_ok(name) or f"{path}#{name}" in seen:
                    continue
                if len(out) >= MAX_PARSED_FUNCTIONS:
                    break
                seen.add(f"{path}#{name}")
                how = _children(bound, soap, "operation")
                action = how[0].get("soapAction", "") if how else ""
                op_style = (how[0].get("style") if how else "") or style
                takes = _children(bound, WSDL, "input")
                body = _children(takes[0], soap, "body") if takes else []
                abstract = described.get(name)
                asked = _children(abstract, WSDL, "input") if abstract is not None else []
                message = messages.get(_local(asked[0].get("message"))) if asked else None
                lines, fields = _body(
                    name,
                    message,
                    schemas,
                    op_style,
                    body[0].get("namespace", "") if body else "",
                    target_namespace,
                )
                template = "\n".join(
                    [
                        '<?xml version="1.0" encoding="utf-8"?>',
                        f'<soap:Envelope xmlns:soap="{ENVELOPE[soap]}">',
                        "  <soap:Body>",
                        *lines,
                        "  </soap:Body>",
                        "</soap:Envelope>",
                    ]
                )
                request: dict = {"kind": "soap"}
                if len(template) <= MAX_TEMPLATE:
                    request["template"] = template
                else:
                    fields = []  # no template, so no place for a field's value
                quoted = action.replace('"', "")
                if soap == SOAP11:
                    request["media"] = "text/xml; charset=utf-8"
                    request["headers"] = {"SOAPAction": f'"{quoted}"'}
                else:
                    request["media"] = "application/soap+xml; charset=utf-8"
                    if quoted and len(quoted) <= 200:
                        # SOAP 1.2 names the action in the content type.
                        said_as = f'{request["media"]}; action="{quoted}"'
                        request["headers"] = {"Content-Type": said_as}
                notes = _children(abstract, WSDL, "documentation") if abstract is not None else []
                rules = " ".join((notes[0].text or "").split()) if notes else ""
                section = f"{service.get('name', '') or 'Service'} · {port.get('name', '') or name}"
                out.append(
                    ParsedFunction(
                        name=name,
                        method="POST",
                        path=f"{path}#{name}",
                        params=fields,
                        data_sensitivity=infer_sensitivity(
                            f"{name} {rules} {' '.join(f['name'] for f in fields)}"
                        ),
                        business_rules=rules,
                        source_section=section,
                        request=request,
                    )
                )
    placing.say()
    if not out:
        raise SpecParseError(
            "This WSDL describes no operation of a SOAP binding that a service offers: "
            "nothing to list"
        )
    return out
