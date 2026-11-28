"""Reading XML that somebody else wrote.

An uploaded WSDL is untrusted. XML has three ways to make a parser do work,
or reach somewhere, on its author's behalf: entities that expand into one
another (a few hundred bytes that stand for gigabytes), external entities
(a file or an address the parser is asked to fetch), and a document type
that brings either with it. None of them is needed to describe a service, so
a document that declares a document type at all is refused, before anything
it declares is used. Nothing is ever fetched: an ``import`` or ``include`` of
another file is not followed.

Beside that the tree is bounded: how many elements, how deep, how much text.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET  # noqa: S405 — built by hand below; never parses
from xml.parsers import expat

from app.specs.budget import SpecParseError, tick

MAX_ELEMENTS = 200_000
MAX_DEPTH = 80
MAX_TEXT = 4 * 1024 * 1024
MAX_ATTRIBUTES = 64


class UnsafeXml(SpecParseError):
    """The document uses a feature of XML that is not read here."""


def _refuse_doctype(*_args: object) -> None:
    raise UnsafeXml(
        "This XML declares a document type (DTD). Entities and document types are not read: "
        "send the description without one"
    )


def _refuse_external(*_args: object) -> int:
    _refuse_doctype()
    return 0


def parse(data: bytes) -> ET.Element:
    """The root of ``data`` as a tree, names written ``{namespace}local``.

    Refuses a document type, an entity declaration and an external entity;
    refuses a tree past the bounds above. Raises :class:`SpecParseError`."""
    parser = expat.ParserCreate(namespace_separator=" ")
    # No document type, so no entity can be declared — in the document or in
    # a file it names — and none is expanded or fetched.
    parser.StartDoctypeDeclHandler = _refuse_doctype
    parser.EntityDeclHandler = _refuse_doctype
    parser.UnparsedEntityDeclHandler = _refuse_doctype
    parser.ExternalEntityRefHandler = _refuse_external
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.buffer_text = True

    root: list[ET.Element] = []
    stack: list[ET.Element] = []
    counted = [0, 0]  # elements, characters of text

    def name_of(raw: str) -> str:
        namespace, _, local = raw.rpartition(" ")
        return f"{{{namespace}}}{local}" if namespace else local

    def start(raw: str, attributes: dict[str, str]) -> None:
        counted[0] += 1
        if counted[0] > MAX_ELEMENTS:
            raise SpecParseError(
                f"This XML holds more than {MAX_ELEMENTS:,} elements; it was not read"
            )
        if len(stack) >= MAX_DEPTH:
            raise SpecParseError(f"This XML is nested deeper than {MAX_DEPTH} levels")
        if counted[0] % 2000 == 0:
            tick()
        kept = dict(list(attributes.items())[:MAX_ATTRIBUTES])
        element = ET.Element(name_of(raw), {name_of(k): v for k, v in kept.items()})
        if stack:
            stack[-1].append(element)
        else:
            root.append(element)
        stack.append(element)

    def end(_raw: str) -> None:
        stack.pop()

    def text(chunk: str) -> None:
        counted[1] += len(chunk)
        if counted[1] > MAX_TEXT:
            raise SpecParseError("This XML holds more text than is read")
        if not stack:
            return
        element = stack[-1]
        if len(element):
            last = element[-1]
            last.tail = (last.tail or "") + chunk
        else:
            element.text = (element.text or "") + chunk

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    try:
        parser.Parse(data, True)
    except expat.ExpatError as e:
        why = expat.ErrorString(e.code)
        raise SpecParseError(f"This file is not well-formed XML ({why})") from e
    if not root:
        raise SpecParseError("This XML has no root element")
    return root[0]


def local(tag: str) -> str:
    """An element's name without its namespace."""
    return tag.rsplit("}", 1)[-1]


def namespace(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if tag.startswith("{") else ""
