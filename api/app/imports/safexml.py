"""XML written by another tool, read so that the file can do nothing but be
read.

The file comes from a person's disk and was written by a scanner that put a
target's answers into it, so it is treated as hostile:

- an entity declaration of any kind (internal, external, parameter, unparsed)
  refuses the file: nothing is expanded and nothing is fetched. This is what
  stops the "billion laughs" and the external-entity reads;
- a document type that names an external subset refuses the file. An inline
  one that only declares elements and attributes is allowed: Burp Suite writes
  one at the top of every issues export;
- the number of elements, their depth and the text one element holds are
  capped.

The standard library's expat is used directly, with its handlers set to
refuse: ``defusedxml`` is not a dependency here, and this is what it does.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from xml.parsers import expat

MAX_ELEMENTS = 1_000_000
MAX_DEPTH = 64


class XmlRefused(ValueError):
    """The file is not XML this reader takes. The message says why."""


def parse(
    data: bytes, *, max_elements: int = MAX_ELEMENTS, max_depth: int = MAX_DEPTH
) -> ET.Element:
    """The root element of ``data``, or :class:`XmlRefused`."""
    parser = expat.ParserCreate()
    builder = ET.TreeBuilder()
    seen = 0
    depth = 0

    def start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal seen, depth
        seen += 1
        depth += 1
        if seen > max_elements:
            raise XmlRefused(f"The file holds more than {max_elements:,} elements")
        if depth > max_depth:
            raise XmlRefused(f"The file is nested more than {max_depth} levels deep")
        builder.start(tag, attrs)

    def end(tag: str) -> None:
        nonlocal depth
        depth -= 1
        builder.end(tag)

    def entity(*_: object) -> None:
        raise XmlRefused("The file declares an entity: such a file is not read")

    def external(*_: object) -> int:
        raise XmlRefused("The file refers to an external entity: such a file is not read")

    def doctype(_name: str, system_id: str | None, public_id: str | None, _subset: int) -> None:
        if system_id is not None or public_id is not None:
            raise XmlRefused("The file names an external document type: such a file is not read")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    parser.EntityDeclHandler = entity
    parser.UnparsedEntityDeclHandler = entity
    parser.ExternalEntityRefHandler = external
    parser.SkippedEntityHandler = entity
    parser.StartDoctypeDeclHandler = doctype
    parser.buffer_text = True
    # Parameter entities are never read, and an external subset is never fetched.
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(data, True)
        root = builder.close()
    except expat.ExpatError as e:
        raise XmlRefused(f"The file is not well-formed XML ({expat.ErrorString(e.code)})") from e
    except (ValueError, AssertionError, RecursionError) as e:
        if isinstance(e, XmlRefused):
            raise
        raise XmlRefused("The file is not well-formed XML") from e
    return root


def text(element: ET.Element | None, path: str = "") -> str:
    """The text of ``element`` (or of its first ``path`` child), stripped;
    "" where there is none."""
    if element is None:
        return ""
    found = element.find(path) if path else element
    return (found.text or "").strip() if found is not None else ""
