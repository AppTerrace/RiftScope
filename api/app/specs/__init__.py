"""Phase 4: spec ingest and Function Catalog construction.

A spec (Markdown / DOCX / PDF / OpenAPI / Postman) is parsed into a list of
ParsedFunction records — endpoint, params, role, data sensitivity, business
rules and the source section each came from. Parsing is deterministic and does
no network I/O; a human reviews and approves the catalog before a Focus scan
uses it.
"""

from app.specs.parsers import ParsedFunction, SpecParseError, detect_and_parse

__all__ = ["ParsedFunction", "SpecParseError", "detect_and_parse"]
