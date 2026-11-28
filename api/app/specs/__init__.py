"""Phase 4: spec ingest and Function Catalog construction.

A description of a target's API — Markdown, DOCX, PDF, OpenAPI, Postman, a
browser's recording, a WSDL, a GraphQL schema, a gRPC ``.proto`` — is parsed
into a list of ParsedFunction records: endpoint, params, role, data
sensitivity, business rules and the source section each came from. Parsing is
deterministic and does no network I/O; a human reviews and approves the
catalog before a Focus scan uses it.
"""

from app.specs.parsers import (
    Parsed,
    ParsedFunction,
    SpecParseError,
    Where,
    detect_and_parse,
    read,
)

__all__ = ["Parsed", "ParsedFunction", "SpecParseError", "Where", "detect_and_parse", "read"]
