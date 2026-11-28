"""How long reading one description may take.

A description is whatever was uploaded. Each reader bounds what it reads —
sizes, depths, counts — so that no file of the size an upload may have takes
long. This is the limit behind those: a reader says where it is every so
often (:func:`tick`), and one that has gone on past the limit ends with a
refusal a person can read, instead of holding a worker for as long as the
file likes.

The limit is cooperative: it ends a reader between two of its own steps (a
line, a path, a node, a page), not inside a library call. It belongs to the
thread that is reading, so two uploads read at once each have their own.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

# What reading one description may take, in seconds.
MAX_PARSE_SECONDS = 20.0

_state = threading.local()


class SpecParseError(ValueError):
    """The uploaded file could not be parsed as a usable spec."""


class TookTooLong(SpecParseError):
    """Reading went on past the limit and was ended."""


@contextmanager
def limit(seconds: float | None = None) -> Iterator[None]:
    """Read under a time limit: :func:`tick` raises once it has passed. Nested,
    the outer limit stays the one that counts."""
    outer = getattr(_state, "deadline", None)
    if outer is None:
        _state.deadline = time.monotonic() + (MAX_PARSE_SECONDS if seconds is None else seconds)
        _state.seconds = MAX_PARSE_SECONDS if seconds is None else seconds
    try:
        yield
    finally:
        if outer is None:
            _state.deadline = None


def tick() -> None:
    """Called between a reader's steps: ends the reading when its time is up.
    Outside :func:`limit` it does nothing."""
    deadline = getattr(_state, "deadline", None)
    if deadline is not None and time.monotonic() > deadline:
        raise TookTooLong(
            f"This description took longer than {getattr(_state, 'seconds', 0):g} seconds to "
            "read and was not read to its end. Send a smaller one, or one part of it at a time"
        )
