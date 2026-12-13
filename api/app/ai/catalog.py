"""The models this build knows by name, read from ``catalog.yaml`` beside
this file (or from an installation's own copy, ``RS_AI_CATALOG_FILE``).

What is in it: the backend the hosted mode asks, the model a fresh
installation starts on, the names the settings screen suggests, a model for
each seat in each preset, and list prices. Nothing else in the product names
a hosted model, so a provider's new model, a retired one or a changed price
is a change to data.

The file is read once. One that cannot be taken stops the start with the
reason, as a wrong setting does: a price list that is silently not the one
an operator wrote would be worse.

This module imports nothing of the product (``app.config`` reads it for a
default), and calls no model.
"""

from __future__ import annotations

import functools
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

FILE = Path(__file__).with_name("catalog.yaml")
OWN_FILE_VARIABLE = "RS_AI_CATALOG_FILE"
API_VERSION = "defs.riftscope/v1"
KIND = "AiModelCatalog"

SEATS = ("planning", "run", "reading")
PRICE_FIELDS = ("input", "output", "cache_read", "cache_write")
MAX_PRICE = 10_000.0
# A hosted model's id is part of an address in its provider's API: no slash.
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,119}$")
_BACKEND = re.compile(r"^[a-z][a-z0-9_]{0,39}$")


class CatalogError(ValueError):
    """The catalog says something this build cannot take."""


@dataclass(frozen=True)
class Catalog:
    version: str
    backend: str
    default_model: str
    suggested: tuple[str, ...]
    # preset key -> seat -> model
    presets: dict[str, dict[str, str]] = field(default_factory=dict)
    # model -> (input, output, cache_read, cache_write), dollars a million
    prices: dict[str, tuple[float, float, float, float]] = field(default_factory=dict)
    source: str = ""


def _model(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _MODEL.match(value):
        raise CatalogError(f"{where}: a model's name (letters, digits and . _ : @ -)")
    return value


def _price(row: Any, where: str) -> tuple[float, float, float, float]:
    if not isinstance(row, dict) or set(row) != set(PRICE_FIELDS):
        raise CatalogError(f"{where}: the four prices {', '.join(PRICE_FIELDS)}")
    out = []
    for name in PRICE_FIELDS:
        value = row[name]
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise CatalogError(f"{where}: {name} is a number of dollars a million tokens")
        if not 0 <= float(value) <= MAX_PRICE:
            raise CatalogError(f"{where}: {name} is between 0 and {MAX_PRICE:,.0f}")
        out.append(float(value))
    return (out[0], out[1], out[2], out[3])


def parse(doc: Any, *, source: str = "") -> Catalog:
    """A catalog from a parsed document. Raises CatalogError."""
    if not isinstance(doc, dict):
        raise CatalogError("a mapping")
    if doc.get("apiVersion") != API_VERSION or doc.get("kind") != KIND:
        raise CatalogError(f"apiVersion {API_VERSION} and kind {KIND}")
    unknown = set(doc) - {"apiVersion", "kind", "version", "hosted", "prices"}
    if unknown:
        raise CatalogError(f"unknown field(s): {', '.join(sorted(unknown))}")
    version = doc.get("version")
    if not isinstance(version, str) or not version.strip():
        raise CatalogError("version: the day the catalog was last changed")
    hosted = doc.get("hosted")
    if not isinstance(hosted, dict):
        raise CatalogError("hosted: a mapping")
    unknown = set(hosted) - {"backend", "default_model", "suggested", "presets"}
    if unknown:
        raise CatalogError(f"hosted: unknown field(s): {', '.join(sorted(unknown))}")
    backend = hosted.get("backend")
    if not isinstance(backend, str) or not _BACKEND.match(backend):
        raise CatalogError("hosted.backend: the name of a backend")
    default_model = _model(hosted.get("default_model"), "hosted.default_model")
    listed = hosted.get("suggested", [])
    if not isinstance(listed, list) or len(listed) > 40:
        raise CatalogError("hosted.suggested: a list of at most 40 models")
    suggested = tuple(_model(m, "hosted.suggested") for m in listed)
    if len(set(suggested)) != len(suggested):
        raise CatalogError("hosted.suggested: a model is named once")
    presets: dict[str, dict[str, str]] = {}
    rows = hosted.get("presets", {})
    if not isinstance(rows, dict):
        raise CatalogError("hosted.presets: a mapping")
    for key, row in rows.items():
        where = f"hosted.presets.{key}"
        if not isinstance(row, dict) or set(row) != set(SEATS):
            raise CatalogError(f"{where}: a model for each of {', '.join(SEATS)}")
        presets[str(key)] = {seat: _model(row[seat], f"{where}.{seat}") for seat in SEATS}
    prices: dict[str, tuple[float, float, float, float]] = {}
    rows = doc.get("prices", {})
    if not isinstance(rows, dict) or len(rows) > 200:
        raise CatalogError("prices: a mapping of at most 200 models")
    for name, row in rows.items():
        prices[_model(name, "prices")] = _price(row, f"prices.{name}")
    return Catalog(version.strip(), backend, default_model, suggested, presets, prices, source)


def read(path: Path) -> Catalog:
    """The catalog in ``path``. Raises CatalogError with the file's name."""
    try:
        with path.open(encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as e:
        raise CatalogError(f"{path}: cannot be read ({type(e).__name__})") from e
    try:
        return parse(doc, source=str(path))
    except CatalogError as e:
        raise CatalogError(f"{path}: {e}") from e


@functools.lru_cache(maxsize=1)
def current() -> Catalog:
    """The catalog in force: the installation's own file where
    ``RS_AI_CATALOG_FILE`` names one, else the one this build ships."""
    own = (os.environ.get(OWN_FILE_VARIABLE) or "").strip()
    return read(Path(own)) if own else read(FILE)


def default_model() -> str:
    return current().default_model


def is_built_in() -> bool:
    """Whether the catalog in force is the one this build ships."""
    return current().source == str(FILE)
