"""What the two views answer with.

Kept beside the assembly rather than in app/schemas.py: nothing else
returns them.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.enums import Severity

# ── assets ───────────────────────────────────────────────────────────────────

AssetKind = Literal[
    "application", "api", "host", "service", "mobile_app", "storage", "network_range"
]
# registered: it is a target of the project. within_target: it is inside one
# (a host of a registered range, the host or the port of a registered
# application). seen: a scan or an analysis saw it and no target covers it.
AssetScope = Literal["registered", "within_target", "seen"]
# How the row came to be known.
AssetSource = Literal["target", "discovery", "port_scan", "app", "page", "browser"]


class SeenByOut(BaseModel):
    """The run that saw something: a scan, or an app's analysis (a build)."""

    kind: Literal["scan", "build"]
    id: uuid.UUID
    at: datetime | None = None


class AssetOut(BaseModel):
    # Stable for as long as the thing is the same thing: a row can be linked to.
    key: str
    kind: AssetKind
    name: str
    # What it is, in a few words: a service's name, an app's label and
    # version, a storage service, a target's label.
    detail: str = ""
    host: str = ""
    port: int | None = None
    scope: AssetScope
    source: AssetSource
    # The target it is, is inside of, or was seen by a run of.
    target_id: uuid.UUID
    target_name: str = ""
    first_seen: SeenByOut | None = None
    last_seen: SeenByOut | None = None
    technology: list[str] = Field(default_factory=list)
    open_findings: dict[Severity, int] = Field(default_factory=dict)


class AssetsOut(BaseModel):
    assets: list[AssetOut]
    # How many there are, by kind and by scope — of all of them, whatever
    # the cap left out.
    total: int
    by_kind: dict[str, int] = Field(default_factory=dict)
    by_scope: dict[str, int] = Field(default_factory=dict)
    left_out: int = 0


# ── the map ──────────────────────────────────────────────────────────────────

NodeKind = Literal[
    "origin",  # the target's own address
    "page",  # an address the crawl was served
    "form",  # an address a form or a script of a page sends to
    "function",  # a function of the catalog, or a call the scan's browser saw
    "address",  # an address a check asked and filed a finding at
    "place",  # where a value goes: a parameter, a field, a header, a cookie
    "range",  # a network range
    "host",
    "service",
    "app",  # a mobile app
    "named_host",  # a host an app names
    "named_path",  # a path an app names on it
]
# Of a place, the ledger's own words (app/scanning/ledger.py), and
# "unknown" where no round kept a ledger. Of what holds places: finding,
# clean (every place asked at), partly (some not), untested (none),
# no_places, unknown. Of a host or a service: listed, finding. Of what an
# app names: named.
NodeState = Literal[
    "finding",
    "clean",
    "with_page",
    "cut_short",
    "not_sent",
    "unknown",
    "partly",
    "untested",
    "no_places",
    "listed",
    "named",
]


class MapFindingOut(BaseModel):
    id: uuid.UUID
    title: str
    severity: Severity
    status: str
    test_class: str = ""
    param: str = ""
    # What an earlier test of the same scan had learned, where a follow-up
    # reached this finding (app/scanning/followups.py); "" otherwise.
    led_by: str = ""


class MapCountsOut(BaseModel):
    """Of the places under a node: how many there are, how many a test got
    through at, how many none did (cut short or not sent), how many have no
    record; and the open findings under it."""

    places: int = 0
    tested: int = 0
    untested: int = 0
    unknown: int = 0
    findings: int = 0


class MapNodeOut(BaseModel):
    id: str
    kind: NodeKind
    label: str
    method: str = ""
    detail: str = ""
    state: NodeState
    # Why a place was not asked at: the ledger's reason.
    why: str = ""
    counts: MapCountsOut = Field(default_factory=MapCountsOut)
    # A place: what kind (query, form, json, path, header, cookie, …), how it
    # was learned, and whether sending it changes something on the target.
    place_kind: str = ""
    source: str = ""
    changes_state: bool = False
    # A function: whether it is in the catalog and how it stands there, and
    # whether the scan's browser saw it called.
    catalog_function_id: uuid.UUID | None = None
    catalog_status: str = ""
    seen_called: bool = False
    # A page: the status it was last served with.
    http_status: int | None = None
    port: int | None = None
    findings: list[MapFindingOut] = Field(default_factory=list)
    children: list[MapNodeOut] = Field(default_factory=list)
    # Children the size bound left out.
    children_left_out: int = 0


class MapBasisOut(BaseModel):
    """Which run the states are read from."""

    kind: Literal["pentest", "scan", "build", "none"]
    pentest_id: uuid.UUID | None = None
    # The scans read, oldest first (a pentest's rounds), or the analysis.
    scan_ids: list[uuid.UUID] = Field(default_factory=list)
    build_id: uuid.UUID | None = None
    rounds: int = 0
    as_of: datetime | None = None
    # Whether any of those scans kept a ledger: without one a place's state
    # is not known.
    has_ledger: bool = False


class MapOut(BaseModel):
    target_id: uuid.UUID
    target_type: str
    basis: MapBasisOut
    root: MapNodeOut
    # Why places were not asked at, by reason: counts.
    why_not: dict[str, int] = Field(default_factory=dict)
    # What the bounds left out, by kind of thing.
    left_out: dict[str, int] = Field(default_factory=dict)


MapNodeOut.model_rebuild()
