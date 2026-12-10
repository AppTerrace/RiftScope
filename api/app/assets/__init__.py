"""Assets and the map: one picture of what a project knows.

A scan keeps what it learned in the place that suits the run: facts with the
target, pages and places with the scan, open ports in a finding's evidence,
an app's backends with its analysis. Each has a route of its own, and nobody
could see them together. This package reads them together, two ways:

- :func:`project_assets` — a project's **assets**: one row per thing found
  (app/assets/inventory.py);
- :func:`target_map` — a target's **map**: its origin, the pages and API
  functions under it, the places a value can be put in, and the findings,
  each with how the newest run left it (app/assets/tree.py);

and, for whoever compares two runs, :func:`assets_as_of_scan` — what one
scan saw, as keys that can be set against another scan's
(app/assets/snapshot.py).

It is a read model. Nothing here sends a request, plans a scan, stores
anything or changes what a scan stores: every function reads rows that are
already there and builds its answer when it is asked. Nothing is cached:
measured against a local database on stored runs at the engine's own caps,
the map of a pentest of eight rounds (800 places a round, 500 pages, 400
calls, 600 open findings) took a little over a tenth of a second in five
queries; the map of a range of 1,000 hosts with six open ports each, the
same; and the assets of a project of 61 targets, 620 scans, 1,000 hosts and
6,000 services under a fifth of a second in ten queries. The number of
queries does not grow with what is stored. What grows is the answer, so each
view is bounded and says what its bound left out, and the map leaves out of
its answer every field that stands at its default.

A target's row counts every open finding of the target, and the rows of the
hosts and services found around it count their own again: the rows are
nested things, and their counts are not to be added up.

Which stored field each view takes
----------------------------------

**Assets** (one row each):

===============  ============================================================
a registered     ``targets``: ``type`` says what it is (web application, API,
target           host, mobile app, network range), ``base_url``/``hostname``
                 its name, ``label``. First and last seen: the first and the
                 newest of its scans that ran (``scans.started_at``), or for
                 a mobile app its analyses (``apk_analyses.created_at``).
                 Technology: its ``target_facts`` of kind ``technology`` and
                 ``database`` (``value``). Open findings: ``findings`` by
                 ``severity`` where ``status`` is an open one.
a host           ``scans.engines[host_discovery|network_services]["hosts"]``
                 (the hosts of a range that answered, by scan); the host of a
                 network finding (``findings.endpoint`` read by
                 ``netscan.host_of``, ``test_class`` one of the two network
                 checks); the hosts an app's analyses name
                 (``apk_analyses.endpoints["hosts"][*]["host"]``).
a service on a   The inventory finding of its host (``param`` =
port             ``tcp/open-ports``): one line of ``evidence`` a port, as
                 ``netscan`` writes it — port, the service's name, whether it
                 said so itself. And the findings about one port (``param`` =
                 ``tcp/<port>:…``, read by ``netscan.port_of``); a
                 ``tcp/<port>:banner:<product>`` names its technology.
an API an        ``scans.seen_api`` (how many calls the newest scan that
application      rendered saw) and ``scans.found_spec["path"]`` (a
calls            description the target served), with how many functions the
                 target's catalog holds (``catalog_functions``).
a storage        ``target_facts`` of kind ``storage``: ``value`` is
address          ``"<service>: <address>"``, with the scans that first and
                 last saw it.
===============  ============================================================

*Seen, not in scope* is said of a row that is not a registered target and
not inside one: a port of a web application's host that no target is served
on, a host only an app names, a storage address. A host of a registered
range, the host a registered application runs on, and the port it is served
on are *in a registered target*.

**Map** (the newest pentest of the target — its rounds read together — or,
where it has none, its newest completed scan):

===============  ============================================================
origin           ``targets.base_url``.
pages            ``scans.site_map["pages"]``: ``path`` (folded as
                 ``crawl.path_template`` folds it), ``status``. An address of
                 another origin is left out.
API functions    ``catalog_functions`` of the target (``method``, ``path``
                 under the target's base path, ``name``, ``status``); and the
                 calls of ``scans.seen_api["log"]["entries"]`` (method and
                 path; a call that is a catalog function is that function).
places           ``scans.places["places"]``: ``method``, ``path``, ``kind``,
                 ``name``, ``source``, ``changes_state``, ``function_id``
                 (which catalog function it belongs to).
state            ``scans.ledger``: ``by_place`` is one mark a place in the
                 order of ``scans.places``; ``gaps`` give the reason for a
                 place not asked at. The rounds are read together by
                 ``ledger.standing``.
findings         ``findings`` of the target that are open: ``endpoint`` and
                 ``param`` say which page and place, ``catalog_function_id``
                 which function. What led to one a follow-up reached is the
                 first line of its ``evidence`` (``followups.led_by``).
hosts, services  As for the assets, for a network range and for a target a
                 port scan was run around.
a mobile app     Its newest analysis: the hosts and paths it names
                 (``apk_analyses.endpoints``), and the app's open findings.
===============  ============================================================

What the stored shapes do not give
----------------------------------

- **When a port was first seen.** The inventory of a host is one finding
  whose evidence each scan rewrites. A port with a finding of its own (an
  exposed service, a known-vulnerable version) has that finding's dates; any
  other port has its host's inventory's, which is the day the host's ports
  were first listed. :func:`assets_as_of_scan` does not have this limit: it
  reads the scan's own request log.
- **The state of a host or a service.** The ledger is about places a value
  can be put in. A host and a service say *listed* or *finding*.
- **Which page a place was found on.** A place is kept by method and path:
  it hangs under the page or function of that address, not under the page
  that linked to it.
- **A page's parameters as a list of their own.** They are the page's query
  places.
- **Anything of a scan made before places and the ledger were stored.** Its
  pages are shown; its places say *no record*.
"""

from app.assets.inventory import project_assets
from app.assets.shapes import (
    AssetOut,
    AssetsOut,
    MapBasisOut,
    MapFindingOut,
    MapNodeOut,
    MapOut,
)
from app.assets.snapshot import AssetSnapshot, assets_as_of_scan, new_assets
from app.assets.tree import target_map

__all__ = [
    "AssetOut",
    "AssetSnapshot",
    "AssetsOut",
    "MapBasisOut",
    "MapFindingOut",
    "MapNodeOut",
    "MapOut",
    "assets_as_of_scan",
    "new_assets",
    "project_assets",
    "target_map",
]
