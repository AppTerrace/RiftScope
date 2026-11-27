"""Routes and API paths read out of a script file.

An application drawn in the browser has nothing in its HTML: one ``<div>``
and a script. A crawl that reads links finds ``/`` and stops. Where the
application goes is in the script — the views its router knows
(``path: "search"``) and the addresses of its own API it calls
(``"/rest/products/search"``) — as plain strings.

Here those strings are read. What comes out is a list of *candidates*, never
more:

  - An **endpoint** is an address of the target's own, as the script wrote
    it. The crawl asks for each once, by GET, as it asks for a link — through
    the scan's client, so scope, the excluded paths, the budget and the rate
    apply — and what answers is a page like any other. None becomes an
    approved function of the Function Catalog by being found here.
  - A **route** is a view of the application. Where the application keeps
    its views in the fragment (``#/search``) the scan's browser is handed
    them to open; where it keeps them in the path they are asked for like
    links.

An address named for what asking for it does (``/api/basket/checkout``,
``/logout``) is left out, whatever keys the scan has: a string in a script is
not a link a visitor is offered. A path with a placeholder (``/users/:id``)
is asked for with a value of its kind in it (``1``).

Nothing here sends anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.scanning.actions import action_word

# Candidates kept from the scripts of one run: each endpoint costs a request.
MAX_ENDPOINTS = 60
MAX_ROUTES = 40

_STATIC = re.compile(
    r"\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp[34]|webm"
    r"|wav|ogg|pdf|zip|gz|wasm|html?|md|txt)$",
    re.I,
)
# A string that is a path of this site: it begins with one slash, and what
# follows is what an address is written with. A placeholder may stand for a
# segment, in a router's form (:id) or a specification's ({id}).
_PATH = r"/(?!/)(?:[A-Za-z0-9_\-.~%]+|:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})(?:/(?:[A-Za-z0-9_\-.~%]+|:[A-Za-z_]\w*|\{[A-Za-z_]\w*\}))*/?"  # noqa: E501
_LITERAL = re.compile(r"""(?<![\w$)\]])(["'`])(""" + _PATH + r""")(\?[A-Za-z0-9_\-=&.%]*)?\1""")
# The first segment of an address that is, as a rule, an API's.
_API_FIRST = re.compile(
    r"^/(?:api|apis|rest|v\d+|graphql|gql|rpc|ajax|json|data|services?|ws|b2b|backend|internal"
    r"|auth|oauth|account|users?|admin|search|query)(?:/|$)",
    re.I,
)
# A view of a router's table: Angular's, Vue's, React Router's.
_ROUTE = re.compile(
    r"""(?<![\w$])path\s*:\s*(["'`])((?:/?[A-Za-z0-9_\-]+|/?:[A-Za-z_]\w*)(?:/(?:[A-Za-z0-9_\-]+|:[A-Za-z_]\w*))*)\1"""  # noqa: E501
)
# How an application says it keeps its views in the fragment.
_HASH_ROUTING = re.compile(
    r"useHash\s*:\s*(?:!0|true)|HashLocationStrategy|createHashRouter|createWebHashHistory"
    r"|HashRouter\b|mode\s*:\s*[\"']hash[\"']"
)
_PLACEHOLDER = re.compile(r":[A-Za-z_]\w*|\{[A-Za-z_]\w*\}")
# Words that are a file's path inside the program, not an address of the site.
_NOT_AN_ADDRESS = re.compile(r"^/(?:node_modules|src|dist|build|usr|etc|var|tmp|home|bin)(?:/|$)")


@dataclass
class Mined:
    """What one script, or the scripts of a run, named."""

    endpoints: list[str] = field(default_factory=list)  # "/rest/products/search?q="
    routes: list[str] = field(default_factory=list)  # "search", "order-history/1"
    hash_routing: bool = False

    def add(self, other: Mined) -> None:
        self.endpoints = list(dict.fromkeys([*self.endpoints, *other.endpoints]))[:MAX_ENDPOINTS]
        self.routes = list(dict.fromkeys([*self.routes, *other.routes]))[:MAX_ROUTES]
        self.hash_routing = self.hash_routing or other.hash_routing


def _filled(path: str) -> str:
    return _PLACEHOLDER.sub("1", path)


# Words left out of the action words on purpose, because a link so named is
# as often a page with a form on it (app/scanning/actions.py). A string in a
# script is not a link a visitor is offered: here they count.
_STRICT = (
    "checkout", "pay", "buy", "send", "transfer", "invite", "install", "withdraw",
    "subscribe", "unsubscribe", "confirm", "reset", "save", "create", "new", "edit",
    "apply", "redeem", "erase", "export", "import", "sync", "refresh", "rotate",
    "change", "update", "set", "generate", "start", "stop", "run", "trigger",
)  # fmt: skip
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _acts(path: str) -> bool:
    """Whether the address is named for what asking for it does. A name
    written in one word (``saveLoginIp``) is read as its words."""
    spelled = _CAMEL.sub("-", path)
    try:
        return action_word(f"http://x{spelled}", _STRICT) is not None or "logout" in path.lower()
    except ValueError:
        return True


def read(text: str) -> Mined:
    """The endpoints and the routes a script names. Those of an API first:
    where there are more than a run asks about, they are the ones kept."""
    if not text:
        return Mined()
    api: dict[str, None] = {}
    other: dict[str, None] = {}
    for found in _LITERAL.finditer(text):
        path, query = found.group(2), found.group(3) or ""
        if len(path) < 3 or len(path) > 160 or _STATIC.search(path.rstrip("/")):
            continue
        if _NOT_AN_ADDRESS.match(path) or not re.search(r"[A-Za-z]{2}", path):
            continue
        address = _filled(path)
        if _acts(address):
            continue
        # With its query as the script wrote it: what a value there is says
        # what the parameter is for (``?name=readme.txt`` names a file), and
        # it is what the page itself would send.
        if 1 < len(query) <= 200:
            address += query
        (api if _API_FIRST.match(path) else other).setdefault(address)
    routes: dict[str, None] = {}
    for found in _ROUTE.finditer(text):
        route = _filled(found.group(2)).strip("/")
        if route and len(route) <= 120 and not _acts("/" + route):
            routes.setdefault(route)
    return Mined(
        endpoints=[*api, *other][:MAX_ENDPOINTS],
        routes=list(routes)[:MAX_ROUTES],
        hash_routing=_HASH_ROUTING.search(text) is not None,
    )
