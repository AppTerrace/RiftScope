"""A recorded flow, run again with one thing wrong each time.

What an application lets a person do in several steps — put something in a
basket, state where it goes, pay, confirm — it often checks only in the
order its own pages ask. Whether the last step can be had without the one
before it, whether a step meant to happen once happens twice, whether a
price the first step set is still the price at the last: no single request
shows that. A flow does.

It is tested in three stages, each with a person between it and the next.

**Learning** (:func:`chain_of`; both keys — it does what the flow does,
once). The scan's browser, signed in, walks the recorded steps
(app/scanning/flow_steps.py). Every request its pages make is asked of the
scan's client and sent for the scan, to the target's own origin only. What
is kept of them is the *chain*: the requests that change something, in
order — their method, their address, the names of what they carry — and the
reads a later request takes a value from. A value that an earlier answer
gave (a token of the form, the number of the order just made) is kept as
where it came from, not as what it was: the next run is given its own.

**Review.** A person reads the chain and says what the tests may rest on
(:func:`clean_marks`): which request is a step that must not be left out,
which may happen only once, which value an earlier step had settled, and
what the flow's success looks like. Nothing is guessed where they said
nothing: an unmarked chain has no tests.

**Testing** (:func:`run`; both keys). The engine repeats the chain itself,
request by request, with the values each run's own answers give it — and
with one thing wrong:

  ===============  =======================================  ==========
  a step left out  the chain without a step that must not    CWE-841
                   be left out; the flow still succeeds
  a step twice     a step that may happen once, sent again   CWE-837
                   where it stands; taken like the first
  a value changed  a settled number sent lowered, as zero    CWE-472
                   and negative; the flow still succeeds
  two at once      a once-only step sent twice in the same   CWE-362
                   instant; both taken
  ===============  =======================================  ==========

First the chain is run unchanged. Where that does not end in what the
reviewer called success, the engine cannot repeat this flow — it needs
something a page's script makes — and says so, and tests nothing.

**What it leaves behind.** A flow that places an order places one each time
it runs to its end; what a run made cannot be taken back by something that
does not know what it was. The plan says how often the flow runs to its end,
and lists every request of every test (:func:`tests_of`) — the run sends
those and no others.

Bounds: eight requests that change something in a flow, one flow a scan,
sixty such requests in a scan's tests, three pairs sent at once.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import attacks, exchanges
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

_CLASS = DestructiveClass.BUSINESS_FLOW

# A flow: the requests of it that change something, and the reads beside
# them that a later request takes a value from.
MAX_STEPS = 8
MAX_READS = 8
# What the tests of one scan send that changes something.
MAX_REQUESTS = 60
# Tests of each kind in one scan.
MAX_LEFT_OUT = 2
MAX_TWICE = 2
MAX_VALUES = 2
MAX_PAIRS = 3
# What is read of one request and one answer while learning.
MAX_FIELDS = 40
MAX_BODY = 8 * 1024
MAX_ANSWER = 64 * 1024
MAX_PATH = 2048
MAX_SUCCESS = 200
# What a value changed is sent as.
VARIANTS = ("lowered", "zero", "negative")

LEARN, TEST = "learn", "test"
CONTROL, LEFT_OUT, TWICE, VALUE, PAIR = "control", "left_out", "twice", "value", "pair"

_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_FORM = "application/x-www-form-urlencoded"
# A request header that carries a token of the page beside the body.
_TOKEN_HEADERS = ("x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken")
# A field that takes the account's password again (a step that asks who is
# there): never kept — a test sends the scan's own login's. What else a
# person typed while recording is the test's data, a test card included.
_SECRET = re.compile(r"passw|pwd|kata[\s_-]?sandi", re.I)
# A value short enough to be anything is matched to an earlier answer only
# where the place it was found is named for what it is.
_ID_LIKE = re.compile(r"(?:^|[-_.])(?:id|uuid|key|ref|token|number|no|code)$|Id$", re.I)
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")


class NotAFlow(ValueError):
    """What a walk produced is not a flow that can be tested, and why."""


# ── Reading what the browser saw ─────────────────────────────────────────────


class _Page(HTMLParser):
    """The inputs and the named meta tags of a page: where a form keeps its
    token, and a page the number of what it shows."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.inputs: dict[str, str] = {}
        self.metas: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        got = {k.lower(): (v or "") for k, v in attrs}
        if tag == "input" and got.get("name") and "value" in got:
            self.inputs.setdefault(got["name"], got["value"])
        elif tag == "meta" and got.get("name") and "content" in got:
            self.metas.setdefault(got["name"], got["content"])


def _read_page(text: str) -> _Page:
    page = _Page()
    # (A page that cannot be read holds nothing to take.)
    with contextlib.suppress(Exception):
        page.feed(text[:MAX_ANSWER])
    return page


def _flat(doc: Any, prefix: str = "", out: dict[str, Any] | None = None) -> dict[str, Any]:
    """The leaves of a JSON document by their path (``order.items.0.id``)."""
    out = {} if out is None else out
    if len(out) >= 4 * MAX_FIELDS:
        return out
    if isinstance(doc, dict):
        for key, value in doc.items():
            if isinstance(key, str) and key and "." not in key:
                _flat(value, f"{prefix}.{key}" if prefix else key, out)
    elif isinstance(doc, list):
        for index, value in enumerate(doc[:20]):
            _flat(value, f"{prefix}.{index}" if prefix else str(index), out)
    elif prefix:
        out[prefix] = doc
    return out


def _unflat(leaves: Mapping[str, Any]) -> Any:
    """A JSON document from its leaves: a part that is a number is a place
    in a list."""
    root: dict[str, Any] = {}
    for path, value in leaves.items():
        node = root
        parts = path.split(".")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            if not isinstance(node, dict):
                break
        else:
            node[parts[-1]] = value

    def lists(node: Any) -> Any:
        if not isinstance(node, dict):
            return node
        done = {k: lists(v) for k, v in node.items()}
        if done and all(k.isdigit() for k in done):
            return [done[k] for k in sorted(done, key=int)]
        return done

    return lists(root)


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if value is None:
        return "null"
    return "text"


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def _typed(text: str, kind: str) -> Any:
    """A kept value as its body carries it."""
    if kind == "number":
        try:
            return int(text) if re.fullmatch(r"-?\d+", text) else float(text)
        except ValueError:
            return text
    if kind == "bool":
        return text == "true"
    if kind == "null":
        return None
    return text


def _answer_kind(content_type: str, text: str) -> str:
    low = (content_type or "").lower()
    if "json" in low or text.lstrip()[:1] in ("{", "["):
        return "json"
    if "html" in low or "<" in text[:200]:
        return "html"
    return "other"


def _given(answer: Mapping[str, Any]) -> dict[str, tuple[str, str]]:
    """What an answer gave, by value: where each could be read again
    ("json", "input", "meta", "location") and under which name."""
    out: dict[str, tuple[str, str]] = {}
    text = str(answer.get("answer") or "")[:MAX_ANSWER]
    kind = _answer_kind(str(answer.get("answer_type") or ""), text)
    if kind == "json":
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        for path, value in _flat(doc).items():
            if _kind(value) in ("text", "number"):
                out.setdefault(_text(value), ("json", path))
    elif kind == "html":
        page = _read_page(text)
        for name, value in page.inputs.items():
            out.setdefault(value, ("input", name))
        for name, value in page.metas.items():
            out.setdefault(value, ("meta", name))
    location = str(answer.get("location") or "")
    if location:
        parts = urlsplit(location)
        for index, segment in enumerate(parts.path.split("/")):
            if segment:
                out.setdefault(segment, ("location", str(index)))
        for name, value in parse_qsl(parts.query, keep_blank_values=True):
            out.setdefault(value, ("location", f"?{name}"))
    return out


def _matches(value: str, where: tuple[str, str], named: str) -> bool:
    """Whether ``value``, found again in an earlier answer, is taken to come
    from there. What an application makes up looks made up — it has a digit
    in it and some length, or is long — and that is taken from wherever it
    was found. A short number (a quantity, a price, the 7 of a product) is
    taken only where one of the two places is named for an identifier. A
    word (``checkout``, ``lamp``) is what the flow itself says."""
    if not value or any(c.isspace() for c in value):
        return False
    if len(value) >= 20 or (len(value) >= 6 and any(c.isdigit() for c in value)):
        return not value.replace(".", "").replace(",", "").isdigit() or len(value) >= 9
    if value in ("0", "1", "true", "false") or not value.isdigit():
        return False
    return bool(_ID_LIKE.search(where[1]) or _ID_LIKE.search(named))


def _taken(answer: tuple[int, dict[str, str], str], where: str, name: str) -> str | None:
    """The value an answer of this run gives at the place the learned one
    gave it. None where it gives none."""
    _status, headers, text = answer
    if where == "json":
        try:
            doc = json.loads(text)
        except ValueError:
            return None
        value = _flat(doc).get(name)
        return None if value is None else _text(value)
    if where in ("input", "meta"):
        page = _read_page(text)
        return (page.inputs if where == "input" else page.metas).get(name)
    if where == "location":
        parts = urlsplit(headers.get("location", ""))
        if name.startswith("?"):
            return dict(parse_qsl(parts.query, keep_blank_values=True)).get(name[1:])
        segments = parts.path.split("/")
        return segments[int(name)] if name.isdigit() and int(name) < len(segments) else None
    return None


# ── The chain ────────────────────────────────────────────────────────────────


def _body_fields(content_type: str, body: str) -> tuple[str, list[dict[str, Any]]]:
    """How a body is carried, and its fields: (content, [{name, value, kind}])."""
    low = (content_type or "").lower()
    if not body:
        return "none", []
    if _FORM in low:
        pairs = parse_qsl(body, keep_blank_values=True)[:MAX_FIELDS]
        return "form", [{"name": n, "value": v, "kind": "text"} for n, v in pairs]
    if "json" in low:
        try:
            doc = json.loads(body)
        except ValueError:
            return "opaque", []
        if not isinstance(doc, dict):
            return "opaque", []
        leaves = list(_flat(doc).items())[:MAX_FIELDS]
        return "json", [{"name": n, "value": _text(v), "kind": _kind(v)} for n, v in leaves]
    return "opaque", []


def chain_of(seen: Sequence[Mapping[str, Any]], base_url: str) -> list[dict[str, Any]]:
    """The chain of a flow, from what the browser's pages asked for while it
    was walked — each ``{method, url, type, content_type, body, status,
    answer_type, location, answer}``. Raises :class:`NotAFlow` where what was
    seen is not a flow these tests can repeat."""
    origin = _origin(base_url)
    links: list[dict[str, Any]] = []
    answers: list[Mapping[str, Any]] = []
    for raw in seen:
        if not isinstance(raw, Mapping):
            continue
        method = str(raw.get("method") or "GET").upper()
        url = str(raw.get("url") or "")
        if _origin(url) != origin or len(url) > MAX_PATH:
            continue
        parts = urlsplit(url)
        writes = method in _WRITES
        if raw.get("body_cut") and writes:
            raise NotAFlow(
                f"{method} {parts.path} carries more than {MAX_BODY // 1024} KiB: not a "
                "request a test repeats"
            )
        content, fields = (
            _body_fields(str(raw.get("content_type") or ""), str(raw.get("body") or ""))
            if writes
            else ("none", [])
        )
        if content == "opaque":
            raise NotAFlow(
                f"{method} {parts.path} carries a body that is neither a form's fields nor a "
                "JSON document (a file, or another format): not a request a test repeats"
            )
        link: dict[str, Any] = {
            "method": method,
            "path": parts.path or "/",
            "writes": writes,
            "content": content,
            "segments": [],
            "query": [
                {"name": n, "value": v, "kind": "text"}
                for n, v in parse_qsl(parts.query, keep_blank_values=True)[:MAX_FIELDS]
            ],
            "fields": fields,
            "token": None,
            "status": int(raw.get("status") or 0),
            "led_to": urlsplit(str(raw.get("location") or "")).path,
            "answer": _answer_kind(
                str(raw.get("answer_type") or ""), str(raw.get("answer") or "")[:400]
            ),
        }
        given = raw.get("headers")
        headers: Mapping[str, Any] = given if isinstance(given, Mapping) else {}
        for name in _TOKEN_HEADERS:
            if headers.get(name):
                link["token"] = {"header": name, "value": str(headers[name])[:400]}
                break
        # Where each value came from: the latest earlier answer that gave it.
        gave = [_given(a) for a in answers]

        def source(value: str, named: str, gave: list[dict[str, tuple[str, str]]] = gave) -> Any:
            for index in range(len(gave) - 1, -1, -1):
                where = gave[index].get(value)
                if where is not None and _matches(value, where, named):
                    return {"link": index, "where": where[0], "name": where[1]}
            return None

        for index, segment in enumerate(link["path"].split("/")):
            came = source(segment, "id") if segment else None
            if came is not None:
                link["segments"].append({"at": index, "from": came})
        for entry in [*link["query"], *link["fields"]]:
            if _SECRET.search(entry["name"]):
                entry.update(value="", secret=True)
                continue
            came = source(entry["value"], entry["name"])
            if came is not None:
                entry.update(value="", **{"from": came})
        if link["token"] is not None:
            came = source(link["token"]["value"], "token")
            link["token"] = {"header": link["token"]["header"], "from": came} if came else None
        links.append(link)
        answers.append(raw)
    return _kept(links)


def _refs(link: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every place of a link that says where a value comes from."""
    out = [s["from"] for s in link["segments"]]
    out += [e["from"] for e in [*link["query"], *link["fields"]] if e.get("from")]
    if link.get("token"):
        out.append(link["token"]["from"])
    return out


def _kept(links: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The requests that change something, and the reads one of them — or a
    read one of them needs — takes a value from. The rest is the pages a
    person looked at on the way."""
    writes = [i for i, link in enumerate(links) if link["writes"]]
    if not writes:
        raise NotAFlow(
            "walking the flow sent nothing that changes anything (no POST, PUT, PATCH or "
            "DELETE to the target): there is nothing for these tests to repeat"
        )
    if len(writes) > MAX_STEPS:
        raise NotAFlow(
            f"walking the flow sent {len(writes)} requests that change something; a flow is "
            f"at most {MAX_STEPS}. Record a shorter one"
        )
    keep = set(writes)
    pending = list(writes)
    while pending:
        for ref in _refs(links[pending.pop()]):
            if ref["link"] not in keep:
                keep.add(ref["link"])
                pending.append(ref["link"])
    reads = [i for i in sorted(keep) if not links[i]["writes"]]
    if len(reads) > MAX_READS:
        raise NotAFlow(
            f"the flow's requests take values from {len(reads)} pages read on the way; a flow "
            f"is at most {MAX_READS}"
        )
    order = sorted(keep)
    place = {old: new for new, old in enumerate(order)}
    out = []
    for old in order:
        link = links[old]
        for ref in _refs(link):
            ref["link"] = place[ref["link"]]
        out.append(link)
    return out


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme.lower(), (parts.hostname or "").lower(), port


def shown_path(link: Mapping[str, Any]) -> str:
    """A link's address as a person reads it: a segment an earlier answer
    gives is a placeholder."""
    segments = link["path"].split("/")
    for index, entry in enumerate(link.get("segments") or ()):
        if entry["at"] < len(segments):
            segments[entry["at"]] = f"{{{index + 1}}}"
    return "/".join(segments)


def place(link: Mapping[str, Any]) -> str:
    return f"{link['method']} {shown_path(link)}"


def read_chain(raw: Any) -> list[dict[str, Any]]:
    """A stored chain, read again: a stored flow is a document, and only the
    shapes this module wrote are taken. [] for one that is not a chain."""
    out: list[dict[str, Any]] = []
    try:
        for link in raw if isinstance(raw, list) else []:
            entry: dict[str, Any] = {
                "method": str(link["method"]),
                "path": str(link["path"])[:MAX_PATH],
                "writes": bool(link["writes"]),
                "content": str(link["content"]),
                "segments": [
                    {"at": int(s["at"]), "from": _ref(s["from"], len(out))}
                    for s in link.get("segments") or []
                ],
                "query": [_entry(e, len(out)) for e in (link.get("query") or [])[:MAX_FIELDS]],
                "fields": [_entry(e, len(out)) for e in (link.get("fields") or [])[:MAX_FIELDS]],
                "token": (
                    {
                        "header": str(link["token"]["header"]),
                        "from": _ref(link["token"]["from"], len(out)),
                    }
                    if link.get("token")
                    else None
                ),
                "status": int(link.get("status") or 0),
                "led_to": str(link.get("led_to") or "")[:MAX_PATH],
                "answer": str(link.get("answer") or "other"),
            }
            if (
                entry["method"] not in (*_WRITES, "GET")
                or entry["writes"] != (entry["method"] in _WRITES)
                or entry["content"] not in ("form", "json", "none")
                or entry["token"] is not None
                and entry["token"]["header"] not in _TOKEN_HEADERS
            ):
                return []
            out.append(entry)
    except (KeyError, TypeError, ValueError):
        return []
    if not out or sum(1 for link in out if link["writes"]) > MAX_STEPS:
        return []
    return out


def _ref(raw: Any, before: int) -> dict[str, Any]:
    ref: dict[str, Any] = {
        "link": int(raw["link"]),
        "where": str(raw["where"]),
        "name": str(raw["name"])[:300],
    }
    if not 0 <= ref["link"] < before or ref["where"] not in ("json", "input", "meta", "location"):
        raise ValueError("a value comes from nowhere this chain has")
    return ref


def _entry(raw: Any, before: int) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": str(raw["name"])[:300],
        "value": str(raw.get("value") or "")[:MAX_BODY],
        "kind": str(raw.get("kind") or "text"),
    }
    if entry["kind"] not in ("text", "number", "bool", "null"):
        raise ValueError("a field of a kind this chain does not have")
    if raw.get("secret"):
        entry.update(value="", secret=True)
    elif raw.get("from"):
        entry.update(value="", **{"from": _ref(raw["from"], before)})
    return entry


def describe(chain: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The chain as a person reviews it: each request, what it carries by
    name, which of that an earlier answer gives, and how it was answered.
    The values a person typed are shown; a secret's is not."""
    out = []
    for index, link in enumerate(chain):
        out.append(
            {
                "index": index,
                "request": place(link),
                "writes": link["writes"],
                "fields": [
                    {
                        "name": e["name"],
                        "kind": e["kind"],
                        "value": "" if e.get("secret") or e.get("from") else e["value"][:200],
                        "comes_from": (f"request {e['from']['link'] + 1}" if e.get("from") else ""),
                        "secret": bool(e.get("secret")),
                        "number": bool(
                            not e.get("from")
                            and not e.get("secret")
                            and _NUMBER.fullmatch(e["value"] or "")
                        ),
                    }
                    for e in link["fields"]
                ],
                "status": link["status"],
                "led_to": link["led_to"],
            }
        )
    return out


def fingerprint(chain: Sequence[Mapping[str, Any]], marks: Mapping[str, Any]) -> str:
    """What a plan was made for: the chain and what the reviewer said of it."""
    text = json.dumps([list(chain), dict(marks)], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:32]


# ── What the reviewer said ───────────────────────────────────────────────────


def clean_marks(chain: Sequence[Mapping[str, Any]], raw: Any) -> dict[str, Any]:
    """What a reviewer said of a chain, checked against it. Raises
    ``ValueError`` with what is wrong, in words."""
    raw = raw if isinstance(raw, Mapping) else {}
    writes = {i for i, link in enumerate(chain) if link["writes"]}

    def steps(key: str, what: str) -> list[int]:
        given = raw.get(key) or []
        if not isinstance(given, list) or not all(isinstance(i, int) for i in given):
            raise ValueError(f"{what}: name the requests by their number")
        if not set(given) <= writes:
            raise ValueError(f"{what}: only a request that changes something can be marked")
        return sorted(set(given))

    must = steps("must", "a step that must not be left out")
    once = steps("once", "a step that may happen only once")
    last = max(writes) if writes else -1
    if last in must:
        raise ValueError(
            "the flow's last request cannot be the step that is left out: it is what the "
            "flow is run for"
        )
    values: list[dict[str, Any]] = []
    for entry in raw.get("values") or []:
        if not isinstance(entry, Mapping):
            raise ValueError("a settled value names a request and one of its fields")
        index, name = entry.get("link"), str(entry.get("field") or "")
        if not isinstance(index, int) or index not in writes:
            raise ValueError("a settled value is a field of a request that changes something")
        found = next((f for f in chain[index]["fields"] if f["name"] == name), None)
        if found is None:
            raise ValueError(f"request {index + 1} carries no field '{name[:60]}'")
        if found.get("from") or found.get("secret") or not _NUMBER.fullmatch(found["value"]):
            raise ValueError(
                f"'{name[:60]}' is not a number the flow sends itself: only such a value is "
                "sent lowered, as zero and negative"
            )
        if {"link": index, "field": name} not in values:
            values.append({"link": index, "field": name})
    success = " ".join(str(raw.get("success") or "").split())[:MAX_SUCCESS]
    if (must or once or values) and len(success) < 3:
        raise ValueError(
            "say what the flow's success looks like: a few words the last answer (or the "
            "page it leads to) shows when the flow went through, and not otherwise"
        )
    return {"must": must, "once": once, "values": values, "success": success}


# ── The tests of a plan ──────────────────────────────────────────────────────

# In a test's order, a number that is not a place of the chain: the page a
# request of the chain leads to, read to see what the request did. ``-1 - i``
# is "GET what request i leads to".


def _reading(index: int) -> int:
    return -1 - index


def _needs(chain: Sequence[Mapping[str, Any]], index: int) -> set[int]:
    return {ref["link"] for ref in _refs(chain[index])}


def _reads_for(chain: Sequence[Mapping[str, Any]], index: int) -> list[int]:
    """The reads request ``index`` takes its values from, in the chain's
    order: what is read again before the request is sent again."""
    found: set[int] = set()
    pending = [index]
    while pending:
        for needed in _needs(chain, pending.pop()):
            if not chain[needed]["writes"] and needed not in found:
                found.add(needed)
                pending.append(needed)
    return sorted(found)


def _shows_what_it_did(chain: Sequence[Mapping[str, Any]], index: int) -> int | None:
    """What is asked for after request ``index`` to see what it did: the
    chain's own next request where that is the page the request leads to,
    else that page by itself. None where it leads nowhere."""
    link = chain[index]
    if not link["led_to"]:
        return None
    after = chain[index + 1] if index + 1 < len(chain) else None
    if after is not None and not after["writes"] and after["path"] == link["led_to"]:
        return index + 1
    return _reading(index)


def _said(chain: Sequence[Mapping[str, Any]], item: int) -> str:
    return place(chain[item]) if item >= 0 else f"GET {chain[-1 - item]['led_to']}"


def tests_of(
    chain: Sequence[Mapping[str, Any]], marks: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Every test a plan for this chain holds, each with the requests it
    sends in order — and what is left out of the plan, with why."""
    everything = list(range(len(chain)))
    tests: list[dict[str, Any]] = []
    left: list[str] = []
    once = list(marks.get("once") or [])
    if not (marks.get("must") or once or marks.get("values")):
        return [], ["the reviewer marked nothing of this chain: there is nothing to test"]
    last = chain[-1] if chain else None

    closing = [_reading(len(chain) - 1)] if last is not None and last["led_to"] else []

    def add(test: dict[str, Any], order: list[int]) -> None:
        order = [*order, *closing]
        test["order"] = order
        test["sends"] = [_said(chain, item) for item in order]
        if test["kind"] == PAIR:
            # The request at the pair's place leaves twice.
            test["sends"].insert(test["at"], test["sends"][test["at"]])
        # A run that does not end in the flow's success has left something
        # half done — a basket, an order not paid. It is then brought to its
        # end: the request the test turned on is read for again and sent as
        # recorded, and the rest of the flow after it.
        turned = test.get("link")
        test["finish"] = (
            [*_reads_for(chain, turned), *range(turned, len(chain)), *closing]
            if test["kind"] in (LEFT_OUT, TWICE, VALUE) and isinstance(turned, int)
            else []
        )
        test["finish_sends"] = [_said(chain, item) for item in test["finish"]]
        test["writes"] = sum(
            1 for item in [*order, *test["finish"]] if item >= 0 and chain[item]["writes"]
        ) + (test["kind"] == PAIR)
        test["ends"] = True
        tests.append(test)

    def before(index: int, order: Sequence[int]) -> int | None:
        """The place in ``order`` of the last look, before request ``index``,
        at the page that request leads to: what it showed before."""
        led_to = chain[index]["led_to"]
        upto = order.index(index) if index in order else 0
        for position in range(upto - 1, -1, -1):
            item = order[position]
            if item >= 0 and not chain[item]["writes"] and chain[item]["path"] == led_to:
                return position
        return None

    # The flow as recorded — with, after each step that may happen once, a
    # look at what it did: what "once" looks like, for the tests below.
    control: list[int] = []
    seen_after: dict[str, int] = {}
    seen_before: dict[str, int] = {}
    for index in everything:
        control.append(index)
        shows = _shows_what_it_did(chain, index) if index in once else None
        if shows is not None:
            earlier = before(index, control)
            if earlier is not None:
                seen_before[str(index)] = earlier
            if shows < 0:
                control.append(shows)
                seen_after[str(index)] = len(control) - 1
            else:
                seen_after[str(index)] = len(control)  # the chain's next request
    add(
        {
            "kind": CONTROL,
            "title": "The flow as it was recorded",
            "seen_after": seen_after,
            "seen_before": seen_before,
        },
        control,
    )
    for index in list(marks.get("must") or [])[:MAX_LEFT_OUT]:
        needing = [j for j in everything if index in _needs(chain, j)]
        if needing:
            left.append(
                f"{place(chain[index])} is not left out: {place(chain[needing[0]])} takes a "
                "value from its answer, and without it has nothing to send"
            )
            continue
        add(
            {"kind": LEFT_OUT, "title": f"Without {place(chain[index])}", "link": index},
            [i for i in everything if i != index],
        )
    for index in once[:MAX_TWICE]:
        shows = _shows_what_it_did(chain, index)
        order = list(range(index + 1))
        looks: list[int] = []
        if shows is not None:
            order.append(shows)
            looks.append(len(order) - 1)
        again = [*_reads_for(chain, index), index]
        order += again
        if shows is not None:
            order.append(shows)
            looks.append(len(order) - 1)
        rest_from = index + 2 if shows is not None and shows >= 0 else index + 1
        order += list(range(rest_from, len(chain)))
        add(
            {
                "kind": TWICE,
                "title": f"{place(chain[index])} sent twice",
                "link": index,
                "looks": looks,
            },
            order,
        )
    for value in list(marks.get("values") or [])[:MAX_VALUES]:
        for variant in VARIANTS:
            add(
                {
                    "kind": VALUE,
                    "title": f"'{value['field']}' of {place(chain[value['link']])} sent {variant}",
                    "link": value["link"],
                    "field": value["field"],
                    "variant": variant,
                },
                list(everything),
            )
    for index in once[:MAX_PAIRS]:
        shows = _shows_what_it_did(chain, index)
        order = list(range(index + 1))
        earlier = before(index, order)
        looks = [len(order)] if shows is not None else []
        if shows is not None:
            order.append(shows)
        # …and then the rest of the flow, so that what the pair began is
        # not left half done.
        order += list(
            range(index + 2 if shows is not None and shows >= 0 else index + 1, len(chain))
        )
        add(
            {
                "kind": PAIR,
                "title": f"{place(chain[index])} sent twice at the same instant",
                "link": index,
                "at": index,
                "looks": looks,
                "before": earlier,
            },
            order,
        )
    # Within the bound: the tests in this order, until the next would pass it.
    kept: list[dict[str, Any]] = []
    spent = 0
    for test in tests:
        if spent + test["writes"] > MAX_REQUESTS:
            left.append(f"'{test['title']}' is left out: past {MAX_REQUESTS} requests a scan")
            continue
        spent += test["writes"]
        kept.append(test)
    for key, cap, what in (
        ("must", MAX_LEFT_OUT, "left out"),
        ("once", MAX_TWICE, "sent twice"),
        ("values", MAX_VALUES, "sent changed"),
    ):
        over = len(marks.get(key) or []) - cap
        if over > 0:
            left.append(f"{over} more marked to be {what}: one scan tests {cap}")
    return kept, left


def request_bound(tests: Sequence[Mapping[str, Any]]) -> int:
    """What a plan's tests send at most, reads included — and what brings a
    run to its end where it did not get there."""
    return sum(len(t.get("sends") or ()) + len(t.get("finish_sends") or ()) for t in tests)


def writes_bound(tests: Sequence[Mapping[str, Any]]) -> int:
    return sum(int(t.get("writes") or 0) for t in tests)


def runs_to_end(tests: Sequence[Mapping[str, Any]]) -> int:
    """How often the flow is run to its end: each test once."""
    return len(tests)


def read_tests(raw: Any, chain: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The tests of a plan, read again: a plan is a document. A test that
    names what this chain does not have is not run."""
    out: list[dict[str, Any]] = []
    for test in raw if isinstance(raw, list) else []:
        if not isinstance(test, Mapping) or test.get("kind") not in (
            CONTROL,
            LEFT_OUT,
            TWICE,
            VALUE,
            PAIR,
        ):
            continue
        order = test.get("order")
        if not isinstance(order, list) or not all(
            isinstance(i, int) and -len(chain) <= i < len(chain) for i in order
        ):
            continue
        out.append(dict(test))
    return out


# ── Running ──────────────────────────────────────────────────────────────────


def _say(client: ScopedHttpClient, text: str) -> None:
    attacks.state_of(client).note(_CLASS, text)


class _CannotSend(Exception):
    """A request of the chain cannot be built or sent in this run, and why."""


@dataclass
class _Run:
    """One run of the chain: what each request was answered with."""

    client: ScopedHttpClient
    base_url: str
    chain: Sequence[Mapping[str, Any]]
    answers: dict[int, tuple[int, dict[str, str], str]] = field(default_factory=dict)
    responses: dict[int, ScopedResponse] = field(default_factory=dict)
    # Every answer of the run, by its place in the test's order.
    trace: list[ScopedResponse | None] = field(default_factory=list)
    # Cookies the flow's answers set that the session does not hold (a
    # basket's): carried for the rest of this run.
    cookies: dict[str, str] = field(default_factory=dict)
    sent: list[str] = field(default_factory=list)

    def _value(self, entry: Mapping[str, Any], what: str) -> str:
        ref = entry.get("from")
        if entry.get("secret"):
            spec = getattr(self.client.auth, "spec", None)
            password = str(getattr(spec, "password", "") or "")
            if not password:
                raise _CannotSend(f"{what} is a secret the scan's login does not hold")
            return password
        if not ref:
            return str(entry.get("value") or "")
        answer = self.answers.get(ref["link"])
        if answer is None:
            raise _CannotSend(f"{what} comes from a request this run did not send")
        value = _taken(answer, ref["where"], ref["name"])
        if value is None:
            raise _CannotSend(
                f"{what} was not in the answer it came from when the flow was learned"
            )
        return value

    def _cookie(self) -> dict[str, str]:
        if not self.cookies:
            return {}
        return {"Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())}

    def built(
        self, index: int, change: tuple[str, Any] | None = None
    ) -> tuple[str, str, dict[str, str], bytes | None]:
        """(method, url, headers, body) of the chain's request ``index`` as
        this run sends it; ``change`` = (field, value) sent in place."""
        link = self.chain[index]
        where = place(link)
        segments = link["path"].split("/")
        for entry in link["segments"]:
            value = self._value(entry, f"a part of the address of {where}")
            if entry["at"] < len(segments):
                segments[entry["at"]] = quote(value, safe="")
        url = urljoin(self.base_url.rstrip("/") + "/", "/".join(segments).lstrip("/"))
        query = [(q["name"], self._value(q, f"'{q['name']}' of {where}")) for q in link["query"]]
        if query:
            url += "?" + urlencode(query)
        headers: dict[str, str] = dict(self._cookie())
        if link.get("token"):
            headers[link["token"]["header"]] = self._value(link["token"], f"the token of {where}")
        body: bytes | None = None
        if link["writes"] and link["content"] != "none":
            leaves: dict[str, Any] = {}
            for entry in link["fields"]:
                if change is not None and entry["name"] == change[0]:
                    leaves[entry["name"]] = change[1]
                    continue
                text = self._value(entry, f"'{entry['name']}' of {where}")
                leaves[entry["name"]] = (
                    _typed(text, entry["kind"]) if link["content"] == "json" else text
                )
            if link["content"] == "json":
                headers["Content-Type"] = "application/json"
                headers.setdefault("Accept", "application/json")
                body = json.dumps(_unflat(leaves)).encode()
            else:
                headers["Content-Type"] = _FORM
                body = urlencode([(k, _text(v)) for k, v in leaves.items()]).encode()
        return link["method"], url, headers, body

    def took(self, index: int, resp: ScopedResponse) -> None:
        self.answers[index] = (resp.status, dict(resp.headers), resp.text or "")
        self.responses[index] = resp
        held = self.client.auth.cookies() if self.client.auth is not None else {}
        for cookie in str(resp.headers.get("set-cookie", "")).split("\n"):
            name, sep, rest = cookie.partition("=")
            value = rest.split(";", 1)[0]
            name = name.strip()
            if sep and name and name not in held and re.fullmatch(r"[^\s;,]+", value):
                self.cookies[name] = value

    def _ask(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None, said: str
    ) -> ScopedResponse:
        try:
            resp = self.client.request(method, url, headers or None, body=body)
        except (EgressDenied, RequestFailed, NonDestructiveViolation) as e:
            raise _CannotSend(f"{said} could not be sent ({str(e)[:160]})") from e
        self.sent.append(said)
        return resp

    def send(self, item: int, change: tuple[str, Any] | None = None) -> ScopedResponse | None:
        """One place of a test's order: a request of the chain, or the page
        one of them leads to."""
        if item < 0:
            # Where this run's own answer leads — the order *it* made — and
            # nowhere where it leads nowhere: what an earlier run was shown
            # says nothing of this one.
            last = self.responses.get(-1 - item)
            there = urljoin(last.url, last.headers.get("location", "")) if last is not None else ""
            if (
                last is None
                or not 300 <= last.status < 400
                or not last.headers.get("location")
                or _origin(there) != _origin(self.base_url)
            ):
                self.trace.append(None)
                return None
            resp = self._ask("GET", there, self._cookie(), None, f"GET {urlsplit(there).path}")
        else:
            method, url, headers, body = self.built(item, change)
            resp = self._ask(method, url, headers, body, place(self.chain[item]))
            self.took(item, resp)
        self.trace.append(resp)
        return resp

    def ended(self, success: str) -> tuple[bool, ScopedResponse | None]:
        """Whether the run shows what the reviewer called success: in the
        last thing it was answered — the flow's last request, or the page
        that leads to."""
        if not self.trace:
            return False, None
        last = self.trace[-1]
        if last is None:  # the flow's last request led nowhere in this run
            asked = self.trace[-2] if len(self.trace) > 1 else None
            done = asked is not None and asked.status < 300 and _shows(asked.text, success)
            return done, asked
        return last.status < 400 and _shows(last.text, success), last


def _shows(text: str | None, success: str) -> bool:
    plain = re.sub(r"(?s)<[^>]+>", " ", text or "")
    return bool(success) and " ".join(success.lower().split()) in " ".join(plain.lower().split())


def _figures(resp: ScopedResponse | None) -> list[str] | None:
    """The numbers an answer shows, in its order: what a step that was
    applied again moves, and one that was refused leaves. Long runs of
    digits (a reference, a time) are not amounts and are left out. None for
    an answer there is nothing to read in."""
    if resp is None or resp.status >= 400:
        return None
    plain = re.sub(r"(?is)<(script|style)\b.*?</\1>|<[^>]+>", " ", resp.text or "")
    return [n for n in re.findall(r"(?<![\w.])\d+(?:[.,]\d+)?(?![\w])", plain) if len(n) <= 9]


def _alike(first: ScopedResponse, again: ScopedResponse) -> bool:
    """Whether a request sent again was answered as the first was: below
    400, and the same status."""
    return again.status < 400 and again.status == first.status


def _changed(value: str, variant: str) -> Any:
    number = float(value)
    whole = re.fullmatch(r"-?\d+", value) is not None
    if variant == "zero":
        out: float = 0
    elif variant == "negative":
        out = -abs(number) if number else -1
    else:
        out = number - 1 if number > 1 else number / 2
    return int(out) if whole and float(out).is_integer() else out


def run(
    client: ScopedHttpClient,
    base_url: str,
    chain: Sequence[Mapping[str, Any]],
    marks: Mapping[str, Any],
    tests: Sequence[Mapping[str, Any]],
) -> Iterator[RawFinding]:
    """The tests a plan lists, in its order. Refused without the destructive
    authorization by the transport."""
    success = str(marks.get("success") or "")
    control: _Run | None = None
    # What the flow showed when it ran as recorded: at its end, and before
    # and after each step that may happen once.
    at_end: list[str] | None = None
    once_before: dict[int, list[str] | None] = {}
    once_after: dict[int, list[str] | None] = {}
    lowered: dict[tuple[int, str], list[tuple[str, _Run, ScopedResponse | None, bool]]] = {}

    def at(this: _Run, position: Any) -> ScopedResponse | None:
        ok = isinstance(position, int) and 0 <= position < len(this.trace)
        return this.trace[position] if ok else None

    for test in tests:
        kind = test.get("kind")
        order = [i for i in test.get("order") or [] if isinstance(i, int)]
        this = _Run(client, base_url, chain)
        if kind != CONTROL and control is None:
            return  # nothing is compared with a flow that did not run
        found: RawFinding | None = None
        done = False
        try:
            if kind == CONTROL:
                for item in order:
                    this.send(item)
                done, page = this.ended(success)
                if not done:
                    _say(
                        client,
                        "the flow, repeated as it was recorded, did not end in what was "
                        f"called its success (“{success}”): it cannot be tested this way — "
                        "its requests may need something a page's script makes, or what an "
                        "earlier run left behind stands in its way — and nothing was tested",
                    )
                    return
                control, at_end = this, _figures(page)
                for link, position in (test.get("seen_after") or {}).items():
                    once_after[int(link)] = _figures(at(this, position))
                for link, position in (test.get("seen_before") or {}).items():
                    once_before[int(link)] = _figures(at(this, position))
                _say(client, "the flow was repeated as recorded and ended in its success")
                # Where the tests turn: what a later run that finds nothing
                # there may say is no longer observed (app/findings_scope.py).
                state = attacks.state_of(client)
                for other in tests:
                    turned = other.get("link")
                    if isinstance(turned, int) and 0 <= turned < len(chain):
                        state.claim(
                            _CLASS,
                            (chain[turned]["method"], shown_path(chain[turned])),
                            MAX_REQUESTS,
                        )
                continue
            if kind == LEFT_OUT:
                for item in order:
                    this.send(item)
                done, page = this.ended(success)
                if done:
                    found = _left_out(chain, int(test["link"]), this, page, success)
            elif kind == TWICE:
                link = int(test["link"])
                for item in order:
                    this.send(item)
                done, _page = this.ended(success)
                sent_at = [p for p, item in enumerate(order) if item == link]
                looks = list(test.get("looks") or [])
                first, again = at(this, sent_at[0]), at(this, sent_at[1])
                if first is not None and again is not None and _alike(first, again):
                    # What the step leads to, after the first and after the
                    # second — or, where it leads nowhere, its own answers.
                    one = _figures(at(this, looks[0]) if len(looks) == 2 else first)
                    two = _figures(at(this, looks[1]) if len(looks) == 2 else again)
                    if one is not None and two is not None and one != two:
                        looked = at(this, looks[1]) if len(looks) == 2 else None
                        found = _twice(chain, link, first, again, looked)
            elif kind == VALUE:
                link, name = int(test["link"]), str(test["field"])
                held = next(f for f in chain[link]["fields"] if f["name"] == name)
                sent = _changed(held["value"], str(test["variant"]))
                for item in order:
                    this.send(item, (name, sent) if item == link else None)
                done, page = this.ended(success)
                shown = _figures(page)
                if done and (shown is None or at_end is None or shown != at_end):
                    # It went through, and does not show what the flow shows
                    # unchanged: the value was taken, not set aside.
                    lowered.setdefault((link, name), []).append(
                        (str(test["variant"]), this, page, shown is not None and at_end is not None)
                    )
            elif kind == PAIR:
                link, pair_at = int(test["link"]), int(test["at"])
                for item in order[:pair_at]:
                    this.send(item)
                method, url, headers, body = this.built(link)
                try:
                    one_, two_ = client.request_pair(method, url, headers, body=body)
                except (EgressDenied, RequestFailed, NonDestructiveViolation) as e:
                    raise _CannotSend(f"the pair could not be sent ({str(e)[:160]})") from e
                this.sent += [place(chain[link])] * 2
                answered = one_ or two_
                if answered is None:
                    raise _CannotSend("neither request of the pair was answered")
                this.took(link, answered)
                this.trace.append(answered)
                for item in order[pair_at + 1 :]:
                    this.send(item)
                done, _page = this.ended(success)
                looks = list(test.get("looks") or [])
                was = control.responses.get(link) if control is not None else None
                alone, both = once_after.get(link), _figures(at(this, looks[0]) if looks else None)
                started_as = _figures(at(this, test.get("before")))
                if (
                    one_ is not None
                    and two_ is not None
                    and was is not None
                    and _alike(was, one_)
                    and _alike(was, two_)
                    and alone is not None
                    and both is not None
                    and alone != both
                ):
                    if link in once_before and started_as != once_before[link]:
                        _say(
                            client,
                            f"'{test.get('title')}': before the pair, what the step leads to "
                            "did not show what it showed when the flow ran as recorded — "
                            "what an earlier run left behind stands in the way; not judged",
                        )
                    else:
                        found = _both(chain, link, one_, two_, at(this, looks[0]))
        except _CannotSend as e:
            _say(client, f"'{test.get('title')}': {e} — not tested")
            if kind == CONTROL:
                return
        if found is not None:
            yield found
        if not done and not _finished(client, this, test, success):
            _say(
                client,
                f"'{test.get('title')}' did not end in the flow's success, and the flow could "
                "not be brought to its end afterwards: SOMETHING MAY BE LEFT HALF DONE on the "
                "target (a basket, an order not paid). The tests after it were not run",
            )
            break
    for (link, name), took in lowered.items():
        yield _value(chain, link, name, took, success)


def _finished(client: ScopedHttpClient, this: _Run, test: Mapping[str, Any], success: str) -> bool:
    """Bring a run that did not end in the flow's success to its end: the
    requests the plan lists for that. True where it then shows the success."""
    finish = [i for i in test.get("finish") or [] if isinstance(i, int)]
    if not finish:
        return False
    try:
        for item in finish:
            this.send(item)
    except _CannotSend:
        return False
    done, _page = this.ended(success)
    if done:
        _say(
            client,
            f"'{test.get('title')}' did not go through; the flow was then brought to its "
            "end as recorded, so that nothing is left half done",
        )
    return done


# ── Findings ─────────────────────────────────────────────────────────────────


def _order_of(this: _Run) -> str:
    return " → ".join(this.sent)


def _left_out(
    chain: Sequence[Mapping[str, Any]],
    index: int,
    this: _Run,
    page: ScopedResponse | None,
    success: str,
) -> RawFinding:
    link = chain[index]
    return RawFinding(
        title="Flow completes with a step left out",
        description=(
            f"The flow was run without {place(link)}, which its reviewer marked as a step "
            f"that must not be left out, and it still ended in what they called its success "
            f"(“{success}”). The steps after it do not ask whether it happened: whoever sends "
            "the last request directly has what the flow gives without what that step is "
            "there for — paying, confirming, being approved. Each step should check, on the "
            "server, that the ones before it were completed for this same order or session. "
            "What this run made on the target stays."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-841",
        owasp_category="A04:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        endpoint=shown_path(link),
        param=f"{link['method']} step",
        evidence=(
            f"Sent, in order: {_order_of(this)}\n"
            f"Left out: {place(link)}\n"
            f"The last answer -> HTTP {page.status if page is not None else '?'}, and shows "
            f"“{success}”."
        ),
        test_class=_CLASS.value,
        proof=exchanges.proof(page, f"the flow's end, without {place(link)}"),
        check="business_flow.step_left_out",
    )


def _twice(
    chain: Sequence[Mapping[str, Any]],
    index: int,
    first: ScopedResponse,
    again: ScopedResponse,
    looked: ScopedResponse | None,
) -> RawFinding:
    link = chain[index]
    return RawFinding(
        title="Step that should happen once is taken twice",
        description=(
            f"{place(link)} was marked by the flow's reviewer as a step that may happen only "
            "once. Sent a second time in the same run, it was answered as the first time "
            f"(HTTP {again.status}), and what it leads to showed other figures after the "
            "second than after the first: it was applied again. What the step gives — a "
            "discount, a credit, a vote, a withdrawal — can be had as often as it is asked "
            "for. The server should record that the step was done for this order or account "
            "and refuse it afterwards. What this run made on the target stays."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-837",
        owasp_category="A04:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        endpoint=shown_path(link),
        param=f"{link['method']} step",
        evidence=(
            f"{place(link)} -> HTTP {first.status}\n"
            f"The same again -> HTTP {again.status}\n"
            "What it leads to showed different figures after the second than after the first."
        ),
        test_class=_CLASS.value,
        proof=exchanges.proof(again, "sent a second time")
        + exchanges.compared(looked or first, "what it then showed"),
        check="business_flow.step_taken_twice",
    )


def _value(
    chain: Sequence[Mapping[str, Any]],
    index: int,
    name: str,
    took: Sequence[tuple[str, _Run, ScopedResponse | None, bool]],
    success: str,
) -> RawFinding:
    link = chain[index]
    how = ", ".join(entry[0] for entry in took)
    _variant, this, page, compared = took[0]
    return RawFinding(
        title="Flow completes with a settled value changed",
        description=(
            f"'{name}' of {place(link)} is a value the flow's reviewer marked as settled by "
            f"an earlier step. Sent {how}, the flow still ended in what they called its "
            f"success (“{success}”)"
            + (
                ", and its end showed other figures than when the flow ran unchanged: the "
                "value was taken, not set aside. "
                if compared
                else " (its end shows no figures to tell whether the value was taken or set "
                "aside: a person confirms it). "
            )
            + "The server takes from the request what it should hold "
            "itself: a price, an amount or a quantity is then the sender's to choose. Keep "
            "such a value on the server from the step that settled it, and refuse a request "
            "that states another. What these runs made on the target stays."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM if compared else Confidence.LOW,
        cwe="CWE-472",
        owasp_category="A04:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        endpoint=shown_path(link),
        param=name,
        evidence=(
            f"Sent, in order: {_order_of(this)}\n"
            f"'{name}' sent {how} — each time the last answer shows “{success}”."
        ),
        test_class=_CLASS.value,
        proof=exchanges.proof(this.responses.get(index), f"'{name}' sent {took[0][0]}")
        + exchanges.compared(page, "the flow's end with it"),
        check="business_flow.settled_value_changed",
    )


def _both(
    chain: Sequence[Mapping[str, Any]],
    index: int,
    one: ScopedResponse,
    two: ScopedResponse,
    looked: ScopedResponse | None,
) -> RawFinding:
    link = chain[index]
    return RawFinding(
        title="Step that should happen once is taken twice when sent at the same instant",
        description=(
            f"{place(link)} was marked by the flow's reviewer as a step that may happen only "
            "once. Sent twice in the same instant, both were answered as one alone is (HTTP "
            f"{one.status} and HTTP {two.status}), and what the step leads to then showed "
            "other figures than after one alone. A check that reads “was this done?” and "
            "then writes “done” lets two requests through between the two: the step should "
            "be made one indivisible operation on the server — a unique constraint, a row "
            "lock, a conditional update. Figures can differ for other reasons (what an "
            "earlier run left behind): a person confirms it in what the flow made, which "
            "stays on the target."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        cwe="CWE-362",
        owasp_category="A04:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
        endpoint=shown_path(link),
        param=f"{link['method']} step",
        evidence=(
            f"{place(link)}, twice at the same instant -> HTTP {one.status} and HTTP "
            f"{two.status}\n"
            "What it leads to showed different figures than after the step sent once."
        ),
        test_class=_CLASS.value,
        proof=exchanges.proof(one, "one of the two")
        + exchanges.compared(looked or two, "what it then showed"),
        check="business_flow.step_raced",
    )
