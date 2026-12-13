"""Content discovery beyond the lists: what a Thorough scan asks for that no
page links to and no list names — read-only, and each part with a bound of
its own that the plan freezes (``content_discovery``).

Three parts, each run where its neighbour already runs:

  - **One level down** (:func:`directories_below`, at the end of the
    directory-listing check). A directory that answered — it listed its
    files, or served a page of its own — is asked for the directory names
    once more, beneath it, and for the folders its own listing names:
    ``/static/`` answered, so ``/static/backup/`` is asked. One level, for
    :data:`MAX_RECURSED_DIRS` directories. What is reported is what that
    check reports: an automatic index — not where the directory answers a
    made-up name beneath it the same way, and not its own listing again.
  - **Copies left beside a file** (:func:`backup_copies`, at the end of the
    sensitive-files check). For files the run actually read — a page whose
    address ends in a file name — the names an editor or a careless deploy
    leaves next to it: ``name.ext.bak``, ``name.ext~``, ``name.ext.old``,
    ``.name.ext.swp``, ``name.bak``, ``name.ext.orig``; and ``name.zip`` for
    a directory. Judged as that check judges a file: a 200 that is not what
    the server gives for a made-up name of the same shape, and that holds a
    file — not the page again, and not a page of the site.
  - **Parameter names** (:func:`find_parameters`, at the end of the crawl).
    The pages the crawl found to take parameters are asked about a list of
    common names (app/scanning/wordlists.py, ``param_names``): many names in
    one request, each with a marker of its own. A name whose marker the page
    writes back is one the page reads; so is a name that changes the answer,
    where the page was first seen to answer the same twice. Such a name joins
    the page's parameters, and the checks probe it there.

Every request is a GET through the scan's client. A name or a path the scan
leaves alone — an excluded path, a parameter named for what it does — is not
asked. Nothing is reported for a guess: a directory that merely exists and a
parameter that was merely found are no findings.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from app.enums import Confidence, ScanIntensity, Severity, TestClass
from app.scanning import markup
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedResponse

# Directories that answered, asked one level down; and folders one
# directory's own listing names that are asked for beside the list's.
MAX_RECURSED_DIRS = 5
MAX_LISTED_SUBDIRS = 10
# Files the run read whose copies are asked for, and directories asked for
# as an archive; made-up names asked to learn what the server gives for a
# copy that is not there.
MAX_BACKUP_FILES = 10
MAX_BACKUP_DIRS = 5
MAX_BACKUP_CATCH_ALLS = 8
# Pages asked about parameter names; names asked a page, and how many go in
# one request; requests spent a page on finding which name of a request it
# was that changed the answer; names one page gains.
MAX_PARAM_PAGES = 5
MAX_PARAM_NAMES = 450
PARAM_BATCH = 30
MAX_NARROWING = 12
MAX_FOUND_PER_PAGE = 4
# How much of an answer is held against another.
_COMPARED = 200_000

# What stands beside ``name.ext`` (``{name}``: without its extension).
_FILE_COPIES = (
    "{leaf}.bak",
    "{leaf}~",
    "{leaf}.old",
    ".{leaf}.swp",
    "{name}.bak",
    "{leaf}.orig",
)
# Files every site has, which the run asks for by itself: not the site's own.
_EVERY_SITES = frozenset({"robots.txt", "sitemap.xml", "security.txt", "favicon.ico"})
# What a file is that holds source a server would have run, not served.
_SOURCE = ("<?php", "<?=", "<%")
_FILE_LEAF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_\-. ]{0,80}\.[A-Za-z0-9]{1,6}$")
# Not worth a copy's six requests: what a browser is served as it is.
_STATIC = frozenset(
    {
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "css", "js", "mjs", "map", "woff",
        "woff2", "ttf", "eot", "pdf", "txt", "md", "mp3", "mp4",
    }
)  # fmt: skip


@dataclass(frozen=True)
class Limits:
    """What a plan froze of content discovery. A part whose number is 0 is
    not run."""

    dirs: int = 0
    backup_files: int = 0
    backup_dirs: int = 0
    param_pages: int = 0
    param_names: int = 0

    @property
    def any(self) -> bool:
        return bool(self.dirs or self.backup_files or self.backup_dirs or self.param_pages)


OFF = Limits()


def planned(
    intensity: ScanIntensity, checks: Iterable[TestClass], crawl: bool, focus: bool = False
) -> dict[str, int]:
    """What a plan of this intensity freezes (``content_discovery``): empty
    below Thorough, and for a Focus scan, which stays on the functions a
    person approved. Each part goes with the check it runs beside — and the
    copies of files and the parameter names with a crawl, which is what
    reads the files and finds the pages."""
    if intensity != ScanIntensity.THOROUGH or focus:
        return {}
    present = set(checks)
    out: dict[str, int] = {}
    if TestClass.DIRECTORY_LISTING in present:
        out["dirs"] = MAX_RECURSED_DIRS
    if TestClass.SENSITIVE_FILES in present and crawl:
        out["backup_files"] = MAX_BACKUP_FILES
        out["backup_dirs"] = MAX_BACKUP_DIRS
    if crawl and present & {
        TestClass.INPUT_REFLECTION,
        TestClass.OPEN_REDIRECT,
        TestClass.INJECTION_PROBES,
    }:
        out["param_pages"] = MAX_PARAM_PAGES
        out["param_names"] = MAX_PARAM_NAMES
    return out


def limits_of(plan: Any) -> Limits:
    """The limits a plan carries, each held to this module's own."""
    frozen = plan.get("content_discovery") if isinstance(plan, dict) else None
    if not isinstance(frozen, dict):
        return OFF

    def number(key: str, most: int) -> int:
        value = frozen.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            return 0
        return max(0, min(value, most))

    return Limits(
        dirs=number("dirs", MAX_RECURSED_DIRS),
        backup_files=number("backup_files", MAX_BACKUP_FILES),
        backup_dirs=number("backup_dirs", MAX_BACKUP_DIRS),
        param_pages=number("param_pages", MAX_PARAM_PAGES),
        param_names=number("param_names", MAX_PARAM_NAMES),
    )


def request_bound(frozen: dict[str, int], dir_names: int, param_names: int) -> int:
    """The most content discovery sends for what a plan froze: ``dir_names``
    directory names and ``param_names`` parameter names are on the lists."""
    total = 0
    if frozen.get("dirs"):
        # A made-up directory once; then, beneath each directory, a made-up
        # name, each name of the list and each folder its listing names.
        total += 1 + frozen["dirs"] * (1 + dir_names + MAX_LISTED_SUBDIRS)
    if frozen.get("backup_files") or frozen.get("backup_dirs"):
        total += frozen.get("backup_files", 0) * len(_FILE_COPIES)
        total += frozen.get("backup_dirs", 0) + MAX_BACKUP_CATCH_ALLS
    if frozen.get("param_pages"):
        names = min(frozen.get("param_names", 0), param_names)
        batches = -(-names // PARAM_BATCH)
        # Two controls, each batch — once more where it held a name the page
        # wrote back — and the narrowing.
        total += frozen["param_pages"] * (2 + 2 * batches + MAX_NARROWING)
    return total


def note(frozen: dict[str, int]) -> str:
    """What a plan says of it to whoever approves it ("" when none is planned)."""
    parts = []
    if frozen.get("dirs"):
        parts.append(
            f"up to {frozen['dirs']} director(ies) that answered are asked for the "
            "directory names once more, one level down"
        )
    if frozen.get("backup_files"):
        parts.append(
            f"backup and editor copies (.bak, ~, .old, .swp, .orig) of up to "
            f"{frozen['backup_files']} file(s) the crawl read, and an archive of up to "
            f"{frozen.get('backup_dirs', 0)} director(ies), are asked for"
        )
    if frozen.get("param_pages"):
        parts.append(
            f"up to {frozen['param_pages']} page(s) that take parameters are asked about up "
            f"to {frozen.get('param_names', 0)} common parameter names, {PARAM_BATCH} a "
            "request, each with a marker of its own — a name a page reads is then probed "
            "like the page's own"
        )
    if not parts:
        return ""
    return "Content discovery (Thorough), GET only: " + "; ".join(parts)


# ── One level down ───────────────────────────────────────────────────────────


def _child_names(dirs: Iterable[str]) -> list[str]:
    """The names of the directory list, as names to ask for beneath another
    directory: one segment each, without repeats."""
    out: list[str] = []
    for d in dirs:
        name = d.strip("/")
        if name and "/" not in name and name not in out:
            out.append(name)
    return out


def _listed_folders(body: str, limit: int = MAX_LISTED_SUBDIRS) -> list[str]:
    """The folders an automatic index names: its links that end in a slash
    and stay beneath it."""
    out: list[str] = []
    for href in markup.parse(body[:_COMPARED]).links:
        name = href.strip()
        if not name.endswith("/") or name.startswith(("/", ".", "?", "#")) or ":" in name:
            continue
        name = name.rstrip("/")
        if name and "/" not in name and name not in out:
            out.append(name)
        if len(out) >= limit:
            break
    return out


def directories_below(
    client: Any,
    base_url: str,
    ctx: Any,
    answered: list[tuple[str, ScopedResponse]],
) -> Iterator[RawFinding]:
    """Ask beneath the directories that answered — those that listed their
    files first — for the directory names once more. ``answered``: each
    directory the check asked that was served, with its answer."""
    from app.scanning import checks

    limits: Limits = getattr(ctx, "discovery", None) or OFF
    if limits.dirs <= 0 or not answered:
        return
    parts = urlsplit(base_url)
    everywhere = checks._CatchAll(client, base_url, suffix="/")

    def listed(resp: ScopedResponse) -> bool:
        text = (resp.text or "").lower()
        return any(sig in text for sig in checks._DIRLIST_SIGNATURES)

    # Not the site's own root, and not a server's answer to every path.
    real = [
        (d, resp)
        for d, resp in answered
        if d.strip("/") and (listed(resp) or not everywhere.matches(resp.text or "", d))
    ]
    real.sort(key=lambda found: not listed(found[1]))
    names = _child_names(ctx.wordlists.dirs)
    asked: set[str] = {d.rstrip("/") for d, _resp in answered}
    token = secrets.token_hex(4)
    for d, resp in real[: limits.dirs]:
        # A made-up name beneath it first: a directory that answers any name
        # beneath it with a listing — its own, or one it makes up — has
        # nothing beneath it to tell apart.
        absent = _at(parts, f"{d.rstrip('/')}/riftscope-absent-{token}/")
        if client.would_skip(absent) is None:
            miss = checks._safe_get(client, absent)
            if (
                miss is not None
                and miss.status == 200
                and (listed(miss) or checks._same_page(miss.text or "", resp.text or ""))
            ):
                continue
        below = [*(_listed_folders(resp.text or "") if listed(resp) else []), *names]
        for name in dict.fromkeys(below):
            child = f"{d.rstrip('/')}/{name}/"
            if child.rstrip("/") in asked or client.would_skip(_at(parts, child)) is not None:
                continue
            asked.add(child.rstrip("/"))
            got = checks._safe_get(client, _at(parts, child))
            if got is None or got.status != 200 or not listed(got):
                continue
            if checks._same_page(got.text or "", resp.text or ""):
                continue  # the directory's own listing again, under another name
            yield RawFinding(
                title=f"Directory listing enabled at {child}",
                description=f"The server returns an automatic index of files at {child}.",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe="CWE-548",
                owasp_category="A05:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                endpoint=child,
                param="",
                evidence=f"HTTP 200 with a directory index at {child} (asked for beneath {d})",
                check="directory_listing.enabled",
            )


def _at(parts: Any, path: str, query: str = "") -> str:
    return urlunsplit((parts.scheme, parts.netloc, path, query, ""))


# ── Copies left beside a file ────────────────────────────────────────────────


def _read_files(ctx: Any, base_url: str) -> tuple[list[str], list[str]]:
    """(the files, the directories) this run read on the target: the paths of
    the pages it was served, in the order it asked for them. A file is a
    path whose last segment is a name with an extension."""
    origin = urlsplit(base_url)
    files: list[str] = []
    dirs: list[str] = []
    for url, resp in list(getattr(ctx, "pages", {}).items()):
        if resp is None or resp.status != 200:
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if (parts.scheme, parts.netloc) != (origin.scheme, origin.netloc):
            continue
        path = parts.path or "/"
        leaf = path.rsplit("/", 1)[-1]
        if leaf.lower() in _EVERY_SITES:
            continue
        is_file = _FILE_LEAF.match(leaf) and leaf.rsplit(".", 1)[-1].lower() not in _STATIC
        if is_file and path not in files:
            files.append(path)
        folder = path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"
        named = folder.strip("/")
        if named and "." not in named.rsplit("/", 1)[-1] and folder not in dirs:
            dirs.append(folder)
    return files, dirs


def copies_of(path: str) -> list[str]:
    """The names a copy of the file at ``path`` is left under, beside it."""
    folder, _, leaf = path.rpartition("/")
    name = leaf.rsplit(".", 1)[0]
    return [f"{folder}/{shape.format(leaf=leaf, name=name)}" for shape in _FILE_COPIES]


def _is_a_copy(body: str, content_type: str, original: str, archive: bool) -> bool:
    """Whether what was served under a copy's name is a file: an archive by
    its first bytes; else something that is neither the page the file itself
    is served as nor a page of the site — or that holds the source a server
    would have run."""
    from app.scanning import checks

    if not body.strip():
        return False
    if archive:
        return body.startswith("PK\x03\x04")
    if original and checks._same_page(body, original):
        return False
    if any(mark in body[:_COMPARED] for mark in _SOURCE):
        return True
    return not markup.looks_like_html(content_type, body)


def backup_copies(client: Any, base_url: str, ctx: Any) -> Iterator[RawFinding]:
    """Ask for the copies an editor or a deploy leaves beside the files this
    run read, and for an archive of the directories they are in."""
    from app.scanning import checks

    limits: Limits = getattr(ctx, "discovery", None) or OFF
    if limits.backup_files <= 0 and limits.backup_dirs <= 0:
        return
    parts = urlsplit(base_url)
    files, dirs = _read_files(ctx, base_url)
    listed = {path.lower() for path, _signature in ctx.wordlists.sensitive_files}
    token = secrets.token_hex(4)
    catch_alls: dict[str, Any] = {}

    def catch_all_for(path: str) -> Any:
        twin = checks._absent_twin(path, token)
        if twin not in catch_alls and len(catch_alls) >= MAX_BACKUP_CATCH_ALLS:
            twin = next(iter(catch_alls))
        if twin not in catch_alls:
            catch_alls[twin] = checks._CatchAll(client, base_url, path=twin)
        return catch_alls[twin]

    candidates: list[tuple[str, str, bool]] = []  # (the copy, what it is a copy of, an archive)
    for path in files[: limits.backup_files]:
        candidates += [(copy, path, False) for copy in copies_of(path)]
    for folder in dirs[: limits.backup_dirs]:
        candidates.append((folder.rstrip("/") + ".zip", folder, True))
    for copy, of, archive in candidates:
        url = _at(parts, copy)
        if copy.lower() in listed or client.would_skip(url) is not None:
            continue
        resp = checks._safe_get(client, url)
        if resp is None or resp.status != 200:
            continue
        body = resp.text or ""
        original = "" if archive else _served(ctx, parts, of)
        if not _is_a_copy(body, resp.headers.get("content-type", ""), original, archive):
            continue
        if catch_all_for(copy).matches(body, copy):
            continue
        what = "An archive of a directory" if archive else "A backup copy of a file"
        yield RawFinding(
            title=f"{what} is served: {copy}",
            description=(
                f"{copy} is served beside {of}: a copy left by an editor, a deploy or a "
                "backup. Where the file itself is run by the server, its copy is served as "
                "it is — source, configuration and whatever credentials it holds. Remove "
                "such copies from what the web server serves, and refuse their extensions."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            cwe="CWE-530",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            endpoint=copy,
            param="",
            # Never the contents: this file may be the secret.
            evidence=(
                f"GET {copy} -> HTTP 200 ({resp.headers.get('content-type', 'no content type')})"
                f"; {checks._body_facts(body)}; not what the server gives for a made-up name "
                f"of the same shape, and not the page {of} is served as. The contents are "
                "not kept here: fetch the file to see what it exposes."
            ),
            check="sensitive_files.backup_copy",
        )


def _served(ctx: Any, parts: Any, path: str) -> str:
    """What the run was served at ``path`` (the first address of that path)."""
    for url, resp in getattr(ctx, "pages", {}).items():
        if resp is not None and urlsplit(url).path == path and urlsplit(url).netloc == parts.netloc:
            return resp.text or ""
    return ""


# ── Parameter names ──────────────────────────────────────────────────────────

REFLECTED = "the page writes its value back"
CHANGED = "it changes the page's answer"


@dataclass
class Parameters:
    """What asking the pages about parameter names came to."""

    pages: int = 0  # pages asked
    requests: int = 0
    # Per page (as the crawl knows it): each name found, with what showed it.
    found: dict[str, dict[str, str]] = field(default_factory=dict)
    # Pages nothing could be learnt from by a changed answer: they answer
    # differently by themselves.
    varying: int = 0

    def document(self) -> dict[str, Any]:
        """For the crawl's coverage."""
        return {
            "pages": self.pages,
            "requests": self.requests,
            "found": {key: dict(names) for key, names in self.found.items()},
            "varying": self.varying,
        }

    def sentence(self) -> str:
        if not self.pages:
            return ""
        total = sum(len(names) for names in self.found.values())
        return (
            f"{self.pages} page(s) asked about parameter names in {self.requests} request(s): "
            f"{total} name(s) found that no link or form showed"
        )


def _marker() -> str:
    return "rs" + secrets.token_hex(4)


def _made_up() -> str:
    """A parameter name no application reads."""
    return "rsq" + secrets.token_hex(3)


def _stripped(text: str, words: Iterable[str]) -> str:
    """``text`` without ``words``: what two answers are compared by once what
    each was asked with is taken out of them."""
    text = text[:_COMPARED]
    for word in sorted({w for w in words if w}, key=len, reverse=True):
        text = text.replace(word, "")
    return text


def _without_echo(text: str, query: str) -> str:
    """``text`` without the query it was asked with, where the page writes
    its whole address back (a canonical link, a form's own action): that is
    no sign of any one name being read."""
    for form in (query, query.replace("&", "&amp;"), quote(query, safe="")):
        if form:
            text = text.replace(form, "")
    return text


def find_parameters(
    pages: list[Any],
    get: Callable[[str], ScopedResponse | None],
    names: Iterable[str],
    limits: Limits,
    skip: Callable[[str], str | None] | None = None,
    max_per_page: int = 10,
) -> Parameters:
    """Ask the pages that take parameters about ``names`` and add what each
    is seen to read to its parameters (``page.params``, the found names
    first, ``max_per_page`` at most). ``pages``: the crawl's
    (app/scanning/crawl.py, ``DiscoveredPage``) that were served; ``get``
    sends one GET through the scan's client; ``skip`` is that client's say
    on an address it leaves alone."""
    report = Parameters()
    if limits.param_pages <= 0 or limits.param_names <= 0:
        return report
    wanted = list(dict.fromkeys(names))
    seen_paths: set[str] = set()
    for page in pages:
        if report.pages >= limits.param_pages:
            break
        if not page.params or page.path in seen_paths:
            continue
        seen_paths.add(page.path)
        report.pages += 1
        found = _ask_page(page, get, wanted, limits, skip, report)
        if found:
            report.found[page.key or page.path] = found
            first = list(found)
            page.params[:] = [*first, *(p for p in page.params if p not in found)][:max_per_page]
    return report


def _ask_page(
    page: Any,
    get: Callable[[str], ScopedResponse | None],
    names: list[str],
    limits: Limits,
    skip: Callable[[str], str | None] | None,
    report: Parameters,
) -> dict[str, str]:
    parts = urlsplit(page.url)
    try:
        own = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        return {}
    known = {name for name, _value in own} | set(page.params)

    def allowed(name: str) -> bool:
        return skip is None or skip(_at(parts, parts.path, urlencode([(name, "1")]))) is None

    candidates = [n for n in names if n not in known and allowed(n)][: limits.param_names]
    if not candidates:
        return {}

    def ask(pairs: list[tuple[str, str]]) -> tuple[ScopedResponse | None, str]:
        """One request with ``pairs`` after the page's own query; the answer,
        and its text without the query written back whole."""
        query = urlencode([*own, *pairs])
        url = _at(parts, parts.path, query)
        if skip is not None and skip(url) is not None:
            return None, ""
        report.requests += 1
        resp = get(url)
        if resp is None:
            return None, ""
        text = _without_echo(resp.text or "", urlencode(pairs))
        return resp, _without_echo(text, query)

    def control(count: int) -> list[tuple[str, str]]:
        return [(_made_up(), _marker()) for _ in range(count)]

    def same(
        a: tuple[ScopedResponse, str], b: tuple[ScopedResponse, str], words: list[str]
    ) -> bool:
        return a[0].status == b[0].status and _stripped(a[1], words) == _stripped(b[1], words)

    # The page asked twice with names nobody reads: does it answer the same?
    first_pairs, second_pairs = control(2), control(2)
    first, first_text = ask(first_pairs)
    second, second_text = ask(second_pairs)
    if first is None or second is None:
        return {}
    control_words = [w for pair in (*first_pairs, *second_pairs) for w in pair]
    steady = same((first, first_text), (second, second_text), control_words)
    if not steady:
        report.varying += 1
    baseline = (first, first_text)

    def differs(got: tuple[ScopedResponse, str], pairs: list[tuple[str, str]]) -> bool:
        words = [*control_words, *(w for pair in pairs for w in pair)]
        return not same(got, baseline, words)

    found: dict[str, str] = {}
    narrowing = MAX_NARROWING

    def narrow(batch: list[tuple[str, str]]) -> None:
        """Which name of a request that changed the answer it was: halved
        until one is left, and that one asked alone beside a control."""
        nonlocal narrowing
        while len(batch) > 1 and narrowing > 0:
            half = batch[: len(batch) // 2]
            narrowing -= 1
            resp, text = ask(half)
            batch = half if resp is not None and differs((resp, text), half) else batch[len(half) :]
        if len(batch) != 1 or narrowing < 2:
            return
        narrowing -= 2
        alone, alone_text = ask(batch)
        again_pairs = control(1)
        again, again_text = ask(again_pairs)
        if alone is None or again is None:
            return
        # The control still answers as the page first did: it is the name,
        # not the moment, that changed the answer.
        if differs((alone, alone_text), batch) and not differs((again, again_text), again_pairs):
            found[batch[0][0]] = CHANGED

    for at in range(0, len(candidates), PARAM_BATCH):
        if len(found) >= MAX_FOUND_PER_PAGE:
            break
        batch = [(name, _marker()) for name in candidates[at : at + PARAM_BATCH]]
        witness = control(1)
        resp, text = ask([*batch, *witness])
        if resp is None:
            continue
        # A page that writes back a made-up name's value writes back
        # everything it is asked with: no name is singled out by that.
        echoes_all = witness[0][1] in text
        written = [] if echoes_all else [name for name, marker in batch if marker in text]
        for name in written[: MAX_FOUND_PER_PAGE - len(found)]:
            found[name] = REFLECTED
        if not steady or echoes_all or len(found) >= MAX_FOUND_PER_PAGE:
            continue
        rest = [pair for pair in batch if pair[0] not in written]
        if written and rest:
            # What the page wrote back changed its answer by itself: the
            # others are asked once more without it.
            resp, text = ask(rest)
            if resp is None:
                continue
            if differs((resp, text), rest):
                narrow(rest)
        elif rest and differs((resp, text), [*batch, *witness]):
            narrow(rest)
    return found
