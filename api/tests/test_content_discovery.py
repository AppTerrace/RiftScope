"""Content discovery at Thorough (app/scanning/content_discovery.py): one
level beneath a directory that answered, the copies left beside a file the
run read, and the parameter names a page reads without saying so — each with
a twin that must not report, and each within what the plan froze."""

import secrets
from urllib.parse import parse_qsl, urlsplit

from app.enums import ScanIntensity, ScanProfile, ScanStatus, Severity, TestClass
from app.scanning import checks, content_discovery, wordlists
from app.scanning.actions import action_word
from app.scanning.checks import CheckContext
from app.scanning.content_discovery import Limits
from app.scanning.crawl import MAX_PARAMS_PER_PAGE, Crawler
from app.scanning.planner import build_plan

from .test_crawl import BASE, HTML, TEXT, _client, _requested, _site, page

INDEX = (
    "<html><head><title>Index of /{d}</title></head>"
    "<body><h1>Index of /{d}</h1>{links}</body></html>"
)


def _index(d: str, *names: str) -> tuple[int, dict[str, str], str]:
    links = "".join(f'<a href="{n}">{n}</a>' for n in ("../", *names))
    return 200, HTML, INDEX.format(d=d, links=links)


# ── one level down ───────────────────────────────────────────────────────────

LISTS = {
    "/": page("<p>home</p>"),
    # A directory of the list that lists its files, and names a folder.
    "/static/": _index("static/", "app.css", "old/"),
    # Beneath it: one the list names, and one only its own index names.
    "/static/backup/": _index("static/backup/", "site.tar"),
    "/static/old/": _index("static/old/", "v1/"),
    # A directory that serves a page of its own: asked beneath, too.
    "/admin/": page("<p>Sign in to the console</p>"),
    "/admin/logs/": _index("admin/logs/", "today.log"),
}


def _dirs(pages, limits: Limits | None):
    client = _client(_site(pages))
    ctx = CheckContext(discovery=limits)
    found = list(checks.check_directory_listing(client, BASE, ctx))
    return found, client


def test_a_directory_that_answered_is_asked_one_level_down() -> None:
    found, client = _dirs(LISTS, Limits(dirs=5))
    listed = {f.endpoint for f in found}
    assert listed == {"/static/", "/static/backup/", "/static/old/", "/admin/logs/"}
    assert all(f.cwe == "CWE-548" and f.severity == Severity.MEDIUM for f in found)
    # One level: what a folder found beneath names is not asked for.
    assert "/static/old/v1/" not in _requested(client)
    assert not any(u.count("/") > 3 for u in _requested(client))
    assert {r.method for r in client.records} == {"GET"}


def test_without_it_in_the_plan_nothing_is_asked_beneath() -> None:
    found, client = _dirs(LISTS, None)
    assert {f.endpoint for f in found} == {"/static/"}
    assert "/static/backup/" not in _requested(client)
    plain = len(client.records)
    # …and it is bounded by what the plan froze: one directory, the listed first.
    found, client = _dirs(LISTS, Limits(dirs=1))
    assert {f.endpoint for f in found} == {"/static/", "/static/backup/", "/static/old/"}
    assert "/admin/logs/" not in _requested(client)
    most = content_discovery.request_bound({"dirs": 1}, len(wordlists.DEFAULT_DIRS), 0)
    assert len(client.records) - plain <= most


def test_a_directory_that_answers_any_name_beneath_it_has_nothing_beneath_to_report() -> None:
    def lists_everything(method, url, headers):
        path = urlsplit(url).path
        if path == "/files/" or path.startswith("/files/"):
            # Whatever is asked beneath it, its own listing.
            return _index("files/", "report.pdf", "old/")
        if path.startswith("/uploads/"):
            # Whatever is asked beneath it, a listing of its making.
            return _index(path.lstrip("/"), "a.png")
        return 404, HTML, "<html>nope</html>"

    client = _client(lists_everything)
    ctx = CheckContext(discovery=Limits(dirs=5))
    found = list(checks.check_directory_listing(client, BASE, ctx))
    # The directories themselves list their files; beneath them, nothing is
    # told apart from what any made-up name is given.
    assert {f.endpoint for f in found} == {"/files/", "/uploads/"}
    asked = _requested(client)
    for d in ("/files/", "/uploads/"):
        assert len([u for u in asked if u.startswith(d + "riftscope-absent-")]) == 1
        assert d + "old/" not in asked and d + "backup/" not in asked


def test_a_site_that_answers_every_path_has_no_directory_to_go_beneath() -> None:
    shell = page("<div id='app'></div>")
    client = _client(lambda method, url, headers: shell)
    ctx = CheckContext(discovery=Limits(dirs=5))
    assert list(checks.check_directory_listing(client, BASE, ctx)) == []
    # Its own list, robots.txt, and one made-up directory: nothing beneath.
    assert len(client.records) == len(wordlists.DEFAULT_DIRS) + 2


# ── copies left beside a file ────────────────────────────────────────────────

SOURCE = "<?php\n$db_password = 'hunter2-not-kept';\ninclude 'header.php';\n"
ZIP = "PK\x03\x04\x14\x00\x00\x00\x08\x00rest-of-an-archive"

COPIES = {
    "/": page('<a href="/setup.php">c</a> <a href="/about.html">a</a> <a href="/docs/">d</a>'),
    "/setup.php": page("<p>Configured.</p>"),
    "/setup.php.bak": (200, TEXT, SOURCE),
    "/.setup.php.swp": (200, {"Content-Type": "application/octet-stream"}, "b0VIM 8.2" + SOURCE),
    # A static page's copy is the page again: nothing more is shown by it.
    "/about.html": page("<p>About us, at some length, in the words of the page.</p>"),
    "/about.html.bak": page("<p>About us, at some length, in the words of the page.</p>"),
    "/docs/": page("<p>docs</p>"),
    "/docs.zip": (200, {"Content-Type": "application/zip"}, ZIP),
}


def _copies(pages, limits: Limits | None, read=("/", "/setup.php", "/about.html", "/docs/")):
    handler = pages if callable(pages) else _site(pages)
    client = _client(handler)
    ctx = CheckContext(discovery=limits)
    for path in read:  # what the crawl read
        checks._page(client, BASE + path, ctx)
    before = len(client.records)
    found = [f for f in checks.check_sensitive_files(client, BASE, ctx) if f.cwe == "CWE-530"]
    return found, client, before


def test_a_copy_left_beside_a_file_the_run_read_is_found() -> None:
    found, client, _ = _copies(COPIES, Limits(backup_files=10, backup_dirs=5))
    assert {f.endpoint for f in found} == {"/setup.php.bak", "/.setup.php.swp", "/docs.zip"}
    assert all(f.severity == Severity.HIGH for f in found)
    # Never the contents: the file may be the secret.
    assert not any("hunter2" in f.evidence or "hunter2" in f.description for f in found)
    asked = _requested(client)
    for name in ("/setup.php~", "/setup.php.old", "/setup.bak", "/setup.php.orig"):
        assert name in asked
    # Files the run did not read are not guessed at.
    assert not any(u.startswith("/index.php") for u in asked)
    assert {r.method for r in client.records} == {"GET"}


def test_what_is_no_copy_is_not_reported() -> None:
    # Without it in the plan, nothing is asked.
    found, client, before = _copies(COPIES, None)
    assert found == [] and "/setup.php.bak" not in _requested(client)
    # A sound site: the names are asked, and nothing is there.
    sound = {k: v for k, v in COPIES.items() if k in ("/", "/setup.php", "/about.html", "/docs/")}
    found, client, _ = _copies(sound, Limits(backup_files=10, backup_dirs=5))
    assert found == [] and "/setup.php.bak" in _requested(client)

    # A server that answers every name with something of its own making.
    def everything(method, url, headers):
        path = urlsplit(url).path
        if (path or "/") in sound:
            return sound[path or "/"]
        return 200, TEXT, f"No such file: {path}\nrequest {secrets.token_hex(2)[:0]}handled\n"

    found, client, _ = _copies(everything, Limits(backup_files=10, backup_dirs=5))
    assert found == []


def test_the_copies_asked_for_are_bounded() -> None:
    many = {f"/unit{n}.php": page(f"<p>{n}</p>") for n in range(30)}
    site = {"/": page("<p>home</p>"), **many}
    found, client, before = _copies(site, Limits(backup_files=3, backup_dirs=0), read=("/", *many))
    asked = [u for u in _requested(client)[before:] if u.startswith(("/unit", "/.unit"))]
    assert len(asked) == 3 * len(content_discovery.copies_of("/x.php")) and found == []
    assert content_discovery.copies_of("/a/name.ext") == [
        "/a/name.ext.bak",
        "/a/name.ext~",
        "/a/name.ext.old",
        "/a/.name.ext.swp",
        "/a/name.bak",
        "/a/name.ext.orig",
    ]


# ── parameter names ──────────────────────────────────────────────────────────

NAMES = ("id", "page", "q", "sort", "lang", "debug", "format", "delete", "view", "limit")


def _report_site(method, url, headers):
    """A report that reads two parameters nothing names: ``q`` is written
    back, and ``debug`` adds a block to the page."""
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if parts.path in ("", "/"):
        return page('<a href="/report?year=2024">Report</a> <a href="/plain?x=1">Plain</a>')
    if parts.path == "/report":
        body = f"<h1>Report for {query.get('year', '')}</h1>"
        if "q" in query:
            body += f"<p>Nothing matches {query['q']}</p>"
        if "debug" in query:
            body += "<pre>query plan: seq scan on reports</pre>"
        return page(body)
    if parts.path == "/plain":
        return page("<p>The same, whatever is asked.</p>")
    return 404, HTML, "<html>nope</html>"


def _discover(handler, limits: Limits = Limits(param_pages=5, param_names=450), names=NAMES):
    client = _client(handler)
    ctx = CheckContext()
    crawler = Crawler(
        BASE,
        lambda url: checks._page(client, url, ctx),
        max_pages=10,
        max_depth=2,
        skip=client.would_skip,
    )
    crawler.run()
    before = len(client.records)
    report = content_discovery.find_parameters(
        [p for p in crawler.pages.values() if p.fetched and p.status == 200],
        lambda url: checks._safe_get(client, url),
        names,
        limits,
        client.would_skip,
        max_per_page=MAX_PARAMS_PER_PAGE,
    )
    return report, crawler, client, before


def test_a_parameter_a_page_reads_is_found_and_joins_its_parameters() -> None:
    report, crawler, client, before = _discover(_report_site)
    assert report.found == {
        "/report": {"q": content_discovery.REFLECTED, "debug": content_discovery.CHANGED}
    }
    # Found names first, then the page's own: what the checks then probe.
    assert crawler.params_for("/report") == ("q", "debug", "year")
    assert crawler.params_for("/plain") == ("x",)
    # Many names a request, GET only, and never a name that is an action.
    sent = [r for r in client.records[before:]]
    assert {r.method for r in sent} == {"GET"}
    assert not any("delete=" in r.url for r in client.records)
    assert report.requests == len(sent) and report.pages == 2
    most = content_discovery.request_bound(
        {"param_pages": 2, "param_names": len(NAMES)}, 0, len(NAMES)
    )
    assert len(sent) <= most
    # Each request keeps the page's own query: it is still that page.
    assert all("year=2024" in r.url for r in sent if "/report" in r.url)


def test_a_page_that_reads_nothing_gains_nothing() -> None:
    def plain(method, url, headers):
        parts = urlsplit(url)
        if parts.path in ("", "/"):
            return page('<a href="/plain?x=1">Plain</a>')
        return page("<p>The same, whatever is asked.</p>")

    report, crawler, _client_, _ = _discover(plain)
    assert report.found == {} and report.pages == 1
    assert crawler.params_for("/plain") == ("x",)


def test_a_page_that_varies_by_itself_proves_nothing_by_a_changed_answer() -> None:
    def varying(method, url, headers):
        parts = urlsplit(url)
        if parts.path in ("", "/"):
            return page('<a href="/now?x=1">Now</a>')
        # A token of its own in every answer — and a block for "debug".
        extra = "<pre>debug</pre>" if "debug=" in parts.query else ""
        return page(f"<p>Token {secrets.token_hex(8)}</p>{extra}")

    report, crawler, _client_, _ = _discover(varying)
    assert report.found == {} and report.varying == 1
    assert crawler.params_for("/now") == ("x",)


def test_a_page_that_writes_its_whole_address_back_singles_out_no_name() -> None:
    def echoing(method, url, headers):
        parts = urlsplit(url)
        if parts.path in ("", "/"):
            return page('<a href="/list?x=1">List</a>')
        # A canonical link, a form's own action, and every pair in a table.
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        table = "".join(f"<tr><td>{n}</td><td>{v}</td></tr>" for n, v in pairs)
        return page(
            f'<link rel="canonical" href="/list?{parts.query}">'
            f'<form action="/list?{parts.query.replace("&", "&amp;")}"></form>'
            f"<table>{table}</table>"
        )

    report, crawler, _client_, _ = _discover(echoing)
    assert report.found == {}
    assert crawler.params_for("/list") == ("x",)


def test_the_pages_and_names_asked_are_what_the_plan_froze() -> None:
    def site(method, url, headers):
        parts = urlsplit(url)
        if parts.path in ("", "/"):
            return page("".join(f'<a href="/p{n}?x=1">p</a>' for n in range(8)))
        return page("<p>same</p>")

    report, _crawler, client, before = _discover(site, Limits(param_pages=2, param_names=3))
    assert report.pages == 2
    asked = {
        name
        for r in client.records[before:]
        for name, _value in parse_qsl(urlsplit(r.url).query)
        if not name.startswith("rsq") and name != "x"
    }
    assert asked == {"id", "page", "q"}
    off, _crawler, client, before = _discover(site, Limits())
    assert off.pages == 0 and len(client.records) == before


# ── the list, and the plan ───────────────────────────────────────────────────


def test_the_list_of_names_is_data_and_names_no_action() -> None:
    names = wordlists.DEFAULT_PARAM_NAMES
    assert 200 <= len(names) <= content_discovery.MAX_PARAM_NAMES
    assert len(set(names)) == len(names)
    assert [n for n in names if action_word(f"https://x.test/?{n}=1") is not None] == []
    assert not {"action", "do", "op", "cmd"} & set(names)
    assert wordlists.clean_value(wordlists.PARAM_NAME, " debugMode ") == "debugMode"
    for bad in ("a b", "x=1", "a/b"):
        try:
            wordlists.clean_value(wordlists.PARAM_NAME, bad)
        except ValueError:
            continue
        raise AssertionError(bad)
    assert wordlists.PARAM_NAME in wordlists.CATEGORIES
    assert wordlists.effective_values(wordlists.DEFAULTS, wordlists.PARAM_NAME) == list(names)


def test_an_administrator_adds_to_the_names_as_to_the_other_lists(db, make_user) -> None:
    from app.models import ScanWordlistEntry
    from app.rbac import Role

    admin = make_user(Role.ADMIN)
    db.add(ScanWordlistEntry(category="param_name", value="tenantKey", created_by=admin.id))
    db.add(
        ScanWordlistEntry(category="param_name", value="debug", enabled=False, created_by=admin.id)
    )
    db.flush()
    names = wordlists.load(db).param_names
    assert "tenantKey" in names and "debug" not in names and "id" in names


def test_a_thorough_plan_freezes_content_discovery_and_counts_it(make_target) -> None:
    t = make_target(ready=True)
    thorough = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, t, crawl=True)
    frozen = thorough.as_dict()["content_discovery"]
    assert frozen == {
        "dirs": content_discovery.MAX_RECURSED_DIRS,
        "backup_files": content_discovery.MAX_BACKUP_FILES,
        "backup_dirs": content_discovery.MAX_BACKUP_DIRS,
        "param_pages": content_discovery.MAX_PARAM_PAGES,
        "param_names": content_discovery.MAX_PARAM_NAMES,
    }
    assert any(n.startswith("Content discovery (Thorough)") for n in thorough.notes)
    bound = content_discovery.request_bound(
        frozen, len(wordlists.DEFAULT_DIRS), len(wordlists.DEFAULT_PARAM_NAMES)
    )
    assert bound > 0
    # Without a crawl: no file was read and no page found — the directories only.
    alone = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, t).as_dict()
    assert alone["content_discovery"] == {"dirs": content_discovery.MAX_RECURSED_DIRS}
    # Below Thorough there is none, and the plan reads as it always has.
    active = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, crawl=True).as_dict()
    assert "content_discovery" not in active
    # Nor in a Focus scan: it stays on the functions a person approved — even
    # one told to run the host-wide checks too, which then holds the directory
    # check without its recursion.
    scoped = [{"function_id": None, "path": "/api/a", "method": "GET", "name": "a"}]
    focus = build_plan(ScanProfile.FOCUS, ScanIntensity.THOROUGH, t, scoped).as_dict()
    assert "directory_listing" not in focus["test_classes"]
    assert "content_discovery" not in focus
    wide = build_plan(
        ScanProfile.FOCUS, ScanIntensity.THOROUGH, t, scoped, focus_only=False
    ).as_dict()
    assert "directory_listing" in wide["test_classes"]
    assert "content_discovery" not in wide
    # What a plan carries is held to the engine's own bounds when it runs.
    assert content_discovery.limits_of(
        {"content_discovery": {"dirs": 999, "param_pages": "x"}}
    ) == (Limits(dirs=content_discovery.MAX_RECURSED_DIRS))
    assert content_discovery.limits_of({}) == content_discovery.OFF
    only = build_plan(
        ScanProfile.FULL,
        ScanIntensity.THOROUGH,
        t,
        crawl=True,
        only_checks=[TestClass.SECURITY_HEADERS],
    ).as_dict()
    assert "content_discovery" not in only


def test_the_names_list_enters_a_fingerprint_only_once_it_is_not_the_built_in_one(
    db, make_user, make_target
) -> None:
    """A plan made before there was a list of parameter names keeps its
    fingerprint; one made with the list, and then the list changed, is
    planned again."""
    from app.models import ScanWordlistEntry
    from app.rbac import Role
    from app.scanning import plan_basis

    admin = make_user(Role.ADMIN)
    t = make_target(ready=True)
    for classes, before in (
        (["input_reflection"], {"reflection_params"}),
        (["open_redirect"], {"redirect_params"}),
        (["injection_probes"], set()),
    ):
        lists = wordlists.load(db)
        then = (
            plan_basis._digest({f: getattr(lists, f) for f in sorted(before)}) if before else None
        )
        assert plan_basis.fingerprint(db, t, classes).get("probe_lists") == then, classes
    asked = plan_basis.fingerprint(db, t, ["injection_probes", "input_reflection"])
    db.add(ScanWordlistEntry(category="param_name", value="tenantKey", created_by=admin.id))
    db.flush()
    after = plan_basis.fingerprint(db, t, ["injection_probes", "input_reflection"])
    assert after["probe_lists"] != asked["probe_lists"]
    assert "probe_lists" in plan_basis.fingerprint(db, t, ["injection_probes"])


# ── A real scan against a local site ─────────────────────────────────────────


def test_a_thorough_scan_finds_what_no_link_names_and_its_sound_twin_nothing(
    db, make_project
) -> None:
    from tests.discovery_site import serving
    from tests.test_discovery_forms import _execute, _found
    from tests.test_scans import _ready_scannable_target

    for sound in (False, True):
        with serving(sound=sound) as site:
            target = _ready_scannable_target(db, make_project, site.port)
            plan = build_plan(
                ScanProfile.FULL,
                ScanIntensity.THOROUGH,
                target,
                crawl=True,
                only_checks=[
                    TestClass.DIRECTORY_LISTING,
                    TestClass.SENSITIVE_FILES,
                    TestClass.INPUT_REFLECTION,
                ],
                rate_per_second=50,
            )
            assert set(plan.as_dict()["content_discovery"]) == {
                "dirs",
                "backup_files",
                "backup_dirs",
                "param_pages",
                "param_names",
            }
            scan = _execute(db, target, plan, ScanIntensity.THOROUGH)
            assert scan.status == ScanStatus.COMPLETED, scan.partial_reason
            found = _found(db, target)
            listings = {endpoint for cwe, endpoint, _p in found if cwe == "CWE-548"}
            copies = {endpoint for cwe, endpoint, _p in found if cwe == "CWE-530"}
            named = scan.engines["crawl"].get("param_names", {})
            # Beneath the directory that answered, asked in both: the folder
            # its listing names, and the names of the list.
            assert site.asked("/static/logs/") and site.asked("/static/old/")
            # The copies beside the file the crawl read, asked in both.
            assert site.asked("/setup.php.bak") and site.asked("/docs.zip")
            if not sound:
                assert listings == {"/static/", "/static/old/", "/static/logs/"}
                assert copies == {"/setup.php.bak", "/docs.zip"}
                assert named["found"] == {"/report": {"lang": content_discovery.REFLECTED}}
                # …and the name found is probed like the page's own.
                assert ("CWE-79", "/report", "lang") in found
            else:
                assert listings == set() and copies == set()
                assert named.get("found", {}) == {}
                assert not [f for f in found if f[0] == "CWE-79"]
            assert {m for m, _p, _q in site.seen} <= {"GET", "HEAD", "OPTIONS"}
            assert scan.requests_made <= plan.estimated_requests
