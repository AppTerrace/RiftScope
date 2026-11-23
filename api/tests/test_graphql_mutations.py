"""The three tests sent through a GraphQL API's mutations
(app/scanning/graphql_mutations.py): which mutations are noted, that none
leaves without both keys or without the plan naming it, that each test stays
inside its allowance and says what it leaves — against an application with
the weaknesses (tests/graphql_app.py) and beside it the same one without."""

import json
import os
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import pytest

from app.config import get_settings
from app.enums import Confidence, ScanIntensity, ScanProfile, Severity, TestClass
from app.oast import store, tokens
from app.oast.session import OobSession
from app.scanning import graphql_check, render
from app.scanning import graphql_mutations as gm
from app.scanning.checks import CheckContext, run_check
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.transport import NonDestructiveViolation, RateLimiter, ScopedHttpClient
from tests.graphql_app import SCHEMA, listening, serving

NEVER_SENT = {"updateNote", "deleteNote", "createUser", "uploadNote", "sendDigest"}
UNWRITABLE = {"createExport", "saveDraft"}
NOTED = [
    {"test": "stored_markup", "mutation": "createNote", "arguments": ["title", "body"]},
    {"test": "stored_markup", "mutation": "createComment", "arguments": ["input.text"]},
    {"test": "stored_markup", "mutation": "addBookmark", "arguments": ["label"]},
    {"test": "fetch", "mutation": "addBookmark", "arguments": ["url"]},
    {"test": "command", "mutation": "addBookmark", "arguments": ["url"]},
    {"test": "fetch", "mutation": "importFeed", "arguments": ["host"]},
    {"test": "command", "mutation": "importFeed", "arguments": ["host", "path"]},
    {"test": "command", "mutation": "pingHost", "arguments": ["host"]},
]


def _client(app, *, destructive: bool = True, **options) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            allowed_ports=frozenset({app.port}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(500),
        **options,
    )


def _pages(app) -> list[str]:
    return [f"{app.url}/", f"{app.url}/notes", f"{app.url}/board"]


def _listed(app, noted=None) -> dict:
    return {"mutations": NOTED if noted is None else noted, "pages": _pages(app)}


def _session(heard, grace: float = 0.3) -> OobSession:
    """An out-of-band session whose listener is ``heard`` (graphql_app.listening)."""

    def read(wanted: list[str]) -> dict[str, list[store.Hit]]:
        out: dict[str, list[store.Hit]] = {}
        for path, agent in list(heard.paths):
            token = tokens.token_in(path)
            if token in wanted:
                out.setdefault(token, []).append(
                    store.Hit(token, datetime.now(UTC), "127.0.0.1", "GET", path, agent)
                )
        return out

    return OobSession(heard.url, read, lambda: True, grace=grace)


def _send(app, listed: dict, **ctx):
    """One run of the GraphQL check with both keys and ``listed`` as its plan."""
    client = _client(app)
    context = CheckContext(graphql_listed=listed, **ctx)
    found = run_check(TestClass.GRAPHQL, client, f"{app.url}/", context)
    return {(f.param, f.cwe): f for f in found}, client, context


@pytest.fixture
def browser(monkeypatch):
    """Skip where a browser cannot be started; as root, without its sandbox."""
    if not render.available():
        pytest.skip("Node is not installed: nothing is drawn here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    started: list[render.Renderer] = []

    def start(client: ScopedHttpClient, base_url: str) -> render.Renderer:
        renderer = render.Renderer(client, base_url, user_agent="RiftScope-test/1.0")
        try:
            renderer.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        started.append(renderer)
        return renderer

    yield start
    for renderer in started:
        renderer.close()


# ── Which mutations, by their names ──────────────────────────────────────────


def test_the_mutations_each_test_would_send_are_noted_by_name_and_nothing_is_sent() -> None:
    with serving() as app:
        context = CheckContext()
        run_check(TestClass.GRAPHQL, _client(app, destructive=False), f"{app.url}/", context)
        assert context.graphql[gm.KEPT_UNDER] == NOTED
        # Thirteen in the schema: five left for their names, two that cannot
        # be written, and a fourth that makes something, past the allowance.
        assert context.graphql[gm.LEFT_UNDER] == {
            "total": 13,
            "unwritable": 2,
            "by_name": 5,
            "no_test": 0,
            "over_allowance": 1,
        }
        assert app.sent() == [] and not [1 for method, _p in app.requests if method == "POST"]
        # Nothing was listed, so nothing was recorded as sent either.
        assert gm.SENT_UNDER not in context.graphql


def test_what_is_never_sent_is_decided_by_name_and_by_argument() -> None:
    mutations, left = gm.mutations_of(SCHEMA)
    by_name = {m.name: m for m in mutations}
    assert left == {"total": 13, "unwritable": 2} and not UNWRITABLE & set(by_name)
    refused = {name: gm._refused_by_name(by_name[name]) for name in NEVER_SENT}
    assert (
        "making or asking" in refused["updateNote"] and "making or asking" in refused["deleteNote"]
    )
    assert "'user'" in refused["createUser"] and "making or asking" in refused["uploadNote"]
    assert "making or asking" in refused["sendDigest"]
    # A mutation with a harmless name that takes the name of a file.
    schema = json.loads(json.dumps(SCHEMA))
    fields = next(t for t in schema["types"] if t["name"] == "Mutation")["fields"]
    fields.append(
        {
            "name": "importNote",
            "type": {"kind": "OBJECT", "name": "Done", "ofType": None},
            "args": [
                {"name": "fileName", "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                {"name": "url", "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
            ],
        }
    )
    more, _left = gm.mutations_of(schema)
    kept, counts = gm.candidates(more)
    assert "importNote" not in {c["mutation"] for c in kept} and counts["by_name"] == 6
    assert "name of a file" in gm._refused_by_name(next(m for m in more if m.name == "importNote"))


def test_a_call_is_written_with_what_it_requires_and_what_is_tested() -> None:
    by_name = {m.name: m for m in gm.mutations_of(SCHEMA)[0]}
    assert by_name["createNote"].call() == "mutation { createNote { id title body } }"
    assert by_name["createNote"].call({"title": 'a"b'}) == (
        'mutation { createNote(title: "a\\"b") { id title body } }'
    )
    # An input object: its required fields, and the one that is tested.
    assert by_name["createComment"].call({"input.text": "x"}) == (
        'mutation { createComment(input: {noteId: "1", text: "x"}) { id text } }'
    )
    assert by_name["importFeed"].call({"host": "h", "port": 81}) == (
        'mutation { importFeed(host: "h", port: 81, path: "rs", scheme: "rs") { result } }'
    )
    # An address in parts: where the mutation takes a host and a path.
    feed = by_name["importFeed"]
    assert gm._in_parts(feed, "http://127.0.0.1:8787/c/abc") == {
        "host": "127.0.0.1",
        "path": "/c/abc",
        "port": 8787,
        "scheme": "http",
    }
    assert gm._in_parts(by_name["pingHost"], "http://127.0.0.1:8787/c/abc") is None


def test_a_plan_lists_what_was_noted_and_nothing_malformed() -> None:
    assert gm.planned(NOTED) == NOTED
    assert gm.planned("createNote") == [] and gm.planned(None) == []
    odd = [
        {"test": "stored_markup", "mutation": "createNote) { id } } #", "arguments": ["title"]},
        {"test": "erase", "mutation": "createNote", "arguments": ["title"]},
        {"test": "command", "mutation": "pingHost", "arguments": ['host: "x"']},
        {"test": "command", "mutation": "pingHost", "arguments": []},
        {"test": "fetch", "mutation": "addBookmark", "arguments": ["url"]},
        {"test": "fetch", "mutation": "addBookmark", "arguments": ["url"]},
    ]
    assert gm.planned(odd) == [{"test": "fetch", "mutation": "addBookmark", "arguments": ["url"]}]
    # Three a test, whatever was noted.
    many = [{"test": "command", "mutation": f"ping{i}", "arguments": ["host"]} for i in range(7)]
    assert [e["mutation"] for e in gm.planned(many)] == ["ping0", "ping1", "ping2"]


# ── Both keys, and the plan's own list ───────────────────────────────────────


def test_without_the_authorization_no_mutation_leaves() -> None:
    with serving() as app:
        client = _client(app, destructive=False)
        context = CheckContext(graphql_listed=_listed(app))
        found = run_check(TestClass.GRAPHQL, client, f"{app.url}/", context)
        assert app.sent() == [] and not [1 for method, _p in app.requests if method == "POST"]
        assert not [f for f in found if f.param.startswith(gm.PARAM_PREFIX)]
        assert any("mutations this plan lists were not sent" in gap for gap in context.gaps)
        assert context.graphql[gm.SENT_UNDER] == []
        # The transport itself refuses a page's script the same POST.
        with pytest.raises(NonDestructiveViolation):
            client.admit_query(
                "POST", f"{app.url}/graphql", '{"query": "{ notes { id } }"}', "/graphql"
            )


def test_a_plan_cannot_name_its_way_past_the_rules() -> None:
    with serving() as app:
        listed = _listed(
            app,
            [
                {"test": "stored_markup", "mutation": "updateNote", "arguments": ["title"]},
                {"test": "stored_markup", "mutation": "uploadNote", "arguments": ["content"]},
                {"test": "command", "mutation": "sendDigest", "arguments": ["to"]},
                # Not an argument the test would write into.
                {"test": "command", "mutation": "createNote", "arguments": ["title"]},
                {"test": "fetch", "mutation": "noSuchMutation", "arguments": ["url"]},
            ],
        )
        found, _client_, context = _send(app, listed)
        assert app.sent() == []
        assert not [key for key in found if key[0].startswith(gm.PARAM_PREFIX)]
        said = " ".join(context.limits)
        for name in ("updateNote", "uploadNote", "sendDigest", "createNote", "noSuchMutation"):
            assert name in said
        assert context.graphql[gm.SENT_UNDER] == []


# ── The three tests ──────────────────────────────────────────────────────────


def test_the_three_tests_find_what_the_weak_application_does(browser) -> None:
    with serving() as app, listening() as heard:
        client = _client(app)
        context = CheckContext(
            graphql_listed=_listed(app), oob=_session(heard), browser=[browser(client, app.url)]
        )
        found = {
            (f.param, f.cwe): f
            for f in run_check(TestClass.GRAPHQL, client, f"{app.url}/", context)
        }

        # Stored: the title on a page the server writes, the comment's text
        # (an argument inside an input object) on the same page…
        title = found[("mutation:createNote.title", "CWE-79")]
        assert (title.severity, title.confidence) == (Severity.MEDIUM, Confidence.HIGH)
        assert title.endpoint == "/graphql" and "the page /notes" in title.description
        assert "GET /notes" in title.evidence and title.test_class == "graphql"
        assert ("mutation:createComment.input.text", "CWE-79") in found
        # …and the body on a page its own script draws, seen in the browser.
        body = found[("mutation:createNote.body", "CWE-79")]
        assert body.confidence == Confidence.HIGH and "drawn in a browser" in body.description
        assert "<x> element directly after the text" in body.evidence and "<li>" in body.evidence
        # A label nobody is shown is no finding.
        assert ("mutation:addBookmark.label", "CWE-79") not in found

        # Fetch: an address handed over whole, and one in parts.
        whole = found[("mutation:addBookmark.url", "CWE-918")]
        assert (whole.severity, whole.confidence) == (Severity.HIGH, Confidence.HIGH)
        assert "the callback listener received GET /c/" in whole.evidence
        assert "notes-fetcher/1.0" in whole.evidence
        parts = found[("mutation:importFeed.host", "CWE-918")]
        assert "the parts of http://127.0.0.1:" in parts.evidence

        # Command: the product of two numbers, twice.
        for name in ("importFeed", "pingHost"):
            command = found[(f"mutation:{name}.host", "CWE-78")]
            assert (command.severity, command.confidence) == (Severity.CRITICAL, Confidence.HIGH)
            assert command.evidence.count("and the answer holds") == 2
            assert "echo $((" in command.evidence

        # Only what the plan listed arrived, and no more often than it says.
        sent = app.sent()
        assert set(sent) == {"createNote", "createComment", "addBookmark", "importFeed", "pingHost"}
        assert not NEVER_SENT & set(sent) and not UNWRITABLE & set(sent)
        assert sent.count("createNote") == 1 and sent.count("createComment") == 1
        # Once marked, once with the address, and with a command after its
        # address in every way one is written (it runs none).
        assert sent.count("addBookmark") == 2 + 1 + len(gm.attacks_prints())
        assert sent.count("pingHost") <= gm._command_sends()
        assert sent.count("importFeed") <= gm._command_sends() + 1
        assert len(sent) <= gm.request_bound(NOTED, len(_pages(app)))
        # What it leaves: the one note and the one comment, each with a marker.
        assert len(app.notes) == 1 and "rsgql" in app.notes[0]["title"]
        assert len(app.comments) == 1 and "<script" not in json.dumps(app.mutations)
        # A command stops at the first argument that shows it.
        assert context.graphql[gm.SENT_UNDER] == [
            "stored_markup createNote.title",
            "stored_markup createNote.body",
            "stored_markup createComment.input.text",
            "stored_markup addBookmark.label",
            "command addBookmark.url",
            "command importFeed.host",
            "command pingHost.host",
            "fetch addBookmark.url",
            "fetch importFeed.host",
        ]
        # The page's script got its query through, and nothing else was posted
        # by a page: every mutation that arrived is one the check sent.
        assert any('"query board' in post for post in app.posts)


def test_the_same_application_without_its_weaknesses_is_sent_the_same_and_nothing_is_filed(
    browser,
) -> None:
    with serving(sound=True) as app, listening() as heard:
        client = _client(app)
        context = CheckContext(
            graphql_listed=_listed(app), oob=_session(heard), browser=[browser(client, app.url)]
        )
        found = run_check(TestClass.GRAPHQL, client, f"{app.url}/", context)
        assert not [f for f in found if f.param.startswith(gm.PARAM_PREFIX)]
        assert heard.paths == []
        sent = app.sent()
        assert set(sent) == {"createNote", "createComment", "addBookmark", "importFeed", "pingHost"}
        # Every way of writing the command, for each argument, and no more.
        assert sent.count("pingHost") == 1 + len(gm.attacks_prints())
        assert sent.count("importFeed") == 1 + 2 * len(gm.attacks_prints()) + 1
        assert len(sent) <= gm.request_bound(NOTED, len(_pages(app)))
        assert len(app.notes) == 1 and len(app.comments) == 1
        # Looked at in full: nothing it could not ask.
        assert not context.limits and not context.gaps


def test_without_a_browser_the_pages_are_read_and_the_run_says_what_it_did_not_see() -> None:
    with serving() as app:
        listed = _listed(app, [n for n in NOTED if n["test"] == "stored_markup"])
        found, _c, context = _send(app, listed)
        assert ("mutation:createNote.title", "CWE-79") in found
        assert ("mutation:createNote.body", "CWE-79") not in found
        assert any("not drawn" in limit for limit in context.limits)


def test_without_a_listener_the_fetch_test_sends_nothing_and_says_so() -> None:
    with serving() as app:
        listed = _listed(app, [n for n in NOTED if n["test"] == "fetch"])
        _found, _c, context = _send(app, listed)
        assert app.sent() == []
        assert any("no callback address" in gap for gap in context.gaps)
        silent = OobSession("http://127.0.0.1:9", lambda wanted: {}, lambda: False)
        _found, _c, context = _send(app, listed, oob=silent)
        assert app.sent() == []
        assert any("listener is not running" in gap for gap in context.gaps)


def test_each_test_asks_after_the_addresses_it_handed_over_and_no_other() -> None:
    with serving() as app, listening() as heard:
        session = _session(heard)
        # An address the out-of-band check handed over earlier in the run,
        # called back late — while the fetch test waits for its own.
        theirs = session.plant("/", "url", "url={url}")
        heard.paths.append((urlsplit(theirs.url).path, "late-fetcher/1.0"))
        listed = _listed(app, [n for n in NOTED if n["test"] == "fetch"])
        found, _c, _context = _send(app, listed, oob=session)
        # The fetch test files its own, and leaves the other alone…
        assert {key[0] for key in found if key[1] == "CWE-918"} == {
            "mutation:addBookmark.url",
            "mutation:importFeed.host",
        }
        assert all(f.test_class == "graphql" for f in found.values())
        # …for the out-of-band check, which asks after its own and only those.
        assert [(p.param, p.owner) for p, _hits in session.heard()] == [("url", "")]
        assert session.heard(gm.OOB_OWNER) == [] and session.unanswered_of() == 0


def test_a_mutation_gone_from_the_schema_is_not_sent(monkeypatch) -> None:
    with serving() as app:
        listed = _listed(app, [{"test": "command", "mutation": "traceHost", "arguments": ["host"]}])
        _found, _c, context = _send(app, listed)
        assert app.sent() == []
        assert any("traceHost" in limit for limit in context.limits)


# ── What a page's own script may send while a page is drawn ──────────────────


def test_a_document_of_queries_is_told_from_everything_else() -> None:
    def body(document: str) -> str:
        return json.dumps({"query": document})

    for document in (
        "{ notes { body } }",
        "query board { notes { body } }",
        "query Q($a: Int = 3) @d { notes(limit: $a) { ...F } } fragment F on Note { id }",
        'query { note(title: "mutation { deleteNote }") { id } }',
        "# mutation\n{ notes { id } }",
        "query mutation { notes { id } }",
        'query { note(title: """ } mutation { x } """) { id } }',
    ):
        assert graphql_check.only_queries(body(document)), document
    for document in (
        "mutation { deleteNote(id: 1) { ok } }",
        "mutation M($a: Int) { deleteNote(id: $a) { ok } }",
        "query A { notes { id } } mutation B { deleteNote(id: 1) { ok } }",
        "query A { notes { id } }\nmutation\nB { deleteNote { ok } }",
        "subscription { note { id } }",
        "query Q(a: 1) mutation { a }",
        "{ notes } }",
        "notes { id }",
        "query",
        "",
    ):
        assert not graphql_check.only_queries(body(document)), document
    # A batch, a body that is not JSON, a query that is not text.
    assert not graphql_check.only_queries('[{"query": "{ notes { id } }"}]')
    assert not graphql_check.only_queries("{ notes { id } }")
    assert not graphql_check.only_queries('{"query": 5}')
    assert not graphql_check.only_queries(body("{ a }" + " " * graphql_check.MAX_DOCUMENT_CHARS))


def test_the_transport_admits_a_query_to_the_endpoint_and_nothing_else() -> None:
    with serving() as app:
        client = _client(app)
        query = '{"query": "query board { notes { body } }"}'
        url, _headers, _logged = client.admit_query("POST", f"{app.url}/graphql", query, "/graphql")
        assert url == f"{app.url}/graphql"
        refused = (
            ("POST", f"{app.url}/graphql", '{"query": "mutation { deleteNote(id: 1) { ok } }"}'),
            ("POST", f"{app.url}/api/notes", query),  # not the endpoint
            ("POST", f"{app.url}/graphql?x=1", query),
            ("PUT", f"{app.url}/graphql", query),
            ("POST", f"{app.url}/graphql", "not json"),
        )
        for method, address, body in refused:
            with pytest.raises(NonDestructiveViolation):
                client.admit_query(method, address, body, "/graphql")
        with pytest.raises(NonDestructiveViolation):
            client.admit_query("POST", f"{app.url}/graphql", query, "")


def test_a_page_s_script_gets_a_query_through_only_while_drawn_for_this_and_never_a_mutation(
    browser,
) -> None:
    with serving() as app:
        client = _client(app)
        renderer = browser(client, app.url)
        # An ordinary rendering of the page: its POST is stopped, as always.
        shown = renderer.render(f"{app.url}/board")
        assert shown is not None and ("POST", f"{app.url}/graphql") in shown.writes
        assert app.posts == []
        # Drawn for a stored value: the query goes through…
        assert renderer.shown(f"{app.url}/board", ["rsgqlabcd1234"], "/graphql") == {}
        assert len(app.posts) == 1 and "query board" in app.posts[0]
        # …and a mutation a page's script sends does not, there or anywhere.
        assert renderer.shown(f"{app.url}/wipe", ["rsgqlabcd1234"], "/graphql") == {}
        assert len(app.posts) == 1 and app.sent() == []
        # The query is asked of the endpoint the scan found, and of no other.
        assert renderer.shown(f"{app.url}/board", ["rsgqlabcd1234"], "/api/graphql") == {}
        assert len(app.posts) == 1


# ── The plan ─────────────────────────────────────────────────────────────────


def _plan(make_target, **options):
    target = make_target(ready=True)
    return build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        only_checks=[TestClass.GRAPHQL],
        attack_classes=False,
        pages=[
            {"url": "https://api.example.test/notes", "path": "/notes", "params": []},
            {"url": "http://elsewhere.test/notes", "path": "/notes", "params": []},
        ],
        **options,
    )


def test_the_plan_names_every_mutation_and_says_what_is_sent_and_what_stays(make_target) -> None:
    plan = _plan(
        make_target,
        destructive=True,
        graphql_mutations=NOTED,
        oob_available=True,
        render_available=True,
    )
    assert plan.graphql_mutations["mutations"] == NOTED
    # The target's own pages only, the base address first.
    assert plan.graphql_mutations["pages"] == [
        "https://api.example.test",
        "https://api.example.test/notes",
    ]
    notes = " ".join(plan.notes)
    for said in (
        "GraphQL MUTATIONS ARE SENT, each by name as listed here and no other",
        "IS MADE AND STAYS",
        "createNote (title, body); createComment (input.text); addBookmark (label)",
        "addBookmark (url); importFeed (host)",
        "addBookmark (url); importFeed (host, path); pingHost (host)",
        f"at most {gm._command_sends()} times a mutation",
        "never a mutation — since that is how such a page gets what it shows",
        "no pause is asked for",
    ):
        assert said in notes, said
    assert "Queries only — never a mutation" not in notes
    assert plan.as_dict()["graphql_mutations"] == plan.graphql_mutations
    without = _plan(make_target, destructive=True)
    assert plan.estimated_requests - without.estimated_requests == gm.request_bound(NOTED, 2)


def test_the_plan_lists_no_mutation_without_the_authorization_or_for_want_of_a_listener(
    make_target,
) -> None:
    plain = _plan(make_target, destructive=False, graphql_mutations=NOTED, oob_available=True)
    assert plain.graphql_mutations == {} and "graphql_mutations" not in plain.as_dict()
    assert "Queries only — never a mutation" in " ".join(plain.notes)
    # No callback address: the fetch test is not listed, and the plan says so.
    quiet = _plan(make_target, destructive=True, graphql_mutations=NOTED)
    assert {e["test"] for e in quiet.graphql_mutations["mutations"]} == {
        "stored_markup",
        "command",
    }
    notes = " ".join(quiet.notes)
    assert "2 mutation(s) would be sent an address" in notes and "not listed and not sent" in notes
    assert "No browser is installed here" in notes
