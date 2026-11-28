"""The upload class's newer questions (app/scanning/attacks.py): a file whose
external entity names the callback listener, an upload a page's script
sends, and an upload that is taken and not found served again — each against
an application that has the weakness and a twin that does not
(``body_target.py``)."""

from __future__ import annotations

import os

import pytest

from app.enums import Confidence, DestructiveClass, Severity
from app.oast.session import OobSession
from app.scanning import attack_values, attacks, destructive, xml_entities
from tests.body_target import Target, serving
from tests.test_attacks import _client

UPLOAD = DestructiveClass.FILE_UPLOAD_ABUSE


def _run(client, url: str) -> list:
    return list(destructive.run_destructive_check(UPLOAD, client, url))


def _listening(client, target: Target, *, listening: bool = True) -> None:
    attacks.state_of(client).oob = OobSession(
        target.url, target.read_hits, lambda: listening, grace=3.0, sleep=lambda s: None
    )


# ── taken, and not found again ───────────────────────────────────────────────


def test_an_upload_that_is_taken_and_not_served_is_a_lead_not_nothing() -> None:
    with serving() as target:
        client = _client()
        found = _run(client, target.url + "/files")
        assert [(f.cwe, f.severity, f.confidence) for f in found] == [
            ("CWE-434", Severity.LOW, Confidence.MEDIUM)
        ]
        f = found[0]
        assert "where they went was not found" in f.title and "this is a lead" in f.description
        assert (f.endpoint, f.param, f.test_class) == ("/upload-kept", "document", UPLOAD.value)
        assert ".php" in f.evidence and "4 of them named as a script" in f.evidence
        # The files are named in the stage's detail, as every file left behind is.
        assert "are still there" in destructive.notes(client, UPLOAD)
        assert len(target.uploaded) == 5


def test_an_upload_that_says_no_with_a_200_is_no_lead() -> None:
    with serving() as target:
        client = _client()
        assert _run(client, target.url + "/strict-files") == []
        assert target.uploaded == []  # each was answered "not allowed"


def test_what_reads_as_a_refusal() -> None:
    from app.scanning.transport import ScopedResponse

    def says_no(text: str) -> bool:
        return attacks._says_no(ScopedResponse("http://t/", 200, {}, text, 1, []))

    for text in (
        "Error: this file type is not allowed",
        '{"ok": false, "message": "Unsupported file extension"}',
        "Only PNG and JPG images are accepted",
        "Jenis berkas tidak diizinkan",
        "Upload failed",
    ):
        assert says_no(text), text
    for text in ("Thank you, your file was received.", '{"id": 7, "name": "a.php"}', ""):
        assert not says_no(text), text


# ── a file whose entity names the listener ───────────────────────────────────


def test_the_files_hold_one_entity_that_names_the_listener_and_nothing_else() -> None:
    svg = xml_entities.upload_file(xml_entities.SVG, "http://cb.test/c/abc", "riftscope-upload-x-1")
    assert svg.startswith('<?xml version="1.0" standalone="no"?><!DOCTYPE svg [<!ENTITY rsxe ')
    assert svg.count("<!ENTITY") == 1 and 'SYSTEM "http://cb.test/c/abc"' in svg
    assert "<script" not in svg.lower() and "file://" not in svg
    doc = xml_entities.upload_file(xml_entities.XML, "http://cb.test/c/abc", "riftscope-upload-x-2")
    assert doc.count("<!ENTITY") == 1 and doc.endswith("<rs>&rsxe; riftscope-upload-x-2</rs>")
    with pytest.raises(ValueError):
        xml_entities.upload_file(
            xml_entities.SVG, "http://cb.test/c/abc", 'x"><!ENTITY b SYSTEM "y'
        )
    # Which a form takes, by what its page says it accepts.
    assert xml_entities.accepts("") == [xml_entities.SVG, xml_entities.XML]
    assert xml_entities.accepts("image/*") == [xml_entities.SVG]
    assert xml_entities.accepts(".png, .svg") == [xml_entities.SVG]
    assert xml_entities.accepts(".xml,text/xml") == [xml_entities.XML]
    assert xml_entities.accepts("image/svg+xml") == [xml_entities.SVG]
    assert xml_entities.accepts(".png,.jpg") == []
    assert attack_values.XML_ENTITY_CALLBACK in attack_values.XML_ENTITIES


def test_an_upload_that_opens_the_file_with_a_resolving_parser_is_found_by_its_callback() -> None:
    with serving() as target:
        client = _client()
        _listening(client, target)
        found = _run(client, target.url + "/pictures")
        fetched = [f for f in found if f.cwe == "CWE-611"]
        assert [(f.severity, f.endpoint, f.param) for f in fetched] == [
            (Severity.HIGH, "/upload-picture", "picture")
        ]
        f = fetched[0]
        assert f.title == "Uploaded SVG file makes the server fetch an external entity (XXE)"
        assert "callback listener received GET /c/" in f.evidence and ".svg" in f.evidence
        assert "thumbnailer" in f.description and f.remediation
        # An image field is not sent the XML document.
        assert [n for n in target.uploaded if n.endswith(".xml")] == []
        assert len([n for n in target.uploaded if n.endswith(".svg")]) == 1


def test_its_twin_that_only_keeps_the_file_and_a_run_without_a_listener() -> None:
    with serving() as target:
        client = _client()
        _listening(client, target)
        found = _run(client, target.url + "/safe-pictures")
        assert [f for f in found if f.cwe == "CWE-611"] == [] and target.hits == {}
        # Without a callback address no such file is sent at all.
        quiet = _client()
        _run(quiet, target.url + "/pictures")
        assert len([n for n in target.uploaded if n.endswith(".svg")]) == 1  # the first run's
        # …and with one that nobody listens at, it is said and not sent.
        deaf = _client()
        _listening(deaf, target, listening=False)
        _run(deaf, target.url + "/files")
        assert "the callback listener is not running" in destructive.notes(deaf, UPLOAD)
        assert len([n for n in target.uploaded if n.endswith((".svg", ".xml"))]) == 1


# ── an upload its page's script sends ────────────────────────────────────────


class _Browser:
    """A stand-in for the scan's browser: it hands back what it was told a
    page's script sends, and counts what it was asked."""

    alive = True

    def __init__(self, request: dict | None, **more) -> None:
        self.request, self.more, self.asked = request, more, []

    def capture(self, url, fields, values=None, *, submit=False, file=None):
        self.asked.append((url, list(fields), submit, file))
        return {"html": "<form></form>", "typed": {"caption": "me"}, "request": self.request,
                "found": 1, **self.more}  # fmt: skip


def _multipart_request(target: Target, **over) -> dict:
    body = (
        '------x\r\nContent-Disposition: form-data; name="caption"\r\n\r\nme\r\n'
        '------x\r\nContent-Disposition: form-data; name="avatar"; filename="rs.txt"\r\n'
        "Content-Type: text/plain\r\n\r\nrs\r\n------x--\r\n"
    )
    return {
        "method": "POST",
        "url": target.url + "/api/avatar",
        "headers": {
            "content-type": "multipart/form-data; boundary=----x",
            "x-requested-with": "fetch",
            "cookie": "sid=the-browsers-own",
        },
        "body": body,
        **over,
    }


def test_a_form_its_pages_script_sends_is_sent_where_the_script_sends_it() -> None:
    with serving() as target:
        client = _client()
        browser = _Browser(_multipart_request(target))
        attacks.state_of(client).browser = browser
        found = _run(client, target.url + "/avatar")
        # Asked once: the form's fields, submitted with a file of the scan's own.
        (url, fields, submit, file) = browser.asked[0]
        assert (url, fields, submit) == (target.url + "/avatar", ["caption", "avatar"], True)
        assert file["text"] == "rs" and len(browser.asked) == 1
        # The engine sent the files itself, to where the script would have.
        posts = [u for m, u in target.requests if m == "POST"]
        assert posts and set(posts) == {"/api/avatar"}
        sent = [body for path, body in target.bodies if path == "/api/avatar"]
        assert all('name="avatar"; filename="riftscope-upload-' in body for body in sent)
        assert all('name="caption"\r\n\r\nme' in body for body in sent)
        assert [f.cwe for f in found] == ["CWE-434"]
        assert "a form its page's script sends" in found[0].description
        assert found[0].endpoint == "/api/avatar" and found[0].param == "avatar"


def test_what_a_script_sends_that_this_class_does_not_send_is_said() -> None:
    with serving() as target:
        for request, said in (
            (None, "the script sent nothing"),
            (_multipart_request(target, url="https://elsewhere.example/up"), "to another site"),
            (_multipart_request(target, method="DELETE"), "by DELETE"),
            (
                _multipart_request(target, headers={"content-type": "application/json"}),
                "as application/json",
            ),
        ):
            client = _client()
            attacks.state_of(client).browser = _Browser(request)
            assert _run(client, target.url + "/avatar") == []
            assert said in destructive.notes(client, UPLOAD), said
        # No browser in the run: said, and nothing is guessed at.
        client = _client()
        assert _run(client, target.url + "/avatar") == []
        assert "no browser in this run" in destructive.notes(client, UPLOAD)
        assert not [u for m, u in target.requests if m == "POST"]


def test_the_browser_reads_each_kind_of_form_once_and_no_more_than_the_plan_counts() -> None:
    with serving() as target:
        client = _client()
        browser = _Browser(_multipart_request(target))
        attacks.state_of(client).browser = browser
        # The same page under another address: its form is read once.
        _run(client, target.url + "/avatar")
        _run(client, target.url + "/avatar?from=menu")
        assert len(browser.asked) == 1
        # Three more forms whose script sends to the address already attacked:
        # read until the run has read as many as the plan counts, then said.
        _run(client, target.url + "/avatars")
        assert len(browser.asked) == attacks.MAX_UPLOAD_FORMS
        assert "the rest were left" in destructive.notes(client, UPLOAD)


def test_the_plan_counts_the_files_and_says_what_stays() -> None:
    assert attacks.UPLOAD_REQUESTS_PER_FORM == 5 * (1 + 3) + 2
    assert attacks.RUN_BOUND[UPLOAD] == 2 * attacks.UPLOAD_REQUESTS_PER_FORM
    said = attacks.EFFECTS[UPLOAD]
    assert "up to 7 small files per upload form" in said and "its page's script sends" in said


# ── the real browser, where one is installed ─────────────────────────────────


@pytest.fixture
def real_browser(monkeypatch):
    from app.config import get_settings
    from app.scanning import render

    if not render.available():
        pytest.skip("Node is not installed: the browser is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    started: list = []

    def start(target: Target, client):
        renderer = render.Renderer(client, target.url + "/", user_agent="RiftScope-test/1.0")
        try:
            renderer.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        started.append(renderer)
        return renderer

    yield start
    for renderer in started:
        renderer.close()


def test_the_browser_hands_back_the_upload_a_script_sends_and_sends_none_of_it(
    real_browser,
) -> None:
    with serving() as target:
        client = _client()
        attacks.state_of(client).browser = real_browser(target, client)
        found = _run(client, target.url + "/avatar")
        assert [f.cwe for f in found] == ["CWE-434"] and found[0].endpoint == "/api/avatar"
        sent = [body for path, body in target.bodies if path == "/api/avatar"]
        # Every upload the server saw was the engine's own: the file the
        # browser chose in the form went nowhere.
        assert len(sent) == 5
        assert all('filename="riftscope-upload-' in body for body in sent)
        assert not any('filename="riftscope-upload-' in b and ".txt" in b for b in sent)
        assert all('name="caption"' in body for body in sent)
