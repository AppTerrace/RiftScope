"""The register of what is deprecated (app/deprecations.yaml) is held to the
policy (docs/deprecation-policy.md), and a deprecated route says so in its
response without answering differently."""

import copy
import datetime as dt
import re
from pathlib import Path

import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import deprecations
from app.deprecations import RegisterError

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "docs" / "deprecation-policy.md"
CHANGELOG = ROOT / "CHANGELOG.md"


def _doc() -> dict:
    return yaml.safe_load(deprecations.FILE.read_text(encoding="utf-8"))


def _route(**changes) -> dict:
    row = {
        "id": "old-route",
        "kind": "route",
        "what": "The older list of things.",
        "replacement": "GET /api/things",
        "announced": dt.date(2027, 1, 10),
        "released": dt.date(2027, 2, 1),
        "not_removed_before": dt.date(2027, 8, 1),
        "still_works_in": "api/app/main.py",
        "method": "get",
        "path": "/api/old-things/{thing_id}",
    }
    row.update(changes)
    return row


def _register(*rows: dict) -> deprecations.Register:
    doc = _doc()
    doc["entries"] = list(rows)
    return deprecations.parse(doc)


def test_the_shipped_register_reads():
    register = deprecations.read()
    assert register.notice_days >= deprecations.MIN_NOTICE_DAYS
    assert register == deprecations.current()


def test_every_entry_points_at_code_that_exists_and_is_in_the_changelog():
    changelog = CHANGELOG.read_text(encoding="utf-8")
    section = changelog.split("### Deprecated", 1)
    assert len(section) == 2, "CHANGELOG.md has a Deprecated section"
    for entry in deprecations.read().entries:
        assert (ROOT / entry.still_works_in).is_file(), entry.id
        assert f"`{entry.id}`" in changelog, f"{entry.id} is named in the changelog"


def test_the_policy_names_the_register_and_its_period():
    text = POLICY.read_text(encoding="utf-8")
    assert "api/app/deprecations.yaml" in text
    assert f"at least {deprecations.read().notice_days} days" in text
    count = len(deprecations.read().entries)
    said = re.search(r"It has (\w+) entr(?:y|ies) on", text)
    words = {0: "no", 1: "one", 2: "two", 3: "three", 4: "four", 5: "five"}
    assert said and said.group(1) == words.get(count, str(count))


def test_the_policy_names_each_format_as_the_code_does():
    from app.offline import license as license_format
    from app.offline import licensekey, package, signing
    from app.reporting import export_schema

    text = POLICY.read_text(encoding="utf-8")
    for name in (
        package.BUNDLE_FORMAT,
        package.PACKAGE_FORMAT,
        package.API_VERSION,
        license_format.FORMAT_V2,
        signing.SIGNATURE_FORMAT,
        signing.SIGNATURE_FORMAT_V2,
        licensekey.REQUEST_FORMAT,
    ):
        assert f"`{name}`" in text, name
    for version in set(export_schema.CURRENT.values()):
        assert f"`meta.schema_version` {version}" in text
    # The envelope's row names every scheme a signature may say it is of.
    from app.offline import schemes

    envelope = next(line for line in text.splitlines() if line.startswith("| Signature envelope"))
    for scheme in schemes.known():
        assert f"`{scheme}`" in envelope, scheme


def test_the_older_ai_mode_name_still_works_while_the_register_lists_it():
    from app.ai.providers.base import OLDER_MODE_NAMES, AiMode

    listed = [e for e in deprecations.read().entries if e.id == "ai-mode-older-name"]
    assert listed, "remove this test with the entry, in the release that removes the name"
    for name in OLDER_MODE_NAMES:
        assert AiMode(name) is AiMode.HOSTED


@pytest.mark.parametrize(
    ("change", "says"),
    [
        ({"not_removed_before": dt.date(2027, 7, 30)}, "180 days or more"),
        ({"not_removed_before": None}, "180 days or more"),
        ({"released": None}, "before the release is out"),
        ({"released": dt.date(2027, 1, 9)}, "not before it was announced"),
        ({"kind": "habit"}, "one of"),
        ({"path": "api/old"}, "a path"),
        ({"what": " "}, "a sentence"),
        ({"announced": "soon"}, "a day"),
    ],
)
def test_an_entry_that_breaks_the_policy_is_refused(change, says):
    with pytest.raises(RegisterError, match=says):
        _register(_route(**change))


def test_an_entry_has_exactly_its_keys_and_an_id_is_used_once():
    extra = _route()
    extra["note"] = "x"
    with pytest.raises(RegisterError, match="exactly the keys"):
        _register(extra)
    missing = _route()
    del missing["replacement"]
    with pytest.raises(RegisterError, match="exactly the keys"):
        _register(missing)
    with pytest.raises(RegisterError, match="used twice"):
        _register(_route(), _route())
    doc = copy.deepcopy(_doc())
    doc["notice_days"] = 30
    with pytest.raises(RegisterError, match="notice_days"):
        deprecations.parse(doc)


def test_an_unreleased_entry_has_no_day_of_removal_and_no_sunset():
    register = _register(_route(released=None, not_removed_before=None))
    got = deprecations.headers_for("GET", "/api/old-things/{thing_id}", register)
    assert set(got) == {"Deprecation", "Link"}


def test_the_header_fields_are_written_as_the_two_rfcs_say():
    register = _register(_route())
    got = deprecations.headers_for("get", "/api/old-things/{thing_id}", register)
    # RFC 9745, 2.1: a Structured Field Date, "@" and the seconds since 1970.
    assert got["Deprecation"] == "@1799539200"
    assert dt.datetime.fromtimestamp(1799539200, dt.UTC).date() == dt.date(2027, 1, 10)
    # RFC 8594, 3: Sunset = HTTP-date.
    assert got["Sunset"] == "Sun, 01 Aug 2027 00:00:00 GMT"
    assert got["Link"] == '<docs/deprecation-policy.md>; rel="deprecation"'
    assert deprecations.headers_for("POST", "/api/old-things/{thing_id}", register) == {}
    assert deprecations.headers_for("GET", "/api/things", register) == {}
    assert deprecations.headers_for("GET", None, register) == {}


def test_a_deprecated_route_answers_as_before_and_says_it_is_deprecated(monkeypatch):
    """The header fields are added where the application adds its others, by
    the route's template and not by the address asked for."""
    from app.main import create_app

    app: FastAPI = create_app()

    @app.get("/api/old-things/{thing_id}")
    def old(thing_id: str) -> dict[str, str]:
        return {"id": thing_id}

    @app.get("/api/things/{thing_id}")
    def new(thing_id: str) -> dict[str, str]:
        return {"id": thing_id}

    register = _register(_route())
    monkeypatch.setattr(deprecations, "current", lambda: register)
    client = TestClient(app)

    old_answer = client.get("/api/old-things/7")
    assert old_answer.status_code == 200
    assert old_answer.json() == {"id": "7"}
    assert old_answer.headers["Deprecation"] == "@1799539200"
    assert old_answer.headers["Sunset"] == "Sun, 01 Aug 2027 00:00:00 GMT"
    assert 'rel="deprecation"' in old_answer.headers["Link"]

    new_answer = client.get("/api/things/7")
    assert new_answer.status_code == 200
    assert "Deprecation" not in new_answer.headers
    assert "Sunset" not in new_answer.headers


def test_no_route_of_the_product_is_deprecated_without_its_route_existing():
    from app.main import create_app

    paths = {
        (method, route.path)
        for route in create_app().routes
        for method in getattr(route, "methods", None) or ()
    }
    for entry in deprecations.read().entries:
        if entry.kind == "route":
            assert (entry.method, entry.path) in paths, entry.id
