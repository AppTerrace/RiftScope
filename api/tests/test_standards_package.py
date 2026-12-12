"""Standards delivered as data (app/offline/standards_package.py): a signed
``taxonomy`` package in the layout ``riftscope-standards/1`` is held to its
index, read by the application's own readers before it is put in use, and
then maps findings, with no change to code.

Every standard in these packages is made up, or a copy of one that ships."""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path

import pytest

from app import standards_registry as registry
from app import top10
from app.config import get_settings
from app.offline import defs, packages, standards_package
from app.rbac import Role
from tests import defpack
from tests.test_definitions import _import, _license, _results
from tests.test_standards_registry import _edition_2029

FORMAT = "riftscope-standards/1"


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    """Installed packages go in a directory of the test's own, and no test
    leaves a delivered standard behind."""
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()
    standards_package.forget()
    yield tmp_path
    standards_package.forget()


@pytest.fixture
def admin(client, make_user, login):
    login(make_user(Role.ADMIN))
    _license(client)
    return client


def _made_up_edition(tmp_path: Path) -> bytes:
    _edition_2029(tmp_path)
    return (tmp_path / "owasp_top10_2029.json").read_bytes()


def _entry(name: str, body: bytes) -> dict:
    doc = json.loads(body)
    entry = {
        "file": f"standards/{name}",
        "id": doc["id"],
        "version": doc["version"],
        "kind": doc["kind"],
        "title": doc["standard"],
        "sha256": hashlib.sha256(body).hexdigest(),
        "size": len(body),
        "source": doc["source"],
        "retrieved": doc["retrieved"],
    }
    if doc.get("published"):
        entry["published"] = doc["published"]
    return entry


def _index(files: dict[str, bytes], **change) -> bytes:
    entries = sorted((_entry(n, b) for n, b in files.items()), key=lambda e: e["file"])
    return json.dumps({"format": FORMAT, "standards": entries, **change}).encode()


def _taxonomy(
    files: dict[str, bytes],
    *,
    sequence: int = 1,
    index: bytes | None = None,
    extra: dict[str, bytes | str] | None = None,
    schema: list[str] | None = None,
) -> bytes:
    content: dict[str, bytes | str] = {f"standards/{n}": b for n, b in files.items()}
    if index is not None or files:
        content["standards.json"] = index if index is not None else _index(files)
    content.update(extra or {})
    return defpack.package(
        "taxonomy", content, sequence=sequence, schema=[FORMAT] if schema is None else schema
    )


def _one(r) -> dict:
    return _results(r)["taxonomy"]


# ── a new version arrives as data ────────────────────────────────────────────


def test_an_edition_delivered_in_a_signed_package_files_findings(admin, db, tmp_path) -> None:
    before = top10.derived("CWE-89", "A03:2021")
    body = _made_up_edition(tmp_path)
    got = _one(_import(admin, _taxonomy({"owasp_top10_2029.json": body})))
    assert (got["outcome"], got["title"]) == ("installed", "Standards"), (
        got["code"],
        got["message"],
    )
    assert got["message"] == "1 of 1 standard file(s) are read from this release"

    # Read from the installed release, and known by its digest.
    read = registry.get("owasp_top10", "2029")
    assert read.sha256 == hashlib.sha256(body).hexdigest()
    assert str(read.path).startswith(packages.release_dir("taxonomy", 1))
    # The same assertions the registry's own test makes of a made-up edition.
    assert top10.editions() == ("2021", "2025", "2029")
    filed = top10.derived("CWE-89", "A03:2021")
    assert filed["2029"] == ("A02:2029", top10.BY_CWE, "CWE-89")
    assert {k: v for k, v in filed.items() if k != "2029"} == before
    assert top10.derived("CWE-1426", "") == {"2029": ("A03:2029", top10.BY_CWE, "CWE-1426")}
    assert top10.label("A03:2029") == "A03:2029 Unverified Model Output"

    # The page of installed standards lists it, with the digest.
    listed = {
        (s["id"], s["version"]): s for s in admin.get("/api/system/standards").json()["standards"]
    }
    assert listed[("owasp_top10", "2029")]["sha256"] == read.sha256
    assert "2029" in admin.get("/api/system/standards").json()["top10"]["editions"]
    installed = admin.get("/api/system/definitions").json()
    assert [(p["package"], p["title"], p["active"]) for p in installed] == [
        ("taxonomy", "Standards", True)
    ]


def test_a_version_that_ships_is_left_out_and_the_shipped_file_stays(admin, tmp_path) -> None:
    shipped = registry.get("owasp_top10", "2025")
    same = shipped.path.read_bytes()
    # The same version, said by a file that differs (one more line break).
    changed = registry.get("cwe", registry.versions("cwe")[-1])
    other = changed.path.read_bytes() + b"\n"
    got = _one(
        _import(
            admin,
            _taxonomy(
                {
                    "owasp_top10_2025.json": same,
                    "cwe_other.json": other,
                    "owasp_top10_2029.json": _made_up_edition(tmp_path),
                }
            ),
        )
    )
    assert got["outcome"] == "installed"
    assert got["message"] == (
        "1 of 3 standard file(s) are read from this release; the others are versions this "
        "RiftScope ships, and the shipped files stay in use"
    )
    # The loader did not stop, and what ships is what is read.
    assert registry.get("owasp_top10", "2025").path == shipped.path
    assert registry.get("cwe", changed.version).sha256 == changed.sha256
    assert [p.name for p in registry.delivered()] == ["owasp_top10_2029.json"]


def test_a_newer_release_is_the_whole_set_and_a_withdrawn_one_falls_back(
    admin, db, tmp_path
) -> None:
    edition = _made_up_edition(tmp_path)
    made_up = json.dumps(
        {
            "id": "made_up",
            "version": "1",
            "kind": "catalogue",
            "standard": "A made-up list",
            "source": "https://example.test/list",
            "retrieved": "2026-12-11",
            "published": "2026-12-01",
        }
    ).encode()
    assert _one(_import(admin, _taxonomy({"owasp_top10_2029.json": edition})))["outcome"] == (
        "installed"
    )
    # Release 2 no longer holds the edition: it is gone with release 1.
    assert _one(_import(admin, _taxonomy({"made_up.json": made_up}, sequence=2)))["outcome"] == (
        "installed"
    )
    assert top10.editions() == ("2021", "2025")
    assert registry.get("made_up", "1").document["published"] == "2026-12-01"
    # The vendor withdraws release 2: release 1 is in use again.
    other = defpack.package("probe-lists", {"d.yaml": defpack.probe_list("dir", "/vendor/")})
    r = _import(admin, other, revocations=[{"package": "taxonomy", "sequence": 2, "reason": "x"}])
    assert r.json()["withdrawn"][0]["now"] == "2026.11.01.1"
    assert top10.editions() == ("2021", "2025", "2029")
    assert registry.find("made_up", "1") is None
    # And with release 1 withdrawn too, only what ships is read.
    revoked = [{"package": "taxonomy", "sequence": n, "reason": "x"} for n in (1, 2)]
    _import(admin, other, revocations=revoked)
    assert top10.editions() == ("2021", "2025") and registry.delivered() == ()


def test_a_release_with_no_standards_installs_nothing_from_this_layout(admin) -> None:
    yaml = "apiVersion: defs.riftscope/v1\nkind: Taxonomy\nmetadata: {name: t}\nspec: {}\n"
    got = _one(_import(admin, _taxonomy({}, extra={"t.yaml": yaml}, schema=["defs.riftscope/v1"])))
    assert (got["outcome"], got["message"], got["unused"]) == ("installed", "", ["taxonomy"])
    assert registry.delivered() == ()


# ── what refuses a package ───────────────────────────────────────────────────


def _good(tmp_path: Path) -> dict[str, bytes]:
    return {"owasp_top10_2029.json": _made_up_edition(tmp_path)}


def _refused(admin, package: bytes, code: str, said: str) -> None:
    got = _one(_import(admin, package))
    assert (got["outcome"], got["code"]) == ("refused", code), got
    assert said in got["message"], got["message"]
    # Nothing of it is read, and nothing was installed.
    assert top10.editions() == ("2021", "2025") and registry.delivered() == ()
    assert admin.get("/api/system/definitions").json() == []


def test_files_without_an_index_and_an_index_without_its_files(admin, tmp_path) -> None:
    files = _good(tmp_path)
    no_index = defpack.package(
        "taxonomy", {"standards/owasp_top10_2029.json": files["owasp_top10_2029.json"]}
    )
    _refused(admin, no_index, "validation", "and no standards.json")
    _refused(
        admin,
        _taxonomy({}, index=_index(files)),
        "validation",
        "is listed in standards.json and not in the package",
    )


def test_a_file_the_index_does_not_list(admin, tmp_path) -> None:
    files = _good(tmp_path)
    package = _taxonomy(files, extra={"standards/more.json": b"{}"})
    _refused(admin, package, "validation", "standards/more.json is not listed")
    nested = _taxonomy(files, extra={"standards/deeper/more.json": b"{}"})
    _refused(admin, nested, "validation", "standards/deeper/more.json is not listed")


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"sha256": "0" * 64}, "is not the file standards.json lists"),
        ({"size": 3}, "is not the file standards.json lists"),
        ({"version": "2030"}, "does not say what standards.json says of it"),
        ({"title": "Another title"}, "does not say what standards.json says of it"),
        ({"published": "2029-01-01"}, "does not say what standards.json says of it"),
        ({"kind": "poem"}, "does not describe a standard file"),
        ({"id": "Top Ten"}, "does not describe a standard file"),
        ({"retrieved": "last week"}, "does not describe a standard file"),
        ({"size": True}, "size is not a file's size"),
        ({"size": 32 * 1024 * 1024 + 1}, "size is not a file's size"),
        ({"file": "standards/../x.json"}, "file is not standards/<name>.json"),
        ({"file": "owasp_top10_2029.json"}, "file is not standards/<name>.json"),
        ({"source": ""}, "source is not text"),
        ({"note": "one more field"}, "has unknown field(s): note"),
    ],
)
def test_an_index_that_does_not_hold(admin, tmp_path, change, said) -> None:
    files = _good(tmp_path)
    entry = {**_entry("owasp_top10_2029.json", files["owasp_top10_2029.json"]), **change}
    index = json.dumps({"format": FORMAT, "standards": [entry]}).encode()
    _refused(admin, _taxonomy(files, index=index), "validation", said)


@pytest.mark.parametrize(
    ("index", "code", "said"),
    [
        (b"{", "validation", "is not JSON"),
        (b"[]", "validation", "is not a JSON object"),
        (b'{"format": "riftscope-standards/2", "standards": []}', "schema", "cannot read it"),
        (b'{"format": "riftscope-standards/1", "standards": []}', "validation", "lists 1 to 500"),
        (b'{"format": "riftscope-standards/1", "standards": [3]}', "validation", "not an object"),
        (
            b'{"format": "riftscope-standards/1", "standards": [], "pad": "'
            + b"x" * (1024 * 1024)
            + b'"}',
            "validation",
            "is larger than 1024 KB",
        ),
    ],
)
def test_an_index_that_cannot_be_read(admin, tmp_path, index, code, said) -> None:
    _refused(admin, _taxonomy(_good(tmp_path), index=index), code, said)


def test_an_index_that_says_a_thing_twice(admin, tmp_path) -> None:
    files = _good(tmp_path)
    entry = _entry("owasp_top10_2029.json", files["owasp_top10_2029.json"])
    for second in (entry, {**entry, "file": "standards/again.json"}):
        index = json.dumps({"format": FORMAT, "standards": [entry, second]}).encode()
        _refused(admin, _taxonomy(files, index=index), "validation", "repeats a file")


def test_a_file_that_is_not_a_standard_file(admin) -> None:
    body = json.dumps({"id": "made_up", "version": "1"}).encode()
    entry = {
        "file": "standards/made_up.json",
        "id": "made_up",
        "version": "1",
        "kind": "catalogue",
        "title": "A made-up list",
        "sha256": hashlib.sha256(body).hexdigest(),
        "size": len(body),
        "source": "https://example.test/list",
        "retrieved": "2026-12-11",
    }
    index = json.dumps({"format": FORMAT, "standards": [entry]}).encode()
    package = _taxonomy({"made_up.json": body}, index=index)
    _refused(admin, package, "validation", "is not a standard file: made_up.json: does not say")


def test_content_a_reader_cannot_use_refuses_the_package(admin, tmp_path) -> None:
    """Its header is in order, and so is the index; the reader of weakness
    lists finds no weaknesses where it looks for them."""
    document = json.loads(_made_up_edition(tmp_path))
    document["categories"] = {
        code: {"name": c["name"]} for code, c in document["categories"].items()
    }
    body = json.dumps(document).encode()
    _refused(
        admin,
        _taxonomy({"owasp_top10_2029.json": body}),
        "validation",
        "A standard file cannot be used: KeyError",
    )


def test_only_the_taxonomy_package_may_say_this_layout(admin, tmp_path) -> None:
    rules = defpack.package(
        "web-rules",
        {"h.yaml": defpack.header_rules({"header": "x-vendor-new"})},
        schema=["defs.riftscope/v1", FORMAT],
    )
    got = _results(_import(admin, rules))["web-rules"]
    assert (got["outcome"], got["code"]) == ("refused", "schema")
    newer = _taxonomy(_good(tmp_path), schema=[FORMAT, "riftscope-standards/2"])
    _refused(admin, newer, "schema", "riftscope-standards/2; upgrade RiftScope first")


# ── the release in use, in every process ─────────────────────────────────────


def test_a_process_that_did_not_import_follows_within_the_interval(
    admin, db, tmp_path, monkeypatch
) -> None:
    assert _one(_import(admin, _taxonomy(_good(tmp_path))))["outcome"] == "installed"
    # Another process: it has read nothing yet.
    standards_package.forget()
    assert top10.editions() == ("2021", "2025")
    standards_package.keep_in_step(db)
    assert top10.editions() == ("2021", "2025", "2029")
    # Asked again at once, the database is not.
    asked: list[int] = []
    monkeypatch.setattr(standards_package, "sync", lambda _db: asked.append(1))
    standards_package.keep_in_step(db)
    assert asked == []
    monkeypatch.setattr(standards_package, "_asked_at", 0.0)
    standards_package.keep_in_step(db)
    assert asked == [1]


def test_a_lookup_that_fails_costs_the_request_nothing(db, monkeypatch) -> None:
    def broken(_db):
        raise RuntimeError("no such table")

    monkeypatch.setattr(standards_package, "sync", broken)
    standards_package.keep_in_step(db)


def test_a_release_damaged_on_disk_is_not_half_read(admin, db, tmp_path, caplog) -> None:
    files = {**_good(tmp_path)}
    files["made_up.json"] = json.dumps(
        {
            "id": "made_up",
            "version": "1",
            "kind": "catalogue",
            "standard": "A made-up list",
            "source": "https://example.test/list",
            "retrieved": "2026-12-11",
        }
    ).encode()
    assert _one(_import(admin, _taxonomy(files)))["outcome"] == "installed"
    assert registry.find("made_up", "1") is not None
    path = os.path.join(packages.release_dir("taxonomy", 1), "standards", "made_up.json")
    with open(path, "ab") as fh:
        fh.write(b" ")
    standards_package.forget()
    standards_package.log.disabled = False
    with caplog.at_level(logging.ERROR, logger="riftscope.standards"):
        standards_package.sync(db)
    assert "are not read" in caplog.text
    # Neither file of the release: what ships is read, not half a release.
    assert registry.delivered() == () and top10.editions() == ("2021", "2025")


# ── the registry's side ──────────────────────────────────────────────────────


def test_a_delivered_file_never_stops_the_loader(tmp_path) -> None:
    _edition_2029(tmp_path)
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    again = tmp_path / "owasp_top10_2025.json"
    again.write_bytes(registry.get("owasp_top10", "2025").path.read_bytes() + b"\n")
    shipped = registry.get("owasp_top10", "2025")
    try:
        assert registry.deliver(sorted(tmp_path.glob("*.json")) + [tmp_path / "gone.json"])
        assert top10.editions() == ("2021", "2025", "2029")
        assert registry.get("owasp_top10", "2025") == shipped
        assert registry.get("owasp_top10", "2025").sha256 == shipped.sha256
        # The same list again changes nothing.
        assert not registry.deliver(sorted(tmp_path.glob("*.json")) + [tmp_path / "gone.json"])
    finally:
        registry.deliver(())
    assert top10.editions() == ("2021", "2025")


def test_what_ships_is_known_without_reading_what_was_delivered(tmp_path) -> None:
    _edition_2029(tmp_path)
    try:
        registry.deliver([tmp_path / "owasp_top10_2029.json"])
        assert ("owasp_top10", "2029") not in registry.built_in()
        assert ("owasp_top10", "2025") in registry.built_in()
        assert len(registry.built_in()) == len(list(registry.BUILT_IN.glob("*.json")))
    finally:
        registry.deliver(())


def test_the_readers_read_what_ships() -> None:
    """The trial a package's files are put through passes on the shipped
    files alone: a refusal is the package's doing."""
    assert standards_package.main([]) == 0
    registry.warm()


def test_the_check_reads_a_directory_as_the_importer_does(tmp_path) -> None:
    content = tmp_path / "content"
    (content / "standards").mkdir(parents=True)
    assert standards_package.check(str(content)) == []
    body = _made_up_edition(tmp_path)
    (content / "standards" / "owasp_top10_2029.json").write_bytes(body)
    with pytest.raises(defs.DefinitionError, match="and no standards.json"):
        standards_package.check(str(content))
    (content / "standards.json").write_bytes(_index({"owasp_top10_2029.json": body}))
    (entry,) = standards_package.check(str(content))
    assert (entry.key, entry.name) == (("owasp_top10", "2029"), "owasp_top10_2029.json")
    assert standards_package.new_here([entry]) == [entry]
