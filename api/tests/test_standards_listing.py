"""The installation says which standards files it reads (GET /api/system/standards).

An assessor holds a report to the files it was made with: the report's list
of standards prints each file's name and digest, and this is where the
installation shows the same. It is also where the project settings read
which editions of the Top 10 can be chosen, so that an edition added as a
file is offered without a change to the web application.
"""

from __future__ import annotations

import hashlib

from app import standards_registry as registry
from app import top10
from app.rbac import Role
from tests.test_standards_registry import _edition_2029


def test_every_installed_file_is_listed_with_its_version_and_digest(
    client, make_user, login
) -> None:
    assert client.get("/api/system/standards").status_code == 401
    # Names and versions only: anyone who is signed in may read them.
    c = login(make_user(Role.CLIENT_VIEWER))
    r = c.get("/api/system/standards")
    assert r.status_code == 200, r.text
    said = r.json()
    listed = {(s["id"], s["version"]): s for s in said["standards"]}
    installed = {(s.id, s.version): s for s in registry.everything()}
    assert set(listed) == set(installed) and len(said["standards"]) == len(installed)
    for key, read in installed.items():
        entry = listed[key]
        assert entry["file"] == f"app/standards/{read.path.name}"
        assert entry["sha256"] == hashlib.sha256(read.path.read_bytes()).hexdigest()
        assert entry["title"] == read.title and entry["retrieved"] == read.retrieved
        assert entry["kind"] == read.kind and entry["source"] == read.source
        assert entry["ours"] is (read.kind == registry.CROSSWALK)
    # What the baseline names is there, by version.
    for key in (
        ("owasp_top10", "2021"),
        ("owasp_top10", "2025"),
        ("owasp_api_top10", "2023"),
        ("cwe", "5.0"),
        ("mitre_attack", "20.1"),
        ("nist_csf", "2.0"),
        ("pci_dss", "4.0.1"),
        ("iso_27001", "2022"),
    ):
        assert key in listed, key
    assert listed[("riftscope_weakness_classes", "2")]["ours"] is True
    assert said["top10"] == {
        "editions": ["2021", "2025"],
        "new_projects_count_by": "2025",
        "a_project_that_chose_nothing": "2021",
    }
    # In the order a person reads: by name.
    titles = [s["title"].lower() for s in said["standards"]]
    assert titles == sorted(titles)


def test_an_edition_added_as_a_file_is_listed_and_offered(
    client, make_user, login, tmp_path
) -> None:
    c = login(make_user(Role.TESTER))
    _edition_2029(tmp_path)
    with registry.also_read(tmp_path):
        said = c.get("/api/system/standards").json()
        assert said["top10"]["editions"] == ["2021", "2025", "2029"]
        [added] = [s for s in said["standards"] if s["version"] == "2029"]
        assert added["title"] == "A Top 10 of 2029, made up for a test"
        assert added["file"] == "owasp_top10_2029.json" and len(added["sha256"]) == 64
    assert c.get("/api/system/standards").json()["top10"]["editions"] == list(top10.editions())
