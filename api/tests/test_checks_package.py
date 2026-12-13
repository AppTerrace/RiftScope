"""Checks delivered as data (app/offline/checks_package.py,
app/scanning/delivered_checks.py; docs/plugin-contract.md): a signed release
of the Nuclei templates carries check entries for its own templates, they are
held to the shipped registry's rules before the release is put in use, a
result of a described template is filed under its delivered check, and the
entries are in use only with their release.

The package is the sample under tests/fixtures/check_package: made up for
these tests. No template is run against anything: a program in Nuclei's
place (tests/test_review_engines.py) prints what Nuclei would."""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

import pytest
import yaml
from sqlalchemy import func, select

from app import mappings, methodology, standards_registry, top10
from app.config import get_settings
from app.enums import ScanEngine
from app.enums import TestClass as _TC  # not a test, whatever its name
from app.models import Finding
from app.offline import checks_package, defs, packages
from app.rbac import Role
from app.scanning import check_registry, delivered_checks, nuclei, runner
from app.scanning.engines import NucleiEngine
from app.scanning.normalize import normalize
from tests import defpack
from tests.test_definitions import _import, _license, _results
from tests.test_review_engines import _ctx, stand_in  # noqa: F401  (a fixture)

SAMPLE = Path(__file__).parent / "fixtures" / "check_package"
ADMIN = "nuclei.pkg.sample_admin_console"
DEFAULT = "nuclei.pkg.sample_default_page"
RELEASE_1 = "nuclei-templates@2026.11.01.1"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    """Installed packages go in a directory of the test's own, and no test
    leaves a delivered check behind."""
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()
    checks_package.forget()
    yield tmp_path
    checks_package.forget()


@pytest.fixture
def admin(client, make_user, login):
    login(make_user(Role.ADMIN))
    _license(client)
    return client


def _sample_checks() -> dict:
    return yaml.safe_load((SAMPLE / "checks.yaml").read_bytes())


def _sample_templates() -> dict[str, bytes]:
    root = SAMPLE / "templates"
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*.yaml"))}


def _plain(value):
    """``value`` with no object in it twice: written out, such a list would
    be an anchor and an alias, which the reader refuses."""
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _release(
    checks: dict | bytes | None = None,
    *,
    templates: dict[str, bytes] | None = None,
    sequence: int = 1,
    **kw,
) -> bytes:
    """A signed release of the Nuclei templates, as the Update Server would
    build one: the archive and, beside it, checks.yaml."""
    files: dict[str, bytes | str] = {
        "templates.tar.gz": defpack.targz(
            sorted((templates if templates is not None else _sample_templates()).items())
        )
    }
    if checks is None:
        files["checks.yaml"] = (SAMPLE / "checks.yaml").read_bytes()
    elif checks:
        files["checks.yaml"] = (
            checks if isinstance(checks, bytes) else yaml.safe_dump(_plain(checks))
        )
    return defpack.package("nuclei-templates", files, sequence=sequence, **kw)


def _one(r) -> dict:
    return _results(r)["nuclei-templates"]


def _printed(*templates: str) -> str:
    """What the program in Nuclei's place prints: one result for each
    template, read from the copy it was handed, as Nuclei 3 writes a result
    (the template's own ``info`` with its classification)."""
    return f"""
        import re
        wanted = {list(templates)!r}
        for text in templates.values():
            found = re.search(r"^id: (\\S+)", text, re.M).group(1)
            if found not in wanted:
                continue
            info = {{"name": re.search(r"name: (.+)", text).group(1), "severity": "medium"}}
            cwe = re.search(r"cwe-id: (\\S+)", text)
            vector = re.search(r"cvss-metrics: (\\S+)", text)
            info["classification"] = {{
                "cwe-id": [cwe.group(1).lower()] if cwe else None,
                "cvss-metrics": vector.group(1) if vector else "",
            }}
            result(**{{"template-id": found, "info": info, "type": "http",
                      "matched-at": "http://127.0.0.1:9/" + found, "matcher-status": True}})
        stats(requests=3, templates=len(templates), errors=0)
    """


def _run(db, monkeypatch) -> list:
    """The engine loop of a scan, with the real adapter, on the templates a
    scan would resolve now."""
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, NucleiEngine())
    raw, report = runner._run_engines(
        [_TC.NUCLEI],
        "http://127.0.0.1:9",
        _ctx(),
        nuclei_templates_dir=nuclei.resolve_templates_dir(db),
        halt_check=lambda: False,
    )
    assert report["nuclei"]["available"] and not report["nuclei"].get("failed"), report
    return raw


def _stored(db, target, raws) -> dict[str, Finding]:
    _new, _reopened, hit = runner.upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[normalize(r, str(target.id)) for r in raws],
    )
    db.flush()
    return {f.param: f for f in hit}


# ── a check arrives as data, and a finding names it ──────────────────────────


def test_a_finding_of_a_delivered_template_names_the_delivered_check(
    admin,
    db,
    make_target,
    stand_in,  # noqa: F811  (the fixture imported above)
    monkeypatch,
) -> None:
    got = _one(_import(admin, _release()))
    assert got["outcome"] == "installed", (got["code"], got["message"])
    assert got["message"] == "2 check(s) of this release describe 2 of its templates"
    held = delivered_checks.in_use()
    assert held is not None and sorted(held.delivered.checks) == [ADMIN, DEFAULT]
    assert held.templates_dir == os.path.realpath(
        os.path.join(packages.release_dir("nuclei-templates", 1), "templates")
    )

    stand_in.install(_printed("sample-admin-console", "sample-default-page", "sample-untied"))
    raw = {f.param: f for f in _run(db, monkeypatch)}
    assert sorted(raw) == ["sample-admin-console", "sample-default-page", "sample-untied"]
    # The two described templates name their delivered checks; the third
    # stays under the shipped check the engine names.
    assert raw["sample-admin-console"].check == ADMIN
    assert raw["sample-default-page"].check == DEFAULT
    assert raw["sample-untied"].check == "nuclei.template"
    assert raw["sample-untied"].filed_under is None

    stored = _stored(db, make_target(), raw.values())
    console = stored["sample-admin-console"]
    assert (console.check_id, console.check_version, console.definitions_version) == (
        ADMIN,
        "1",
        RELEASE_1,
    )
    # What the entry fixes is what is filed: the weakness the template names
    # too, and the vector the template leaves out.
    assert (console.cwe, console.cvss_vector) == ("CWE-306", VECTOR)
    assert console.cvss_score == 5.3
    # …and the entry's references come first: the test case's page and CWE's.
    assert console.reference_links[0].endswith(
        "05-Enumerate_Infrastructure_and_Application_Admin_Interfaces"
    )
    assert "https://cwe.mitre.org/data/definitions/306.html" in console.reference_links
    # The lists a finding is filed under follow from that weakness, by the
    # tables every finding is filed with.
    rows = {(m.standard, m.version): m.item for m in mappings.of(db, [console.id])[console.id]}
    for key, (item, _how, _basis) in top10.derived("CWE-306", "").items():
        assert rows[mappings.lists()[key]] == item
    # The check a finding names is read back with its test case and what
    # follows from its weakness in the other lists.
    said = checks_package.describe(
        db, console.check_id, console.check_version, console.definitions_version
    )
    assert said is not None and (said.origin, said.in_use, said.note) == ("delivered", True, "")
    assert said.check.title == "An administration console answers without a sign-in"
    assert said.check.wstg == ("WSTG-CONF-05",)
    follows = check_registry.standards_of(said.check)
    assert follows["wstg"] == ("WSTG-CONF-05",)
    assert follows["owasp_top10_2025"] == ("A07:2025",)

    # A check that leaves weakness and vector to the template files the
    # template's own.
    page = stored["sample-default-page"]
    assert (page.check_id, page.check_version, page.definitions_version) == (
        DEFAULT,
        "3",
        RELEASE_1,
    )
    assert page.cwe == "CWE-1188"
    assert page.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    # The third is filed as before, under the shipped registry's version.
    untied = stored["sample-untied"]
    assert (untied.check_id, untied.definitions_version) == (
        "nuclei.template",
        check_registry.definitions_version(),
    )

    # The API shows a finding's check as it shows a shipped one's.
    db.commit()
    shown = admin.get(f"/api/findings/{console.id}").json()
    assert (shown["check_id"], shown["check_version"], shown["definitions_version"]) == (
        ADMIN,
        "1",
        RELEASE_1,
    )


def test_the_shipped_registry_is_not_changed_by_what_was_delivered(admin, db) -> None:
    assert _one(_import(admin, _release()))["outcome"] == "installed"
    # The shipped registry, and what docs/checks.md is written from, hold the
    # shipped checks only.
    assert check_registry.get(ADMIN) is None
    assert check_registry.stamp(ADMIN) == ("", "", "")
    assert ADMIN not in {c.id for c in check_registry.everything()}
    assert "nuclei.pkg." not in check_registry.written_out()
    # No check that ships is in the namespace of delivered ones, so neither
    # can take the other's id, now or after an upgrade.
    assert not [c.id for c in check_registry.everything() if delivered_checks.is_delivered_id(c.id)]
    assert delivered_checks.is_delivered_id(ADMIN)
    assert delivered_checks.get(ADMIN) is not None


# ── what is refused, and that it refuses the whole package ───────────────────


def _nothing_installed(db) -> None:
    assert packages.active_one(db, "nuclei-templates") is None
    assert nuclei.resolve_templates_dir(db) is None
    assert delivered_checks.in_use() is None


def test_an_entry_with_the_id_of_a_shipped_check_is_refused(admin, db) -> None:
    doc = _sample_checks()
    shipped = check_registry.get("nuclei.template")
    assert shipped is not None
    # The shipped check's own id, said again with other references.
    doc["spec"]["checks"][0] |= {"id": shipped.id, "title": "Ours now", "wstg": ["WSTG-CONF-02"]}
    doc["spec"]["templates"][0]["check"] = shipped.id
    got = _one(_import(admin, _release(doc)))
    assert (got["outcome"], got["code"]) == ("refused", "validation")
    assert got["message"] == (
        "checks.yaml: check nuclei.template: is a check this RiftScope ships; a package "
        "cannot replace or change it"
    )
    # Refused whole: its templates are not installed either, and the shipped
    # check is what it was.
    _nothing_installed(db)
    assert check_registry.get("nuclei.template") == shipped


def test_an_entry_that_does_not_validate_refuses_the_whole_package(admin, db) -> None:
    assert _one(_import(admin, _release()))["outcome"] == "installed"
    doc = _sample_checks()
    doc["spec"]["checks"][1]["severity"] = "high"  # a field the registry does not have
    got = _one(_import(admin, _release(doc, sequence=2)))
    assert (got["outcome"], got["code"]) == ("refused", "validation")
    assert "check nuclei.pkg.sample_default_page: unknown field(s): severity" in got["message"]
    # Release 1 stays in use, with its entries and its templates.
    row = packages.active_one(db, "nuclei-templates")
    assert row is not None and row.sequence == 1
    held = delivered_checks.in_use()
    assert held is not None and held.delivered.release == "2026.11.01.1"
    assert not os.path.exists(packages.release_dir("nuclei-templates", 2))


def _changed(change) -> bytes:
    doc = _sample_checks()
    change(doc)
    return yaml.safe_dump(_plain(doc)).encode()


def _check(n: int, **fields):
    def change(doc: dict) -> None:
        row = doc["spec"]["checks"][n]
        row.update(fields)
        for key in [k for k, v in row.items() if v is None]:
            del row[key]

    return change


def _spec(**fields):
    def change(doc: dict) -> None:
        doc["spec"].update(fields)

    return change


def _many(doc: dict) -> None:
    row = doc["spec"]["checks"][1]
    doc["spec"]["checks"] = [{**row, "id": f"nuclei.pkg.n{i}"} for i in range(501)]
    doc["spec"]["templates"] = [{"id": f"t{i}", "check": f"nuclei.pkg.n{i}"} for i in range(501)]


TIES = [
    {"id": "sample-admin-console", "check": ADMIN},
    {"id": "sample-default-page", "check": DEFAULT},
]


@pytest.mark.parametrize(
    ("change", "code", "said"),
    [
        # The rules of the shipped registry's own reader.
        (_check(0, version="1"), "validation", "its version is a whole number"),
        (_check(0, cwe=["CWE-0"]), "validation", "cwe: not taken"),
        (_check(0, references=["http://example.test/"]), "validation", "https address"),
        (_check(1, cwe_from=None), "validation", "name its CWE"),
        (_check(1, id=ADMIN), "validation", "twice"),
        (_spec(checks=[]), "validation", "spec.checks is a list"),
        # Only what the engine runs from data, under an id of its own kind.
        (
            _check(0, test_class="security_headers"),
            "validation",
            "delivers checks of the stage 'nuclei' only",
        ),
        (_check(0, test_class="model_requests"), "validation", "stage 'nuclei' only"),
        (_check(0, id="nuclei.sample_admin_console"), "validation", "begins nuclei.pkg."),
        (_check(0, id="security_headers.pkg.csp"), "validation", "begins nuclei.pkg."),
        # What the tests hold a shipped entry to.
        (_check(0, cwe=["CWE-999999"]), "validation", "not in the installed CWE list"),
        (_check(0, cvss=["CVSS:3.1/AV:N/AC:L"]), "validation", "is not a vector"),
        (_check(0, wstg=["WSTG-ZZZZ-99"]), "validation", "not a case of the installed"),
        (_check(0, wstg=["WSTG-INPV-05"]), "validation", "does not name the nuclei engine"),
        # The ties.
        (_spec(templates=None), "validation", "spec.templates is a list of 1 to 5000"),
        (_spec(templates=[TIES[0]]), "validation", f"check {DEFAULT}: describes no template"),
        (_spec(templates=[*TIES, TIES[0]]), "validation", "tied twice"),
        (
            _spec(templates=[*TIES, {"id": "x", "check": "nuclei.pkg.other"}]),
            "validation",
            "templates[2].check is not a check of this file",
        ),
        (
            _spec(templates=[*TIES, {"id": "x", "check": ADMIN, "run": "id"}]),
            "validation",
            "an id and a check, and nothing else",
        ),
        (
            _spec(templates=[*TIES, {"id": "../x y", "check": ADMIN}]),
            "validation",
            "not the id of a Nuclei template",
        ),
        # Limits, and a part a newer format might add.
        (_many, "validation", "more than 500 checks"),
        (_spec(modules=["checks.py"]), "schema", "a part this RiftScope does not know (modules)"),
        (lambda doc: doc.update(run="import os"), "schema", "does not know (run)"),
        (lambda doc: doc.update(apiVersion="defs.riftscope/v2"), "schema", "cannot read it"),
        (lambda doc: doc.update(kind="CheckCatalog"), "validation", "kind is CheckRegistry"),
    ],
)
def test_a_file_that_does_not_hold_is_refused_with_the_reason(change, code, said) -> None:
    with pytest.raises(defs.DefinitionError) as refused:
        checks_package.read(_changed(change))
    assert said in str(refused.value), str(refused.value)
    assert refused.value.code == code


def test_a_file_that_is_too_large_or_plays_with_yaml_is_refused() -> None:
    body = (SAMPLE / "checks.yaml").read_bytes()
    with pytest.raises(defs.DefinitionError, match="larger than 512 KB"):
        checks_package.read(body + b"#" * checks_package.MAX_BYTES)
    with pytest.raises(defs.DefinitionError, match="anchors and aliases"):
        checks_package.read(body + b"\nx: &again [1]\ny: *again\n")
    with pytest.raises(defs.DefinitionError, match="more than one YAML document"):
        checks_package.read(body + b"\n---\n" + body)
    # A tag that would build an object is not YAML this reader loads.
    with pytest.raises(defs.DefinitionError, match="not valid YAML"):
        checks_package.read(body.replace(b"version: 1\n", b"version: !!python/object:os.x 1\n", 1))


def _tied(tmp_path: Path, templates: dict[str, bytes], doc: dict | None = None) -> None:
    for name, body in templates.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(body)
    body = yaml.safe_dump(doc).encode() if doc else (SAMPLE / "checks.yaml").read_bytes()
    checks_package.tie(checks_package.read(body), str(tmp_path))


def test_a_tie_is_held_to_the_templates_of_the_package(tmp_path) -> None:
    sample = _sample_templates()
    console = "http/exposed-panels/sample-admin-console.yaml"
    _tied(tmp_path / "ok", sample)  # the sample holds

    gone = {k: v for k, v in sample.items() if k != console}
    with pytest.raises(defs.DefinitionError, match="sample-admin-console is not a template of"):
        _tied(tmp_path / "gone", gone)

    with pytest.raises(defs.DefinitionError, match="2 templates of this package have that id"):
        _tied(tmp_path / "twice", {**sample, "http/copy.yaml": sample[console]})

    # A template that says another weakness, or another vector, than the
    # entry that fixes them: the entry would not be what is filed.
    other = sample[console].replace(b"CWE-306", b"CWE-79")
    with pytest.raises(defs.DefinitionError, match="names CWE-79, which check .* not declare"):
        _tied(tmp_path / "cwe", {**sample, console: other})
    scored = sample[console].replace(
        b"cwe-id: CWE-306", b"cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    with pytest.raises(defs.DefinitionError, match="names a CVSS vector that check"):
        _tied(tmp_path / "vector", {**sample, console: scored})

    # A template the engine runs in no scan (another protocol; a marked one)
    # is described by no check: an entry cannot widen what is run.
    tcp = b'id: sample-admin-console\ninfo: {name: x}\ntcp:\n  - host: ["{{Hostname}}"]\n'
    with pytest.raises(defs.DefinitionError, match="held back in every scan"):
        _tied(tmp_path / "tcp", {**sample, console: tcp})
    marked = sample[console].replace(b"  severity: medium\n", b"  severity: medium\n  tags: dos\n")
    with pytest.raises(defs.DefinitionError, match="are marked dos or fuzz"):
        _tied(tmp_path / "dos", {**sample, console: marked})


def test_a_templates_classification_is_read_as_text_and_nothing_else() -> None:
    # One text, or a list of texts, as a template writes them…
    listed = "id: t\ninfo:\n  classification:\n    cwe-id: [cwe-79]\n"
    assert checks_package._says(listed) == ("CWE-79", "")
    scored = "id: t\ninfo:\n  classification:\n    cvss-metrics: CVSS:3.1/AV:N\n"
    assert checks_package._says(scored) == ("", "CVSS:3.1/AV:N")
    # …and nothing else: a structure is not written out as text to be
    # searched (a few nested aliases would expand to gigabytes).
    nested = (
        "id: t\ninfo:\n  metadata:\n    a: &a [CWE-79, CWE-79]\n"
        "  classification:\n    cwe-id: [*a, *a]\n"
    )
    assert checks_package._says(nested) == ("", "")


def test_a_tie_that_does_not_hold_refuses_the_package(admin, db) -> None:
    gone = {k: v for k, v in _sample_templates().items() if "admin-console" not in k}
    got = _one(_import(admin, _release(templates=gone)))
    assert (got["outcome"], got["code"]) == ("refused", "validation")
    assert got["message"] == (
        "checks.yaml: template sample-admin-console is not a template of this package"
    )
    _nothing_installed(db)
    # Nothing of the refused release is left beside the installed ones.
    root = Path(packages.root_dir(), "nuclei-templates")
    assert not root.exists() or not list(root.iterdir())


# ── which package may carry them ─────────────────────────────────────────────


def test_a_release_without_check_entries_installs_as_before(admin, db) -> None:
    got = _one(_import(admin, _release({})))
    assert (got["outcome"], got["message"]) == ("installed", "")
    assert delivered_checks.in_use() is None
    assert nuclei.resolve_templates_dir(db) is not None


def test_only_the_nuclei_templates_may_carry_check_entries(admin, db) -> None:
    # The format's name is one a release of the templates may state…
    named = _release(schema=["defs.riftscope/v1", checks_package.FORMAT])
    assert _one(_import(admin, named))["outcome"] == "installed"
    # …and no other package may: its checks are code here.
    body = (SAMPLE / "checks.yaml").read_bytes()
    rules = {"security-headers.yaml": defpack.header_rules(), "checks.yaml": body}
    got = _results(_import(admin, defpack.package("web-rules", rules)))["web-rules"]
    assert (got["outcome"], got["code"]) == ("refused", "schema")
    assert "kind 'CheckRegistry' is not one this RiftScope knows" in got["message"]
    stated = defpack.package(
        "web-rules",
        {"security-headers.yaml": defpack.header_rules()},
        sequence=2,
        schema=["defs.riftscope/v1", checks_package.FORMAT],
    )
    got = _results(_import(admin, stated))["web-rules"]
    assert (got["outcome"], got["code"]) == ("refused", "schema")


# ── in use with its release, and only then ───────────────────────────────────


def _raw_of(template: str, **classification):
    """A result of ``template`` as the engine reads one from Nuclei."""
    import json

    line = json.dumps(
        {
            "template-id": template,
            "info": {"name": template, "severity": "low", "classification": classification},
            "matched-at": f"http://127.0.0.1:9/{template}",
        }
    )
    (finding,) = NucleiEngine().parse(line)
    return finding


def _named(db, template: str = "sample-admin-console"):
    """A result of ``template``, named as a run on the templates a scan would
    resolve now names it."""
    finding = _raw_of(template)
    described = delivered_checks.for_run(nuclei.resolve_templates_dir(db))
    if described is not None:
        delivered_checks.name([finding], described)
    return finding


def test_a_withdrawn_release_takes_its_entries_and_a_filed_finding_still_reads(
    admin, db, make_target
) -> None:
    assert _one(_import(admin, _release()))["outcome"] == "installed"
    target = make_target()
    filed = _stored(db, target, [_named(db)])["sample-admin-console"]
    assert (filed.check_id, filed.definitions_version) == (ADMIN, RELEASE_1)
    db.commit()

    # Release 2 is the whole set: it describes the default page only, in a
    # newer version of that check.
    doc = _sample_checks()
    doc["spec"]["checks"] = [{**doc["spec"]["checks"][1], "version": 4}]
    doc["spec"]["templates"] = [TIES[1]]
    assert _one(_import(admin, _release(doc, sequence=2)))["outcome"] == "installed"
    held = delivered_checks.in_use()
    assert held is not None and list(held.delivered.checks) == [DEFAULT]
    assert held.delivered.checks[DEFAULT].version == 4
    assert _named(db).check == "nuclei.template"
    assert _named(db, "sample-default-page").filed_under == (
        DEFAULT,
        "4",
        "nuclei-templates@2026.11.01.2",
    )

    # The vendor withdraws release 2: release 1 and its entries are in use.
    other = defpack.package("probe-lists", {"d.yaml": defpack.probe_list("dir", "/vendor/")})
    withdrawn = [{"package": "nuclei-templates", "sequence": 2, "reason": "x"}]
    r = _import(admin, other, revocations=withdrawn)
    assert r.json()["withdrawn"][0]["now"] == "2026.11.01.1"
    assert _named(db).filed_under == (ADMIN, "1", RELEASE_1)

    # Release 1 withdrawn too: no delivered entry is in use, in this process
    # at once.
    withdrawn.append({"package": "nuclei-templates", "sequence": 1, "reason": "y"})
    _import(admin, other, revocations=withdrawn)
    assert delivered_checks.in_use() is None
    assert delivered_checks.get(ADMIN) is None
    assert nuclei.resolve_templates_dir(db) is None
    # A run on a copy of the same templates is described by nothing.
    assert delivered_checks.for_run(str(SAMPLE / "templates")) is None

    # The finding filed before keeps what it was filed under…
    db.expire_all()
    kept = db.scalar(select(Finding).where(Finding.id == filed.id))
    assert (kept.check_id, kept.check_version, kept.definitions_version) == (
        ADMIN,
        "1",
        RELEASE_1,
    )
    assert (kept.cwe, kept.cvss_vector) == ("CWE-306", VECTOR)
    # …and that still reads, from the copy kept of the release it names, also
    # once the release is gone from disk. The answer says it is not in use.
    shutil.rmtree(packages.release_dir("nuclei-templates", 1))
    said = checks_package.describe(db, kept.check_id, kept.check_version, kept.definitions_version)
    assert said is not None and (said.origin, said.in_use) == ("delivered", False)
    assert said.check.title == "An administration console answers without a sign-in"
    assert said.check.wstg == ("WSTG-CONF-05",) and said.check.cwe == ("CWE-306",)
    assert said.note == (
        "delivered in release 2026.11.01.1 of the nuclei-templates package, which is no "
        "longer in use"
    )
    # A check of a release that was never in use here is not made up.
    assert checks_package.describe(db, ADMIN, "1", "nuclei-templates@2031.01.01.9") is None
    assert checks_package.describe(db, "nuclei.pkg.unknown", "1", RELEASE_1) is None
    # A shipped check reads from the shipped registry, as it is now.
    shipped = checks_package.describe(db, "nuclei.template", "1", "2026.12.1")
    assert shipped is not None and (shipped.origin, shipped.in_use) == ("shipped", True)


def test_a_finding_filed_before_the_release_is_the_one_its_entry_files(
    admin, db, make_target
) -> None:
    """A template that names no weakness, and an entry that fixes one. The
    first scan after the release changes the result's fingerprint, and finds
    the finding it has on file by its template and its place
    (runner._find_existing): the same finding, under the delivered check and
    the entry's weakness. It is not filed a second time."""
    target = make_target()

    def seen() -> Finding:
        finding = _named(db)
        finding.test_class = "nuclei"  # as the engine loop writes it
        return _stored(db, target, [finding])["sample-admin-console"]

    before = seen()
    first = (before.id, before.fingerprint)
    assert (before.check_id, before.cwe, before.cvss_vector) == ("nuclei.template", "CWE-0", "")

    assert _one(_import(admin, _release()))["outcome"] == "installed"
    after = seen()
    assert after.id == first[0] and after.fingerprint != first[1]
    assert (after.check_id, after.check_version, after.definitions_version) == (
        ADMIN,
        "1",
        RELEASE_1,
    )
    assert (after.cwe, after.cvss_vector) == ("CWE-306", VECTOR)
    on_file = select(func.count()).select_from(Finding).where(Finding.target_id == target.id)
    assert db.scalar(on_file) == 1


def test_a_scan_keeps_its_templates_when_the_entries_cannot_be_read(
    admin, db, monkeypatch, caplog
) -> None:
    assert _one(_import(admin, _release()))["outcome"] == "installed"
    checks_package.forget()  # as a worker that was running all along

    def broken(*_args, **_kwargs):
        raise RuntimeError("the disk went away")

    monkeypatch.setattr(checks_package, "in_use", broken)
    # (the application's logging set-up turns the logger off)
    monkeypatch.setattr(checks_package.log, "disabled", False)
    with caplog.at_level(logging.ERROR, logger="riftscope.checks"):
        directory = nuclei.resolve_templates_dir(db)
    # The scan still runs the release's templates. Nothing describes them, so
    # their results are filed under the shipped check.
    assert directory == os.path.join(packages.release_dir("nuclei-templates", 1), "templates")
    assert delivered_checks.for_run(directory) is None
    assert "could not look up the check entries" in caplog.text
    assert "the disk went away" in caplog.text
    assert _named(db).check == "nuclei.template"


def test_an_operators_own_templates_are_described_by_no_delivered_entry(
    admin, db, tmp_path, monkeypatch
) -> None:
    assert _one(_import(admin, _release()))["outcome"] == "installed"
    assert _named(db).check == ADMIN
    # The same template ids in a directory the operator mounted: what runs is
    # the operator's file, and the vendor's entry does not speak for it.
    mine = tmp_path / "mine"
    shutil.copytree(SAMPLE / "templates", mine)
    monkeypatch.setattr(get_settings(), "nuclei_templates_dir", str(mine))
    assert nuclei.resolve_templates_dir(db) == str(mine)
    finding = _named(db)
    assert (finding.check, finding.filed_under) == ("nuclei.template", None)


def test_a_process_that_did_not_import_is_in_step_when_a_scan_resolves_its_templates(
    admin, db
) -> None:
    assert _one(_import(admin, _release()))["outcome"] == "installed"
    checks_package.forget()  # as a worker that was running all along
    assert delivered_checks.in_use() is None
    directory = nuclei.resolve_templates_dir(db)
    described = delivered_checks.for_run(directory)
    assert described is not None and described.definitions == RELEASE_1


def test_a_release_damaged_on_disk_describes_nothing(admin, db, caplog, monkeypatch) -> None:
    assert _one(_import(admin, _release()))["outcome"] == "installed"
    path = Path(packages.release_dir("nuclei-templates", 1), "checks.yaml")
    doc = _sample_checks()
    doc["spec"]["checks"][0]["id"] = "nuclei.template"
    path.write_text(yaml.safe_dump(doc))
    checks_package.forget()
    # (the application's logging set-up turns the logger off)
    monkeypatch.setattr(checks_package.log, "disabled", False)
    with caplog.at_level(logging.ERROR, logger="riftscope.checks"):
        directory = nuclei.resolve_templates_dir(db)
    # The templates still run; their results are filed under the shipped check.
    assert directory is not None and delivered_checks.in_use() is None
    assert "are not read" in caplog.text and "RiftScope ships" in caplog.text
    assert _named(db).check == "nuclei.template"


def test_the_entries_in_use_are_held_again_to_standards_that_changed(
    admin, db, tmp_path, caplog, monkeypatch
) -> None:
    import json

    assert _one(_import(admin, _release()))["outcome"] == "installed"
    assert _named(db).check == ADMIN
    # A newer table of test sources, as a taxonomy release delivers one, that
    # no longer gives the Nuclei engine WSTG-CONF-05: the case the entry of
    # the administration console names.
    table = methodology.crosswalk()
    case = dict(table.document["cases"]["WSTG-CONF-05"])
    case["sources"] = [s for s in case["sources"] if s["key"] != "nuclei"]
    newer = tmp_path / "riftscope_test_sources_newer.json"
    newer.write_text(
        json.dumps(
            {
                **table.document,
                "version": str(int(table.version) + 1),
                "based_on": table.version,
                "cases": {"WSTG-CONF-05": case},
            }
        )
    )
    before = standards_registry.delivered()
    # (the application's logging set-up turns the logger off)
    monkeypatch.setattr(checks_package.log, "disabled", False)
    try:
        standards_registry.deliver((*before, newer))
        with caplog.at_level(logging.ERROR, logger="riftscope.checks"):
            # The process held the entries to the table it read before: with
            # the newer one they no longer hold, and describe nothing.
            assert _named(db).check == "nuclei.template"
        assert delivered_checks.in_use() is None
        assert "does not name the nuclei engine for WSTG-CONF-05" in caplog.text
    finally:
        standards_registry.deliver(before)
    # The newer table is withdrawn: the entries hold again, and are in use.
    assert _named(db).check == ADMIN
