"""Definition packages from the Update Server: a v2 bundle installs them one by
one, and the scan configuration's rules then come from them, with the
operator's changes kept on top."""

from __future__ import annotations

import io
import json
import os
import tarfile
import tempfile
from datetime import date, timedelta

import pytest

from app.apk import rules as apk_rules
from app.config import get_settings
from app.offline import bundle as bundle_mod
from app.offline import defs, packages
from app.offline import license as lic_mod
from app.offline import package as package_mod
from app.rbac import Role
from app.scanning import cve_feed, header_rules, nuclei, wordlists
from tests import defpack

CSP = "content-security-policy"
HSTS = "strict-transport-security"


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    """Installed packages go in a directory of the test's own."""
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()
    return tmp_path


def _license(client, *, license_id="RS-TEST", updates_until=None):
    lic = lic_mod.License(
        license_id=license_id,
        org="Acme Corp",
        target_cap=0,
        modules=[],
        issued_at="2026-01-01",
        expires_at=(date.today() + timedelta(days=365)).isoformat(),
        updates_until=updates_until,
    )
    r = client.post(
        "/api/system/license",
        files={
            "file": (
                "a.riftlicense",
                lic_mod.issue(lic, defpack.dev_signer()),
                "application/json",
            )
        },
    )
    assert r.status_code == 200, r.text


@pytest.fixture
def admin(client, make_user, login):
    login(make_user(Role.ADMIN))
    _license(client)
    return client


def _import(client, *pkgs: bytes, **kw):
    return client.post(
        "/api/system/bundles",
        files={"file": ("d.riftbundle", defpack.bundle(list(pkgs), **kw), "application/gzip")},
    )


def _results(r) -> dict[str, dict]:
    assert r.status_code == 201, r.text
    return {p["package"]: p for p in r.json()["packages"]}


def _web_rules(*rules: dict, sequence=1, tombstones=(), **kw) -> bytes:
    return defpack.package(
        "web-rules",
        {"security-headers.yaml": defpack.header_rules(*rules, tombstones=tombstones)},
        sequence=sequence,
        **kw,
    )


def _header(client, header: str) -> dict:
    rules = client.get("/api/system/scan-header-rules").json()["rules"]
    return next(r for r in rules if r["header"] == header)


def _put(client, header: str, **changes):
    current = _header(client, header)
    body = {k: current[k] for k in header_rules.FIELDS} | {"enabled": current["enabled"]}
    r = client.put(f"/api/system/scan-header-rules/{header}", json=body | changes)
    assert r.status_code == 200, r.text
    return r.json()


# ── The bundle and its packages ──────────────────────────────────────────────


def test_a_v2_bundle_installs_each_package_and_says_what_it_did(admin, db) -> None:
    feed = "\n".join(
        json.dumps(e)
        for e in [
            {"cve": "CVE-2099-0001", "product": "apache httpd", "affected": ["2.4.49"]},
            {"cve": "CVE-2099-0002", "product": "openssl", "affected": ["1.0.1f"]},
        ]
    )
    r = _import(
        admin,
        _web_rules({"header": CSP, "severity": "high"}, {"header": "x-vendor-new"}),
        defpack.package("probe-lists", {"dirs.yaml": defpack.probe_list("dir", "/vendor/")}),
        defpack.package("cve-db", {"cve-db.jsonl": feed}),
        defpack.package("remediation-kb", {"t.yaml": "apiVersion: defs.riftscope/v1\n"}),
    )
    got = _results(r)
    assert r.json()["format"] == "v2" and r.json()["license_id"] == "RS-TEST"
    assert {n: p["outcome"] for n, p in got.items()} == {
        "web-rules": "installed",
        "probe-lists": "installed",
        "cve-db": "installed",
        "remediation-kb": "refused",
    }
    assert got["remediation-kb"]["code"] == "unsupported"

    listed = admin.get("/api/system/definitions").json()
    assert [(p["package"], p["version"], p["active"]) for p in listed] == [
        ("cve-db", "2026.11.01.1", True),
        ("web-rules", "2026.11.01.1", True),
        ("probe-lists", "2026.11.01.1", True),
    ]
    # The rules a scan reads now come from the packages.
    loaded = {r.header: r for r in header_rules.load(db)}
    assert set(loaded) == {CSP, "x-vendor-new"} and loaded[CSP].severity.value == "high"
    assert wordlists.load(db).dirs == ("/vendor/",)
    assert wordlists.load(db).redirect_params == wordlists.DEFAULT_REDIRECT_PARAMS
    assert [e["cve"] for e in cve_feed.load_active(db).entries] == [
        "CVE-2099-0001",
        "CVE-2099-0002",
    ]
    # Importing the same bundle again changes nothing, and is not an error.
    again = _results(
        _import(admin, _web_rules({"header": CSP, "severity": "high"}, {"header": "x-vendor-new"}))
    )
    assert again["web-rules"]["outcome"] == "unchanged"
    actions = [e["action"] for e in admin.get("/api/audit").json()["items"]]
    assert actions.count("definitions.install") == 3 and "definitions.reject" in actions


def test_a_v1_bundle_still_imports(admin) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "nvd.json")
        with open(src, "w") as fh:
            json.dump([{"cve": "CVE-2099-0009", "product": "nginx", "affected": ["1.3.9"]}], fh)
        out = os.path.join(tmp, "b.riftbundle")
        bundle_mod.pack({"nvd_cve": src}, "2026.10.27", defpack.dev_signer(), out, "2026-10-27")
        assert package_mod.bundle_format(out) == "v1"
        with open(out, "rb") as fh:
            r = admin.post(
                "/api/system/bundles", files={"file": ("b.riftbundle", fh, "application/gzip")}
            )
    assert r.status_code == 201 and r.json()["bundle_version"] == "2026.10.27"


def test_a_bundle_built_for_another_license_is_refused_whole(admin) -> None:
    r = _import(admin, _web_rules({"header": CSP}), license_id="RS-OTHER")
    assert r.status_code == 422 and "RS-OTHER" in r.json()["detail"]
    assert admin.get("/api/system/definitions").json() == []


def test_a_package_bundle_needs_the_license_it_was_built_for(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))  # no license installed
    r = _import(client, _web_rules({"header": CSP}))
    assert r.status_code == 422 and "no license in force" in r.json()["detail"]


def test_a_bundle_signed_with_another_key_is_refused(admin) -> None:
    from app.offline import signing

    stranger = signing.LocalSigner.generate()
    r = _import(admin, _web_rules({"header": CSP}), signer=stranger)
    assert r.status_code == 422 and "signature" in r.json()["detail"].lower()
    # A good index does not vouch for a package signed by someone else.
    got = _results(_import(admin, _web_rules({"header": CSP}, signer=stranger)))
    assert (got["web-rules"]["outcome"], got["web-rules"]["code"]) == ("refused", "signature")


def test_what_refuses_a_package_leaves_the_others_alone(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    _license(client, updates_until="2026-11-10")
    got = _results(
        _import(
            client,
            # Released after the subscription ended: frozen out.
            _web_rules({"header": CSP}, released="2026-11-11"),
            # Released on its last day: still entitled.
            defpack.package(
                "probe-lists",
                {"d.yaml": defpack.probe_list("dir", "/vendor/")},
                released="2026-11-10",
            ),
            defpack.package(
                "apk-rules",
                {"r.yaml": defpack.apk_rules({"id": "debuggable", "title": "x", "cwe": "CWE-1"})},
                min_engine="99.0.0",
            ),
        )
    )
    assert (got["web-rules"]["outcome"], got["web-rules"]["code"]) == ("refused", "entitlement")
    assert "2026-11-10" in got["web-rules"]["message"]
    assert got["probe-lists"]["outcome"] == "installed"
    assert (got["apk-rules"]["outcome"], got["apk-rules"]["code"]) == ("refused", "engine")
    assert header_rules.base(db) is header_rules.BUILT_IN


def test_content_that_cannot_be_read_is_not_installed(admin, db) -> None:
    bad_field = _web_rules({"header": CSP, "severity": "urgent"})
    got = _results(_import(admin, bad_field))
    assert got["web-rules"]["code"] == "validation" and "severity" in got["web-rules"]["message"]
    newer_kind = defpack.package(
        "web-rules",
        {
            "x.yaml": "apiVersion: defs.riftscope/v1\nkind: QuantumRuleSet\n"
            "metadata: {id: web-rules/q}\nspec: {rules: []}\n"
        },
    )
    assert _results(_import(admin, newer_kind))["web-rules"]["code"] == "schema"
    aliases = defpack.package("web-rules", {"x.yaml": "a: &a [1]\nb: *a\n"})
    assert _results(_import(admin, aliases))["web-rules"]["code"] == "validation"
    empty_feed = defpack.package("cve-db", {"cve-db.jsonl": '{"cve": {"id": "raw NVD"}}\n'})
    assert _results(_import(admin, empty_feed))["cve-db"]["code"] == "validation"
    assert admin.get("/api/system/definitions").json() == []
    assert header_rules.load(db) == header_rules.DEFAULT_HEADER_RULES


def test_a_tampered_package_is_refused(admin) -> None:
    good = _web_rules({"header": CSP})
    with tarfile.open(fileobj=io.BytesIO(good), mode="r:gz") as tar:
        members = [(m.name, tar.extractfile(m).read()) for m in tar.getmembers()]
    forged = defpack.targz(
        [
            (n, b.replace(b"CWE-693", b"CWE-000") if n.startswith("content/") else b)
            for n, b in members
        ]
    )
    # The bundle's index lists the forged file faithfully; its own manifest does not.
    listed = defpack.bundle([good])
    with tarfile.open(fileobj=io.BytesIO(listed), mode="r:gz") as tar:
        index = json.loads(tar.extractfile("index.json").read())
    import hashlib

    index["packages"][0] |= {"size": len(forged), "sha256": hashlib.sha256(forged).hexdigest()}
    body = defpack.canonical(index)
    data = defpack.targz(
        [
            ("index.json", body),
            ("index.sig", defpack.dev_signer().sign(body)),
            (f"packages/{index['packages'][0]['file']}", forged),
        ]
    )
    r = admin.post(
        "/api/system/bundles", files={"file": ("d.riftbundle", data, "application/gzip")}
    )
    got = _results(r)
    assert (got["web-rules"]["outcome"], got["web-rules"]["code"]) == ("refused", "hash")


def test_an_older_release_is_refused_and_a_withdrawn_one_falls_back(admin, db) -> None:
    one = _web_rules({"header": CSP, "description": "one"}, sequence=1)
    two = _web_rules({"header": CSP, "description": "two"}, sequence=2)
    assert _results(_import(admin, one))["web-rules"]["outcome"] == "installed"
    assert _results(_import(admin, two))["web-rules"]["outcome"] == "installed"
    assert header_rules.load(db)[0].description == "two"
    old = _results(_import(admin, one))["web-rules"]
    assert (old["outcome"], old["code"]) == ("refused", "downgrade")

    # The vendor withdraws release 2: any later bundle carries that, signed.
    revoked = [{"package": "web-rules", "sequence": 2, "reason": "Wrong CVSS vector"}]
    other = defpack.package("probe-lists", {"d.yaml": defpack.probe_list("dir", "/vendor/")})
    r = _import(admin, other, revocations=revoked)
    assert r.json()["withdrawn"] == [
        {
            "package": "web-rules",
            "version": "2026.11.01.2",
            "reason": "Wrong CVSS vector",
            "now": "2026.11.01.1",
        }
    ]
    db.expire_all()
    assert header_rules.load(db)[0].description == "one"
    # It is not installed again, from this bundle or a later one.
    again = _results(_import(admin, two, revocations=revoked))["web-rules"]
    assert (again["outcome"], again["code"]) == ("refused", "revoked")
    # With release 1 withdrawn too, the rules built into the code are back.
    revoked.append({"package": "web-rules", "sequence": 1, "reason": "Also wrong"})
    assert _import(admin, other, revocations=revoked).json()["withdrawn"][0]["now"] is None
    db.expire_all()
    assert header_rules.load(db) == header_rules.DEFAULT_HEADER_RULES


def test_the_newest_release_left_installs_after_a_later_one_is_withdrawn(admin, db) -> None:
    """The install went from release 2 straight to 4. The vendor withdraws 4:
    the newest release left is 3, and it is not a downgrade."""
    for n in (2, 4):
        rules = _web_rules({"header": CSP, "description": f"r{n}"}, sequence=n)
        assert _results(_import(admin, rules))["web-rules"]["outcome"] == "installed"
    three = _web_rules({"header": CSP, "description": "r3"}, sequence=3)
    older = _results(_import(admin, three))["web-rules"]
    assert (older["outcome"], older["code"]) == ("refused", "downgrade")  # 4 is in use

    revoked = [{"package": "web-rules", "sequence": 4, "reason": "bad"}]
    r = _import(admin, three, revocations=revoked)
    assert r.json()["withdrawn"][0]["now"] == "2026.11.01.2"  # what was on disk
    assert _results(r)["web-rules"]["outcome"] == "installed"
    db.expire_all()
    assert header_rules.load(db)[0].description == "r3"
    # Release 2 is now the older one, and 4 stays withdrawn.
    two = _web_rules({"header": CSP, "description": "r2"}, sequence=2)
    assert _results(_import(admin, two))["web-rules"]["code"] == "downgrade"
    four = _web_rules({"header": CSP, "description": "r4"}, sequence=4)
    assert _results(_import(admin, four))["web-rules"]["code"] == "revoked"


def test_a_withdrawn_release_never_installed_here_does_not_install_from_an_older_file(
    admin, db
) -> None:
    """Bundles are files, and files are imported out of order. A bundle from
    after the vendor withdrew release 2 is imported first; the one from
    before, which still carries release 2, must not install it."""
    one = _web_rules({"header": CSP, "description": "one"}, sequence=1)
    two = _web_rules({"header": CSP, "description": "two"}, sequence=2)
    revoked = [{"package": "web-rules", "sequence": 2, "reason": "Wrong CVSS vector"}]
    r = _import(admin, one, revocations=revoked)
    assert _results(r)["web-rules"]["outcome"] == "installed" and r.json()["withdrawn"] == []
    late = _results(_import(admin, two))["web-rules"]  # built before the revocation
    assert (late["outcome"], late["code"]) == ("refused", "revoked")
    db.expire_all()
    assert header_rules.load(db)[0].description == "one"


def test_a_bundle_may_carry_revocations_and_no_package(admin, db) -> None:
    """The vendor's one release of a package is withdrawn: there is nothing to
    send in its place, and the revocation still has to arrive."""
    _import(admin, _web_rules({"header": CSP, "description": "one"}))
    revoked = [{"package": "web-rules", "sequence": 1, "reason": "bad"}]
    r = admin.post(
        "/api/system/bundles",
        files={
            "file": ("d.riftbundle", defpack.bundle([], revocations=revoked), "application/gzip")
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["packages"] == [] and r.json()["withdrawn"][0]["now"] is None
    db.expire_all()
    assert header_rules.load(db) == header_rules.DEFAULT_HEADER_RULES
    # A bundle with neither is not one.
    r = admin.post(
        "/api/system/bundles",
        files={"file": ("d.riftbundle", defpack.bundle([]), "application/gzip")},
    )
    assert r.status_code == 422


def test_v1_content_made_from_a_withdrawn_release_is_no_longer_used(admin, db) -> None:
    """A v1 bundle carries no revocation list. The Update Server names the
    release each of its files was made from, so when that release is withdrawn
    (a v2 bundle says so), the copy a v1 bundle brought stops being used too."""
    records = [{"cve": "CVE-2099-0001", "product": "nginx", "affected": ["1.0"]}]
    line = json.dumps(records[0]) + "\n"
    released = "2026-11-01"
    _import(admin, defpack.package("cve-db", {"cve-db.jsonl": line}, released=released))
    v1 = defpack.v1_bundle(
        [
            (
                "nvd_cve",
                "nvd-cve.json",
                json.dumps(records).encode(),
                {"package": "cve-db", "version": "2026.11.01.1", "sequence": 1},
            )
        ],
        version="2026.11.01.090000",
        created=released,
    )
    r = admin.post("/api/system/bundles", files={"file": ("b", v1, "application/gzip")})
    assert r.status_code == 201, r.text
    db.expire_all()
    assert cve_feed.active_path(db).endswith("cve-db.jsonl")

    other = defpack.package("probe-lists", {"d.yaml": defpack.probe_list("dir", "/vendor/")})
    revoked = [{"package": "cve-db", "sequence": 1, "reason": "bad records"}]
    assert _import(admin, other, revocations=revoked).json()["withdrawn"][0]["now"] is None
    db.expire_all()
    assert cve_feed.active_path(db) is None  # not the v1 bundle's copy of it
    # Content that names no release (packed by hand, or before) is used as it is.
    plain = defpack.v1_bundle(
        [("nvd_cve", "nvd-cve.json", json.dumps(records).encode(), None)],
        version="2026.11.02.090000",
        created="2026-11-02",
    )
    r = admin.post("/api/system/bundles", files={"file": ("b", plain, "application/gzip")})
    assert r.status_code == 201, r.text
    db.expire_all()
    assert cve_feed.active_path(db).endswith("nvd-cve.json")


def test_only_an_admin_with_a_license_for_updates_imports(
    client, make_user, login, community
) -> None:
    login(make_user(Role.TESTER))
    assert _import(client, _web_rules({"header": CSP})).status_code == 403
    assert client.get("/api/system/definitions").status_code == 403


# ── Header rules: the vendor's base, the operator's layer ────────────────────


def test_the_page_says_where_the_rules_come_from(admin) -> None:
    assert admin.get("/api/system/scan-header-rules").json()["source"] is None
    _import(admin, _web_rules({"header": CSP}, {"header": HSTS, "requires_https": True}))
    body = admin.get("/api/system/scan-header-rules").json()
    assert body["source"] == {
        "package": "web-rules",
        "version": "2026.11.01.1",
        "released_at": "2026-11-01",
    }
    assert [(r["header"], r["origin"]) for r in body["rules"]] == [
        (CSP, "builtin"),
        (HSTS, "builtin"),
    ]


def test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest(admin, db) -> None:
    _import(admin, _web_rules({"header": CSP, "severity": "medium", "description": "v1"}))
    assert _put(admin, CSP, severity="high")["origin"] == "overridden"
    # The vendor rewords the rule and changes its CVSS: both arrive; the
    # operator's severity stays, and there is nothing to decide.
    _import(
        admin,
        _web_rules(
            {
                "header": CSP,
                "severity": "medium",
                "description": "v2",
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            },
            sequence=2,
        ),
    )
    rule = _header(admin, CSP)
    assert (rule["severity"], rule["description"], rule["drift"]) == ("high", "v2", [])
    assert rule["cvss"].endswith("C:L/I:N/A:N") and rule["origin"] == "overridden"
    db.expire_all()
    assert header_rules.load(db)[0].severity.value == "high"

    # The vendor changes the field the operator changed: flagged, not overwritten.
    _import(admin, _web_rules({"header": CSP, "severity": "low", "description": "v3"}, sequence=3))
    rule = _header(admin, CSP)
    assert rule["severity"] == "high" and rule["description"] == "v3"
    assert rule["drift"] == [{"field": "severity", "was": "medium", "now": "low", "mine": "high"}]
    assert rule["default"]["severity"] == "low"
    # Switching the rule off and on again decides nothing: it stays flagged.
    assert _put(admin, CSP, enabled=False)["drift"] == rule["drift"]
    assert _put(admin, CSP, enabled=True)["drift"] == rule["drift"]
    # Keep mine: saving the rule as it stands settles it.
    kept = _put(admin, CSP)
    assert (kept["severity"], kept["drift"], kept["origin"]) == ("high", [], "overridden")
    # Take the vendor's: with nothing else changed, the override is gone.
    taken = _put(admin, CSP, severity="low")
    assert (taken["severity"], taken["origin"]) == ("low", "builtin")


def test_an_override_from_before_packages_is_read_against_the_built_in_rule(admin, db) -> None:
    assert _put(admin, CSP, severity="critical")["origin"] == "overridden"
    from app.models import SecurityHeaderRule

    row = db.query(SecurityHeaderRule).one()
    row.base = None  # as a build from before this column left it
    db.commit()
    built_in = header_rules.DEFAULT_BY_HEADER[CSP]
    _import(
        admin,
        _web_rules(
            {
                "header": CSP,
                "severity": built_in.severity.value,
                "cwe": built_in.cwe,
                "owasp": built_in.owasp,
                "cvss": built_in.cvss,
                "description": "Reworded by the vendor.",
            }
        ),
    )
    rule = _header(admin, CSP)
    assert (rule["severity"], rule["description"]) == ("critical", "Reworded by the vendor.")
    assert rule["drift"] == []


def test_an_override_of_a_rule_the_vendor_removed_is_kept_but_not_used(admin, db) -> None:
    _import(admin, _web_rules({"header": CSP}, {"header": HSTS}))
    _put(admin, HSTS, severity="high")
    r = admin.put(
        "/api/system/scan-header-rules/x-our-own",
        json={"severity": "low", "cwe": "CWE-693", "description": "Ours"},
    )
    assert r.status_code == 200 and r.json()["origin"] == "custom"
    _import(admin, _web_rules({"header": CSP}, tombstones=(HSTS,), sequence=2))
    by_header = {r["header"]: r for r in admin.get("/api/system/scan-header-rules").json()["rules"]}
    assert by_header[HSTS]["origin"] == "retired" and by_header[HSTS]["enabled"] is False
    assert by_header["x-our-own"]["origin"] == "custom"
    db.expire_all()
    assert [r.header for r in header_rules.load(db)] == [CSP, "x-our-own"]


def test_a_rule_the_vendor_ships_switched_off_stays_off_until_turned_on(admin, db) -> None:
    _import(admin, _web_rules({"header": CSP}, {"header": "x-noisy", "default_enabled": False}))
    assert [r.header for r in header_rules.load(db)] == [CSP]
    assert _header(admin, "x-noisy")["origin"] == "disabled"
    on = _put(admin, "x-noisy", enabled=True)
    assert (on["enabled"], on["origin"]) == (True, "overridden")
    db.expire_all()
    assert [r.header for r in header_rules.load(db)] == [CSP, "x-noisy"]
    off = _put(admin, "x-noisy", enabled=False)
    assert (off["enabled"], off["origin"]) == (False, "disabled")
    # A rule the operator switched off stays off across an update.
    _put(admin, CSP, enabled=False)
    _import(admin, _web_rules({"header": CSP, "description": "new"}, sequence=2))
    db.expire_all()
    assert header_rules.load(db) == ()


def test_export_and_import_carry_what_the_edits_were_made_over(admin, db) -> None:
    _import(admin, _web_rules({"header": CSP, "severity": "medium"}))
    _put(admin, CSP, severity="high")
    doc = admin.get("/api/system/scan-config/export").json()
    assert doc["based_on"] == {"web-rules": "2026.11.01.1"}
    assert doc["header_rules"][0]["base"]["severity"] == "medium"
    assert admin.post("/api/system/scan-config/import", json=doc).status_code == 200
    _import(admin, _web_rules({"header": CSP, "severity": "low"}, sequence=2))
    assert _header(admin, CSP)["drift"][0]["was"] == "medium"
    history = admin.get("/api/system/scan-config/history").json()
    updates = [v for v in history if v["action_label"] == "Definitions updated"]
    # A version of its own each time the rules under the operator's layer moved.
    assert len(updates) == 2
    assert any("2026.11.01.2" in line for line in updates[0]["summary"])


# ── Probe lists and APK rules ────────────────────────────────────────────────


def test_probe_lists_take_the_vendors_entries_category_by_category(admin, db) -> None:
    _import(
        admin,
        defpack.package(
            "probe-lists",
            {
                "dirs.yaml": defpack.probe_list(
                    "dir", "/a/", "/b/", {"value": "/off/", "enabled": False}
                ),
                "docs.yaml": defpack.probe_list(
                    "api_doc", {"value": "/openapi.yaml", "signature": "paths:"}
                ),
            },
        ),
    )
    r = admin.put(
        "/api/system/scan-wordlists/default",
        json={"category": "dir", "value": "/b/", "enabled": False},
    )
    assert r.status_code == 200, r.text
    assert (
        admin.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/mine/"})
    ).status_code == 201
    body = admin.get("/api/system/scan-wordlists").json()
    cats = {c["category"]: c for c in body["categories"]}
    assert body["source"]["package"] == "probe-lists"
    assert (cats["dir"]["vendor"], cats["dir"]["defaults"]) == (True, ["/a/", "/b/"])
    assert cats["dir"]["effective"] == ["/a/", "/mine/"]
    assert cats["redirect_param"]["vendor"] is False
    assert cats["redirect_param"]["defaults"] == list(wordlists.DEFAULT_REDIRECT_PARAMS)
    db.expire_all()
    assert wordlists.load(db).api_docs == (("/openapi.yaml", "paths:"),)
    # The vendor adds an entry and drops one: the operator's edits stay.
    _import(
        admin,
        defpack.package(
            "probe-lists", {"dirs.yaml": defpack.probe_list("dir", "/b/", "/c/")}, sequence=2
        ),
    )
    db.expire_all()
    assert wordlists.load(db).dirs == ("/c/", "/mine/")
    # A path that would leave the target's path space is not a probe entry.
    bad = defpack.package(
        "probe-lists",
        {"d.yaml": defpack.probe_list("dir", "//evil.example/")},
        sequence=3,
    )
    assert _results(_import(admin, bad))["probe-lists"]["code"] == "validation"


def test_apk_rules_take_the_vendors_classification_under_the_operators(admin, db) -> None:
    built_in = apk_rules.DEFAULT_BY_ID["debuggable"]
    _import(
        admin,
        defpack.package(
            "apk-rules",
            {
                "rules.yaml": defpack.apk_rules(
                    {
                        "id": "debuggable",
                        "title": "Debuggable build",
                        "cwe": "CWE-215",
                        "owasp": "M7:2024",
                    },
                    {
                        "id": "allow_backup",
                        "title": "Backups allowed",
                        "cwe": "CWE-530",
                        "owasp": "M9:2024",
                    },
                    {"id": "not_a_rule_here", "title": "?", "cwe": "CWE-1", "owasp": "M1:2024"},
                ),
                "secrets.yaml": "apiVersion: defs.riftscope/v1\nkind: SecretPatternSet\n"
                "metadata: {id: apk-rules/secrets}\nspec: {patterns: []}\n",
            },
        ),
    )
    rules = {r["id"]: r for r in admin.get("/api/system/apk-rules").json()}
    assert len(rules) == len(apk_rules.DEFAULT_RULES)  # the package adds no rule
    d = rules["debuggable"]
    assert (d["title"], d["cwe"], d["default_cwe"], d["origin"]) == (
        "Debuggable build",
        "CWE-215",
        "CWE-215",
        "builtin",
    )
    assert d["source"]["package"] == "apk-rules" and rules["test_only"]["source"] is None
    # The operator wants the built-in CWE back, over the vendor's: it is kept
    # as their change, though it equals what is built into the code.
    r = admin.put(
        "/api/system/apk-rules/debuggable",
        json={"cwe": built_in.cwe, "owasp": "M7:2024", "enabled": True},
    )
    assert r.status_code == 200 and r.json()["origin"] == "overridden"
    vendor, _ = apk_rules.vendor_rules(db)
    from app.scanning import settings as scan_settings

    db.expire_all()
    effective = apk_rules.effective(scan_settings.load(db).apk_rules, vendor)
    assert effective["debuggable"].cwe == built_in.cwe
    assert effective["debuggable"].owasp == "M7:2024"
    assert effective["allow_backup"].title == "Backups allowed"
    assert admin.delete("/api/system/apk-rules/debuggable").json()["cwe"] == "CWE-215"


def test_the_import_says_what_a_package_carries_that_is_not_read(admin) -> None:
    pkg = defpack.package(
        "web-rules",
        {
            "h.yaml": defpack.header_rules({"header": CSP}),
            "p.yaml": "apiVersion: defs.riftscope/v1\nkind: PageSignatureSet\n"
            "metadata: {id: web-rules/dirlist}\nspec: {category: dirlist_marker, values: [x]}\n",
        },
    )
    assert _results(_import(admin, pkg))["web-rules"]["unused"] == ["page signatures"]


# ── The CVE feed and the Nuclei templates ────────────────────────────────────


def _templates_archive() -> bytes:
    return defpack.targz([("http/cves/x.yaml", b"id: x\ninfo: {name: x}\nhttp: []\n")])


def test_nuclei_templates_come_from_the_package_and_an_upload_hides_them(
    admin, db, _data_dir
) -> None:
    got = _results(
        _import(
            admin, defpack.package("nuclei-templates", {"templates.tar.gz": _templates_archive()})
        )
    )
    assert got["nuclei-templates"]["outcome"] == "installed"
    status = admin.get("/api/system/scan-engines").json()["nuclei"]
    assert (status["source"], status["count"], status["vendor_hidden"]) == ("package", 1, False)
    assert status["vendor"] == {
        "kind": "package",
        "version": "2026.11.01.1",
        "released_at": "2026-11-01",
        "count": 1,
    }
    # Unpacked at install, inside the release's own directory.
    assert nuclei.resolve_templates_dir(db).startswith(
        os.path.join(str(_data_dir), "offline", "packages", "nuclei-templates", "1")
    )
    # An upload is used instead: the vendor's set, and its updates, are hidden.
    r = admin.post(
        "/api/system/nuclei-templates",
        files={"file": ("mine.tar.gz", _templates_archive(), "application/gzip")},
    )
    assert r.status_code == 200, r.text
    assert (r.json()["source"], r.json()["vendor_hidden"]) == ("uploaded", True)
    assert r.json()["vendor"]["version"] == "2026.11.01.1"
    assert admin.delete("/api/system/nuclei-templates").json()["source"] == "package"
    empty = defpack.package(
        "nuclei-templates", {"templates.tar.gz": defpack.targz([("README", b"x")])}, sequence=2
    )
    assert _results(_import(admin, empty))["nuclei-templates"]["code"] == "validation"


def test_the_later_of_a_package_and_a_v1_bundle_is_the_feed_in_use(admin, db) -> None:
    line = json.dumps({"cve": "CVE-2099-0001", "product": "nginx", "affected": ["1.0"]})
    _import(admin, defpack.package("cve-db", {"cve-db.jsonl": line + "\n"}))
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "nvd.json")
        with open(src, "w") as fh:
            json.dump([{"cve": "CVE-2099-0077", "product": "nginx", "affected": ["1.0"]}], fh)

        def v1(version: str, made: str) -> None:
            out = os.path.join(tmp, f"{version}.riftbundle")
            bundle_mod.pack({"nvd_cve": src}, version, defpack.dev_signer(), out, made)
            with open(out, "rb") as fh:
                r = admin.post("/api/system/bundles", files={"file": ("b", fh, "application/gzip")})
            assert r.status_code == 201, r.text

        v1("2026.10.27", "2026-10-27")
        db.expire_all()
        assert cve_feed.load_active(db).entries[0]["cve"] == "CVE-2099-0001"
        v1("2026.11.05", "2026-11-05")
        db.expire_all()
        assert cve_feed.load_active(db).entries[0]["cve"] == "CVE-2099-0077"


# ── Reading definitions ──────────────────────────────────────────────────────


def test_definitions_ignore_fields_this_engine_does_not_know(tmp_path) -> None:
    (tmp_path / "h.yaml").write_text(
        defpack.header_rules({"header": CSP, "i18n": {"id": {"description": "x"}}, "kev": True})
    )
    parsed = defs.parse_dir("web-rules", str(tmp_path))
    assert [r.rule.header for r in parsed.header_rules] == [CSP]
    (tmp_path / "h2.yaml").write_text(
        defpack.header_rules({"header": CSP}).replace(
            "web-rules/security-headers", "web-rules/again"
        )
    )
    with pytest.raises(defs.DefinitionError, match="defined twice"):
        defs.parse_dir("web-rules", str(tmp_path))


def test_engine_versions_compare_by_number() -> None:
    assert package_mod.engine_supports("0.1.0", "0.1")
    assert not package_mod.engine_supports("0.1.0", "0.2.0")
    assert not package_mod.engine_supports("1.10.0", "1.0.0", "1.9.0")
