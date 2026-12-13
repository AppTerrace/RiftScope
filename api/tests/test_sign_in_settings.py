"""What a login may carry beside its kind, as it is saved, shown and planned
for: a client certificate, a signing rule, a refresh address, Digest
credentials, a code a person types.

Every secret of these is stored encrypted, comes back from no route, is
masked for a model as the others are, and makes a waiting plan stale when it
changes. And a plan says where an engine or the scan's browser is not given
what the scan's own client has.
"""

from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import select, text

from app.ai import redaction as ai_redaction
from app.config import get_settings
from app.crypto import decrypt_json, encrypt_json
from app.enums import (
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    TargetAuthKind,
    TargetType,
)
from app.enums import TestClass as _TC
from app.models import AuditLog, Scan, Target, TargetIdentity
from app.rbac import Role
from app.scanning import client_cert, plan_basis, render, runner, transport
from app.scanning import settings as scan_settings
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.engines import EngineResult
from app.scanning.planner import build_plan, login_requests

from .sign_in_standins import Asked, Authority, Standin, client, context
from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

SIGNING = {
    "algorithm": "hmac-sha256",
    "parts": ["method", "path", "timestamp"],
    "separator": "newline",
    "header": "X-Signature",
    "timestamp_header": "X-Timestamp",
    "secret": "k9-signing-secret-7f3a",
}


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


@pytest.fixture(scope="module")
def authority() -> Authority:
    return Authority()


@pytest.fixture(scope="module")
def mira(authority):
    return authority.issue("mira")


@pytest.fixture
def admin(make_user, login):
    user = make_user(Role.ADMIN, email="admin@example.test")
    login(user)
    return user


def _stored(db, target) -> dict:
    db.expire_all()
    row = db.get(Target, target.id)
    return decrypt_json(row.auth_secret_enc)


def _everything(db) -> str:
    """Every row of what a login is kept and written about in, as text."""
    out = []
    for table in ("targets", "target_identities", "audit_log"):
        out.append(
            db.execute(
                text(f"SELECT coalesce(string_agg(t::text, ' '), '') FROM {table} t")  # noqa: S608
            ).scalar_one()
        )
    return " ".join(out)


# ── a client certificate ─────────────────────────────────────────────────────


def test_a_certificate_is_kept_encrypted_and_only_described(
    client, db, admin, make_target, mira
) -> None:
    target = make_target(ready=True)
    address = f"/api/targets/{target.id}/auth"
    saved = client.put(
        address,
        json={
            "kind": "certificate",
            "client_certificate": {"certificate": mira.certificate, "key": mira.key},
        },
    )
    assert saved.status_code == 200, saved.text
    shown = saved.json()["config"]["client_certificate"]
    assert shown["subject"] == "CN=mira" and shown["issuer"] == "CN=RiftScope test CA"
    assert len(shown["sha256"]) == 64 and shown["not_after"]
    # Neither the key nor the certificate's text comes back, from either route.
    body = "".join(line for line in mira.key.splitlines() if "-----" not in line)
    for answer in (saved.text, client.get(address).text):
        assert body not in answer and "PRIVATE KEY" not in answer
        assert "BEGIN CERTIFICATE" not in answer
    # They are in the encrypted secret, and in no column as they are.
    assert _stored(db, target)["client_key"] == mira.key.strip()
    assert body[:40] not in _everything(db)
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "target.auth.update")).one()
    assert "client_certificate" in entry.details["config_fields"]


def test_an_edit_keeps_the_stored_certificate_and_leaving_it_out_removes_it(
    client, db, admin, make_target, mira, authority
) -> None:
    target = make_target(ready=True)
    address = f"/api/targets/{target.id}/auth"
    first = {
        "kind": "header",
        "secret": "Bearer tok-12345678",
        "client_certificate": {"certificate": mira.certificate, "key": mira.key},
    }
    assert client.put(address, json=first).status_code == 200
    # The kind changes, the certificate is not sent again: it stands.
    kept = client.put(
        address, json={"kind": "cookie", "secret": "sid=abcdefgh1234", "client_certificate": {}}
    )
    assert kept.status_code == 200, kept.text
    assert kept.json()["config"]["client_certificate"]["subject"] == "CN=mira"
    assert _stored(db, target)["client_key"] == mira.key.strip()
    # Left out: the login has none any more.
    gone = client.put(address, json={"kind": "cookie", "secret": "sid=abcdefgh1234"})
    assert "client_certificate" not in gone.json()["config"]
    assert "client_key" not in _stored(db, target)
    # Asked to keep one where none is stored.
    none = client.put(
        address, json={"kind": "cookie", "secret": "sid=abcdefgh1234", "client_certificate": {}}
    )
    assert none.status_code == 422 and "certificate and its key are required" in none.text
    # A key that is not the certificate's is refused when it is saved.
    other = authority.issue("omar")
    wrong = client.put(
        address,
        json={
            "kind": "certificate",
            "client_certificate": {"certificate": mira.certificate, "key": other.key},
        },
    )
    assert wrong.status_code == 422 and "not this certificate's" in wrong.text
    alone = client.put(address, json={"kind": "certificate"})
    assert alone.status_code == 422


def test_a_further_account_has_a_certificate_of_its_own(
    client, db, admin, make_target, mira
) -> None:
    target = make_target(ready=True)
    made = client.post(
        f"/api/targets/{target.id}/identities", json={"label": "auditor", "rank": 10}
    )
    assert made.status_code == 201, made.text
    address = f"/api/targets/{target.id}/identities/{made.json()['id']}"
    saved = client.put(
        address,
        json={
            "kind": "certificate",
            "client_certificate": {"certificate": mira.certificate, "key": mira.key},
        },
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["config"]["client_certificate"]["subject"] == "CN=mira"
    assert "PRIVATE KEY" not in saved.text and "PRIVATE KEY" not in client.get(address).text
    db.expire_all()
    identity = db.scalars(select(TargetIdentity)).one()
    assert decrypt_json(identity.auth_secret_enc)["client_key"] == mira.key.strip()


# ── a signing rule, a refresh address, Digest, a person's code ───────────────


def test_a_signing_rule_is_stored_as_the_menu_reads_it_and_its_secret_kept(
    client, db, admin, make_target
) -> None:
    target = make_target(ready=True)
    address = f"/api/targets/{target.id}/auth"
    body = {"kind": "api_key", "name": "X-Key-Id", "secret": "key-id-0042", "signing": SIGNING}
    saved = client.put(address, json=body)
    assert saved.status_code == 200, saved.text
    rule = saved.json()["config"]["signing"]
    assert rule["parts"] == ["method", "path", "timestamp"] and rule["encoding"] == "hex"
    assert "secret" not in rule and "key" not in rule
    assert SIGNING["secret"] not in saved.text + client.get(address).text
    assert SIGNING["secret"] not in _everything(db)
    assert _stored(db, target)["signing_secret"] == SIGNING["secret"]
    # An edit of the rule without the secret keeps it.
    edit = {**body, "signing": {**{k: v for k, v in SIGNING.items() if k != "secret"}}}
    edit["signing"]["encoding"] = "base64"
    again = client.put(address, json=edit)
    assert again.status_code == 200 and again.json()["config"]["signing"]["encoding"] == "base64"
    assert _stored(db, target)["signing_secret"] == SIGNING["secret"]
    # A rule that would send the secret itself is refused, and so is one off the menu.
    leaking = {**body, "signing": {**SIGNING, "prefix": f"Key {SIGNING['secret']} "}}
    refused = client.put(address, json=leaking)
    assert refused.status_code == 422 and "would send the signing secret itself" in refused.text
    assert SIGNING["secret"] not in refused.text
    off_menu = client.put(address, json={**body, "signing": {**SIGNING, "algorithm": "md5"}})
    assert off_menu.status_code == 422
    unsigned = client.put(address, json={**body, "signing": {**SIGNING, "parts": []}})
    assert unsigned.status_code == 422 and "at least one part" in unsigned.text
    # Left out: no rule, and no secret kept for one.
    plain = client.put(address, json={"kind": "api_key", "name": "X-Key-Id"})
    assert "signing" not in plain.json()["config"]
    assert "signing_secret" not in _stored(db, target)


def test_a_refresh_token_is_a_secret_like_the_others(
    client, db, admin, make_target, name_sign_in_hosts
) -> None:
    target = make_target(ready=True)
    # The record names the host first (tests/test_sign_in_hosts.py).
    name_sign_in_hosts(target.project, "login.example.test")
    address = f"/api/targets/{target.id}/auth"
    body = {
        "kind": "header",
        "secret": "Bearer tok-12345678",
        "refresh_url": "https://api.example.test/oauth/token",
        "refresh_fields": {"client_id": "web"},
        "refresh_token": "rt-abcdef123456",
    }
    saved = client.put(address, json=body)
    assert saved.status_code == 200, saved.text
    config = saved.json()["config"]
    assert config["refresh_url"].endswith("/oauth/token") and config["refresh_token_set"] is True
    assert config["refresh_fields"] == {"client_id": "web"}
    assert "rt-abcdef123456" not in saved.text + client.get(address).text
    assert "rt-abcdef123456" not in _everything(db)
    # Kept when an edit does not send it; gone with "" — which a pasted header
    # cannot be renewed without, and says so.
    kept = client.put(address, json={k: v for k, v in body.items() if k != "refresh_token"})
    assert kept.status_code == 200 and _stored(db, target)["refresh_token"] == "rt-abcdef123456"
    emptied = client.put(address, json={**body, "refresh_token": ""})
    assert emptied.status_code == 422 and "paste the one that was issued" in emptied.text
    # Somewhere else than the target: only at a host the settings name.
    elsewhere = {**body, "refresh_url": "https://login.example.test/token"}
    named = client.put(address, json={**elsewhere, "sign_in_hosts": ["login.example.test"]})
    assert named.status_code == 200 and named.json()["config"]["sign_in_hosts"]
    hosts_alone = client.put(
        address,
        json={"kind": "header", "secret": "Bearer x", "sign_in_hosts": ["login.example.test"]},
    )
    assert "sign_in_hosts" not in hosts_alone.json()["config"]


def test_digest_and_a_code_a_person_types_are_saved(client, db, admin, make_target) -> None:
    target = make_target(ready=True)
    address = f"/api/targets/{target.id}/auth"
    digest = client.put(address, json={"kind": "digest", "username": "mira", "secret": "pw-12345"})
    assert digest.status_code == 200, digest.text
    assert digest.json()["config"]["username"] == "mira" and "pw-12345" not in digest.text
    assert client.put(address, json={"kind": "digest", "secret": "pw"}).status_code == 422
    form = {
        "kind": "form",
        "login_url": "https://api.example.test/login",
        "username": "mira",
        "secret": "pw-12345",
        "totp_field": "otp",
        "code_source": "person",
    }
    by_person = client.put(address, json=form)
    assert by_person.status_code == 200, by_person.text
    assert by_person.json()["config"]["code_source"] == "person"
    assert "totp_secret" not in _stored(db, target)  # none is asked for, none is kept
    unnamed = client.put(address, json={**form, "totp_field": ""})
    assert unnamed.status_code == 422 and "name the field" in unnamed.text
    browser = client.put(
        address,
        json={
            "kind": "browser",
            "login_url": "https://api.example.test/login",
            "username": "mira",
            "secret": "pw-12345",
            "code_source": "person",
        },
    )
    assert browser.status_code == 200, browser.text
    assert browser.json()["config"]["code_source"] == "person"


def test_a_test_login_does_not_wait_for_a_person(client, db, admin, make_project, monkeypatch):
    """*Test login* is answered at once: a login that needs a person says so."""
    from .test_auth_scan import _ready_target

    standin = Standin(
        lambda asked: (
            (200, {}, '<form method="post" action="/code"><input name="otp"></form>')
            if asked.method == "POST"
            else (
                200,
                {},
                '<form method="post"><input name="username">'
                '<input type="password" name="password"></form>',
            )
        )
    )
    try:
        target = _ready_target(db, make_project, standin.port)
        base = f"http://localhost:{standin.port}"
        client.put(
            f"/api/targets/{target.id}/auth",
            json={
                "kind": "form",
                "login_url": f"{base}/login",
                "username": "mira",
                "secret": "pw-12345",
                "totp_field": "otp",
                "code_source": "person",
            },
        )
        tried = client.post(f"/api/targets/{target.id}/auth/test").json()
        assert tried["ok"] is False and "needs a code a person types" in tried["detail"]
    finally:
        standin.stop()


# ── masked for a model, and a waiting plan goes stale ────────────────────────


def test_every_new_secret_is_masked_for_a_model_as_the_others_are(
    client, db, admin, make_target, authority
) -> None:
    locked = authority.issue("locked", passphrase="open-sesame-42")
    target = make_target(ready=True)
    saved = client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "header",
            "secret": "Bearer tok-12345678",
            "refresh_url": "https://api.example.test/oauth/token",
            "refresh_token": "rt-abcdef123456",
            "signing": SIGNING,
            "client_certificate": {
                "certificate": locked.certificate,
                "key": locked.key,
                "passphrase": "open-sesame-42",
            },
        },
    )
    assert saved.status_code == 200, saved.text
    made = client.post(f"/api/targets/{target.id}/identities", json={"label": "auditor"})
    client.put(
        f"/api/targets/{target.id}/identities/{made.json()['id']}",
        json={"kind": "digest", "username": "omar", "secret": "digest-passw0rd"},
    )
    db.expire_all()
    scrub = ai_redaction.credential_scrubber(db, target.project_id)
    key_body = "".join(line for line in locked.key.splitlines() if "-----" not in line)
    for secret in (
        "tok-12345678",
        "rt-abcdef123456",
        SIGNING["secret"],
        "open-sesame-42",
        key_body,
        "digest-passw0rd",
    ):
        assert scrub(f"it said {secret} there") == "it said [REDACTED:credential] there", secret
    # Twin: what is not a secret is left readable.
    assert scrub("the subject is CN=locked, user omar") == "the subject is CN=locked, user omar"


@pytest.mark.parametrize("what", ["signing secret", "client certificate", "refresh token"])
def test_a_plan_goes_stale_when_a_secret_it_rests_on_changes(
    what, client, db, admin, make_target, authority, mira
) -> None:
    target = make_target(ready=True)
    address = f"/api/targets/{target.id}/auth"
    body = {
        "kind": "header",
        "secret": "Bearer tok-12345678",
        "refresh_url": "https://api.example.test/oauth/token",
        "refresh_token": "rt-abcdef123456",
        "signing": SIGNING,
        "client_certificate": {"certificate": mira.certificate, "key": mira.key},
    }
    assert client.put(address, json=body).status_code == 200
    planned = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "quick", "intensity": "safe"}
    )
    assert planned.status_code == 201, planned.text
    scan_id = planned.json()["id"]
    before = planned.json()["plan"][plan_basis.KEY]
    # The fingerprint holds when the login changed, never anything of a secret.
    assert set(before["credentials"]) == {"kind", "changed_at"}
    other = authority.issue("mira")
    change = {
        "signing secret": {"signing": {**SIGNING, "secret": "another-secret-0001"}},
        "client certificate": {
            "client_certificate": {"certificate": other.certificate, "key": other.key}
        },
        "refresh token": {"refresh_token": "rt-another-000001"},
    }[what]
    assert client.put(address, json={**body, **change}).status_code == 200
    db.expire_all()
    scan = db.get(Scan, uuid.UUID(scan_id))
    assert plan_basis.changed_since_planned(scan, plan_basis.Basis(db)) == ["credentials"]
    refused = client.post(f"/api/scans/{scan_id}/approve", json={})
    assert refused.status_code == 409, refused.text
    assert "the target's credentials" in refused.text


def test_a_plan_that_asks_as_accounts_goes_stale_with_an_accounts_secret(
    client, db, admin, make_target
) -> None:
    target = make_target(ready=True)
    client.put(f"/api/targets/{target.id}/auth", json={"kind": "cookie", "secret": "sid=abcdefgh"})
    made = client.post(f"/api/targets/{target.id}/identities", json={"label": "auditor"})
    address = f"/api/targets/{target.id}/identities/{made.json()['id']}"
    body = {"kind": "api_key", "name": "X-Key-Id", "secret": "key-id-0042", "signing": SIGNING}
    assert client.put(address, json=body).status_code == 200
    db.expire_all()
    classes = ["access_matrix"]
    before = plan_basis.fingerprint(db, db.get(Target, target.id), classes)
    assert before["accounts"][0]["label"] == "auditor"
    again = {**body, "signing": {**SIGNING, "secret": "another-secret-0001"}}
    assert client.put(address, json=again).status_code == 200
    db.expire_all()
    now = plan_basis.fingerprint(db, db.get(Target, target.id), classes)
    assert plan_basis.changed_parts(before, now) == ["accounts"]


# ── what a plan says ─────────────────────────────────────────────────────────


def _planned(kind, config, accounts=(), **options) -> list[str]:
    target = SimpleNamespace(
        id="t",
        type=TargetType.WEB_APP,
        base_url="https://app.test/",
        hostname="app.test",
        auth_kind=kind,
        auth_config=config,
    )
    return build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, target, [], accounts=accounts, **options
    ).notes


def test_a_plan_says_what_the_login_carries_and_who_is_not_given_it() -> None:
    described = {"client_certificate": {"subject": "CN=mira"}}
    with_engines = {"use_nuclei": True, "nuclei_available": True}
    notes = " ".join(_planned(TargetAuthKind.CERTIFICATE, described, **with_engines))
    assert "Client certificate: every connection" in notes and "CN=mira" in notes
    assert "NUCLEI NOT RUN" in notes and "partial" in notes
    assert "NOT RUN" not in " ".join(_planned(TargetAuthKind.CERTIFICATE, described))
    signed = {"name": "X-Key-Id", "signing": {"parts": ["method"]}, "logged_in_url": "/me"}
    notes = " ".join(_planned(TargetAuthKind.API_KEY, signed, **with_engines))
    assert "Signed requests" in notes and "Nuclei run without the signature" in notes
    notes = " ".join(_planned(TargetAuthKind.DIGEST, {"username": "mira"}, **with_engines))
    assert "Digest: the scan answers" in notes and "Nuclei run without the Digest" in notes
    assert "NO LOGGED-IN CHECK" not in notes
    renewed = {"refresh_url": "https://app.test/oauth/token", "logged_in_url": "/me"}
    assert "Token renewal" in " ".join(_planned(TargetAuthKind.HEADER, renewed))
    person = {"login_url": "https://app.test/login", "totp_field": "otp", "code_source": "person"}
    notes = " ".join(_planned(TargetAuthKind.FORM, person))
    minutes = round(get_settings().sign_in_code_wait_seconds / 60)
    assert "A PERSON IS NEEDED AT THE SIGN-IN: the scan's own account" in notes
    assert f"up to {minutes} minute(s)" in notes and "scheduled scan" in notes
    account = SimpleNamespace(
        label="auditor", rank=10, auth_kind=TargetAuthKind.BROWSER, auth_config=person
    )
    assert "'auditor'" in " ".join(_planned(TargetAuthKind.HEADER, {}, accounts=[account]))
    # Twin: a login that carries none of it says none of it.
    plain = " ".join(_planned(TargetAuthKind.FORM, {"login_url": "https://app.test/login"}))
    for said in ("Client certificate", "Signed requests", "Digest", "Token renewal", "A PERSON"):
        assert said not in plain


def test_a_plans_estimate_allows_for_the_challenge_and_the_renewals() -> None:
    def target(kind, config):
        return SimpleNamespace(auth_kind=kind, auth_config=config)

    assert login_requests(target(TargetAuthKind.DIGEST, {"username": "mira"})) > 0
    assert login_requests(target(TargetAuthKind.CERTIFICATE, {})) == 0
    plain = login_requests(target(TargetAuthKind.HEADER, {"logged_in_url": "/me"}))
    renewed = login_requests(
        target(TargetAuthKind.HEADER, {"logged_in_url": "/me", "refresh_url": "https://x/t"})
    )
    assert renewed > plain


# ── the engines and the scan's browser ───────────────────────────────────────


class _Engine:
    engine = ScanEngine.NUCLEI

    def __init__(self) -> None:
        self.ran = 0

    def is_available(self) -> bool:
        return True

    def run(self, base_url, proxy_url, **kwargs):
        self.ran += 1
        return EngineResult(ScanEngine.NUCLEI, True, [], "5 templates run", 40)


def _certificate_target(db, make_project, standin, pem) -> Target:
    target = _ready_scannable_target(db, make_project, standin.port)
    target.base_url = f"https://localhost:{standin.port}"
    target.scan_settings = {"accept_invalid_certificate": True}
    target.auth_kind = TargetAuthKind.CERTIFICATE
    target.auth_config = {"client_certificate": client_cert.describe(pem.certificate)}
    target.auth_secret_enc = encrypt_json(
        {"client_certificate": pem.certificate, "client_key": pem.key}
    )
    db.commit()
    return target


def test_an_engine_is_not_started_against_a_target_that_asks_for_a_certificate(
    db, make_project, monkeypatch, authority, mira
) -> None:
    engine = _Engine()
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, engine)
    standin = Standin(lambda asked: (200, {}, f"hello {asked.presented}"), authority, "required")
    try:
        target = _certificate_target(db, make_project, standin, mira)
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.PASSIVE,
            target,
            use_nuclei=True,
            nuclei_available=True,
            settings=scan_settings.ScanSettings(rate_passive=50),
        )
        assert any("NUCLEI NOT RUN" in note for note in plan.notes)
        scan = _approved_scan(db, target, plan)
        runner.execute(db, scan)
        db.commit()
        # The scan's own requests presented the certificate…
        assert standin.asked and {a.presented for a in standin.asked} == {"mira"}
        # …and the engine was never started, which the scan says, and is partial for.
        assert engine.ran == 0
        entry = scan.engines["nuclei"]
        assert entry["detail"].startswith("not run — this target's connections present a client")
        assert scan.status == ScanStatus.COMPLETED and scan.partial_reason
        assert "nuclei" in scan.partial_reason
    finally:
        standin.stop()


def test_an_engine_runs_as_before_against_a_target_without_one(
    db, make_project, monkeypatch
) -> None:
    """Twin: no certificate, and the engine is started."""
    engine = _Engine()
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, engine)
    standin = Standin(lambda asked: (200, {}, "hello"))
    try:
        target = _ready_scannable_target(db, make_project, standin.port)
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.PASSIVE,
            target,
            use_nuclei=True,
            nuclei_available=True,
            settings=scan_settings.ScanSettings(rate_passive=50),
        )
        assert not any("NOT RUN" in note for note in plan.notes)
        scan = _approved_scan(db, target, plan)
        runner.execute(db, scan)
        db.commit()
        assert engine.ran == 1 and scan.engines["nuclei"]["detail"].startswith("5 templates run")
    finally:
        standin.stop()


def test_a_retest_does_not_call_a_finding_fixed_by_an_engine_that_had_no_certificate(
    mira, monkeypatch
) -> None:
    """Nuclei, run again for one finding, would reach nothing without the
    certificate: the retest is inconclusive, not "fixed", and Nuclei is not
    started."""
    from app.scanning import retest

    class Started(Exception):
        """Nuclei was started for the finding."""

    def nuclei(*args, **kwargs):
        raise Started

    monkeypatch.setattr(retest.nuclei_retest, "run", nuclei)

    def session(secret: dict) -> AuthSession:
        spec = build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={},
            secret={"header_value": "Bearer tok-12345678", **secret},
        )
        return AuthSession(spec, "https://app.example.test")

    def again(auth: AuthSession) -> bool:
        return retest._retest_nuclei(
            None,
            None,
            SimpleNamespace(id=uuid.uuid4()),
            None,
            auth,
            SimpleNamespace(
                rate_active=4.0, nuclei_rate_limit=10, request_timeout_seconds=5.0, user_agent="t"
            ),
            SimpleNamespace(
                cap_rate=lambda rate: rate,
                cap_engine_rate=lambda rate: rate,
                extra_headers={},
                excluded_paths=(),
            ),
            release=False,
            sent=None,
        )

    held = {"client_certificate": mira.certificate, "client_key": mira.key}
    with pytest.raises(retest.RetestInconclusive, match="client certificate"):
        again(session(held))
    # Twin: the same retest without a certificate starts Nuclei.
    with pytest.raises(Started):
        again(session({}))


def test_an_engines_coverage_says_what_it_ran_without(monkeypatch) -> None:
    from datetime import UTC, datetime, timedelta

    from app.scanning.policy import EgressContext

    now = datetime.now(UTC)
    ctx = EgressContext(
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_ports=frozenset({9}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
    )
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, _Engine())

    def detail(session) -> str:
        _raw, report = runner._run_engines(
            [_TC.NUCLEI], "http://127.0.0.1:9", ctx, halt_check=lambda: False, auth=session
        )
        return report["nuclei"]["detail"]

    digest = AuthSession(
        build_auth_spec(
            kind=TargetAuthKind.DIGEST, config={"username": "mira"}, secret={"password": "pw-1"}
        ),
        "http://127.0.0.1:9",
    )
    assert "run without this target's Digest credentials" in detail(digest)
    signed = AuthSession(
        build_auth_spec(
            kind=TargetAuthKind.API_KEY,
            config={
                "name": "X-Key-Id",
                "signing": {k: v for k, v in SIGNING.items() if k != "secret"},
            },
            secret={"key": "key-id-0042", "signing_secret": SIGNING["secret"]},
        ),
        "http://127.0.0.1:9",
    )
    assert "run without the signature" in detail(signed)
    plain = AuthSession(
        build_auth_spec(
            kind=TargetAuthKind.HEADER, config={}, secret={"header_value": "Bearer tok-12345678"}
        ),
        "http://127.0.0.1:9",
    )
    assert detail(plain) == "5 templates run"


@pytest.fixture
def chromium(monkeypatch) -> None:
    if not render.available():
        pytest.skip("Node is not installed: the scan's browser is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)


def test_the_scans_browser_presents_the_certificate_too(chromium, authority, mira) -> None:
    """A page the scan's browser opens, and the script the page loads, both
    reach a target that takes no connection without the certificate — and the
    key is in no file of the browser's."""

    def app(asked: Asked):
        if asked.path == "/app.js":
            return 200, {"Content-Type": "text/javascript"}, "document.title = 'ran';"
        page = (
            f"<html><body><p>hello {asked.presented}</p>"
            '<a href="/reports">reports</a><script src="/app.js"></script></body></html>'
        )
        return 200, {"Content-Type": "text/html"}, page

    standin = Standin(app, authority, "required")
    base = f"https://127.0.0.1:{standin.port}"
    try:
        spec = build_auth_spec(
            kind=TargetAuthKind.CERTIFICATE,
            config={},
            secret={"client_certificate": mira.certificate, "client_key": mira.key},
        )
        scan = client(AuthSession(spec, base), ctx=context("127.0.0.1"), timeout=8.0)
        scan.prepare()
        browser = render.Renderer(
            scan, base + "/", user_agent="RiftScope-test/1.0", verify_tls=False
        )
        try:
            browser.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        try:
            page = browser.render(base + "/")
            assert page is not None and any(u.endswith("/reports") for u in page.links)
            assert [a.path for a in standin.asked] == ["/", "/app.js"]
            assert {a.presented for a in standin.asked} == {"mira"}
            # The configuration the browser's process read from disk holds no key.
            work = os.path.dirname(browser._proc.args[2])  # type: ignore[union-attr]
            body = "".join(line for line in mira.key.splitlines() if "-----" not in line)
            for root, _dirs, files in os.walk(work):
                for name in files:
                    try:
                        with open(os.path.join(root, name), errors="replace") as fh:
                            assert body[:40] not in fh.read(), name
                    except OSError:
                        continue
        finally:
            browser.close()
        # Twin: a browser of a scan that was given no certificate reaches nothing.
        bare = client(None, ctx=context("127.0.0.1"), timeout=8.0)
        other = render.Renderer(bare, base + "/", user_agent="RiftScope-test/1.0", verify_tls=False)
        other.start()
        try:
            before = len(standin.asked)
            shown = other.render(base + "/")
            assert len(standin.asked) == before
            assert shown is None or not shown.links
        finally:
            other.close()
    finally:
        standin.stop()
