"""RiftScope's own SAML sign-in (app/saml.py, app/routers/saml.py), against a
stand-in identity provider that signs with a test key (tests/saml_idp.py).
Each way an answer can be wrong has its test, beside the answers that are
right."""

import re
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from lxml import etree
from sqlalchemy import select

from app import saml, second_factor, sign_in_settings, totp
from app.config import get_settings
from app.main import create_app
from app.models import AuditLog, User
from app.rbac import Role
from tests import saml_idp as idp
from tests.conftest import PASSWORD

SP_, S_, DS_ = f"{{{idp.SAMLP}}}", f"{{{idp.SAML}}}", f"{{{idp.DS}}}"


@pytest.fixture
def saml_on(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "saml_idp_entity_id", idp.ENTITY_ID)
    monkeypatch.setattr(s, "saml_idp_sso_url", idp.SSO_URL)
    monkeypatch.setattr(s, "saml_idp_certificate", idp.keys().cert_pem)


def _browser() -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    return c


def _start(client: TestClient) -> str:
    """Begin a sign-in in this browser; the id of the request it made."""
    r = client.get("/api/auth/saml/login", follow_redirects=False)
    assert r.status_code == 303, r.text
    return idp.read_request(r.headers["location"]).get("ID")


def _answer(request_id: str | None, **kw) -> idp.Answer:
    kw.setdefault("acs", saml.acs_url())
    kw.setdefault("audience", saml.sp_entity_id())
    return idp.Answer(request_id=request_id, **kw)


def _post(client: TestClient, document) -> object:
    return client.post(
        "/api/auth/saml/acs",
        data={"SAMLResponse": idp.encode(document)},
        follow_redirects=False,
    )


def _error(response) -> str:
    return parse_qs(urlsplit(response.headers["location"]).query).get("error", [""])[0]


def _signed_in(client: TestClient) -> bool:
    return client.get("/api/auth/me").status_code == 200


def _logins(db) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == "auth.login")))


@pytest.fixture
def ana(make_user) -> User:
    return make_user(Role.TESTER, email="ana@example.test")


# ── Step 1 and the metadata ─────────────────────────────────────────────────


def test_the_request_is_one_the_provider_can_answer(client, saml_on) -> None:
    r = client.get("/api/auth/saml/login", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith(f"{idp.SSO_URL}?SAMLRequest=")
    request = idp.read_request(r.headers["location"])
    assert request.tag == f"{SP_}AuthnRequest" and request.get("Version") == "2.0"
    assert request.get("ID").startswith("_") and len(request.get("ID")) > 30
    assert request.get("Destination") == idp.SSO_URL
    assert request.get("AssertionConsumerServiceURL") == saml.acs_url()
    assert request.get("ProtocolBinding") == saml.HTTP_POST
    assert request.find(f"{S_}Issuer").text == saml.sp_entity_id()
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{saml.STATE_COOKIE}=") and "HttpOnly" in cookie
    assert "Path=/api/auth/saml" in cookie


def test_the_state_cookie_comes_back_from_another_site_only_over_https(
    client, saml_on, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "cookie_secure", True)
    cookie = client.get("/api/auth/saml/login", follow_redirects=False).headers["set-cookie"]
    assert "SameSite=none" in cookie and "Secure" in cookie


def test_metadata_names_riftscope_and_its_address(client) -> None:
    r = client.get("/api/auth/saml/metadata")
    assert r.status_code == 200 and r.headers["content-type"].startswith(
        "application/samlmetadata+xml"
    )
    entity = etree.fromstring(r.content)
    md = "{urn:oasis:names:tc:SAML:2.0:metadata}"
    assert entity.get("entityID") == saml.sp_entity_id() == saml.metadata_url()
    acs = entity.find(f"{md}SPSSODescriptor/{md}AssertionConsumerService")
    assert acs.get("Binding") == saml.HTTP_POST and acs.get("Location") == saml.acs_url()
    assert entity.find(f"{md}SPSSODescriptor").get("WantAssertionsSigned") == "true"


def test_switched_off_saml_answers_nothing(client) -> None:
    assert client.get("/api/auth/saml/login", follow_redirects=False).status_code == 404
    assert client.post("/api/auth/saml/acs", data={"SAMLResponse": "x"}).status_code == 404


def test_a_compose_file_leaves_unset_saml_settings_blank() -> None:
    """``${RS_SAML_IDP_CERTIFICATE:-}`` arrives as an empty string: no
    provider, and the usual attribute names, not none."""
    from app.config import Settings

    s = Settings(
        saml_idp_entity_id="",
        saml_idp_sso_url=" ",
        saml_idp_certificate="",
        saml_email_attributes="",
        saml_name_attributes="",
        _env_file=None,
    )
    assert not s.saml_enabled
    assert s.saml_email_attributes is None and s.saml_name_attributes is None


def test_the_compose_files_hand_the_sign_in_settings_to_the_api() -> None:
    """A variable in .env reaches a container only where the compose file
    names it."""
    import pathlib

    import yaml

    names = (
        "RS_SAML_IDP_ENTITY_ID",
        "RS_SAML_IDP_SSO_URL",
        "RS_SAML_IDP_CERTIFICATE",
        "RS_SAML_SP_ENTITY_ID",
        "RS_SAML_PROVIDER_NAME",
        "RS_SAML_EMAIL_ATTRIBUTES",
        "RS_SAML_NAME_ATTRIBUTES",
        "RS_SAML_AUTO_PROVISION",
        "RS_SAML_DEFAULT_ROLE",
        "RS_REQUIRE_SECOND_FACTOR",
        "RS_SECOND_FACTOR_ROLES",
        "RS_STEP_UP_MINUTES",
        # The groups claim of some OpenID Connect providers needs a scope of its own.
        "RS_OIDC_SCOPES",
    )
    root = pathlib.Path(__file__).resolve().parents[2]
    for path in ("compose.yaml", "deploy/docker-compose.coolify.yml"):
        env = yaml.safe_load((root / path).read_text())["services"]["api"]["environment"]
        for name in names:
            assert f"${{{name}:-" in str(env.get(name)), f"{path}: {name}"
    example = (root / ".env.example").read_text()
    for name in ("RS_SAML_IDP_ENTITY_ID", "RS_SAML_IDP_CERTIFICATE", "RS_REQUIRE_SECOND_FACTOR"):
        assert name in example, name
    # A new installation requires a second factor of the people who run scans
    # and manage it; the compose files leave it empty for one from before.
    assert re.search(r"^RS_SECOND_FACTOR_ROLES=Admin,Lead,Tester$", example, re.MULTILINE)


# ── Answers that are right ──────────────────────────────────────────────────


@pytest.mark.parametrize("where", ["assertion", "response", "both"])
def test_a_signed_answer_signs_in(client, saml_on, ana, db, where) -> None:
    rid = _start(client)
    r = _post(client, _answer(rid).signed(where))
    assert r.status_code == 303 and r.headers["location"].endswith("/"), r.headers["location"]
    assert _signed_in(client) and client.get("/api/auth/me").json()["email"] == ana.email
    db.expire_all()
    linked = db.get(User, ana.id)
    assert (linked.saml_issuer, linked.saml_subject) == (idp.ENTITY_ID, "ana@example.test")
    assert client.get("/api/auth/me").json()["sso_linked"] is True
    (entry,) = _logins(db)
    assert entry.details == {"method": "saml"} and entry.actor_id == ana.id
    link = db.scalars(select(AuditLog).where(AuditLog.action == "user.sso_link")).one()
    assert link.details["via"] == "saml"
    # The state is spent with the answer.
    assert saml.STATE_COOKIE in r.headers["set-cookie"]


def test_a_linked_account_signs_in_by_its_name_id(client, saml_on, make_user) -> None:
    user = make_user(
        Role.LEAD,
        email="lead@example.test",
        saml_issuer=idp.ENTITY_ID,
        saml_subject="opaque-7",
    )
    rid = _start(client)
    r = _post(client, _answer(rid, name_id="opaque-7", name_id_format=idp.PERSISTENT).signed())
    assert r.status_code == 303 and _signed_in(client)
    assert client.get("/api/auth/me").json()["id"] == str(user.id)


def test_times_a_minute_off_are_still_taken(client, saml_on, ana) -> None:
    rid = _start(client)
    late = _answer(
        rid,
        not_on_or_after=timedelta(seconds=-30),
        confirmation_until=timedelta(seconds=-30),
    )
    assert _post(client, late.signed()).headers["location"].endswith("/")
    assert _signed_in(client)


def test_a_second_certificate_is_taken_while_the_provider_changes_its_own(
    client, saml_on, ana, monkeypatch
) -> None:
    both = idp.keys().cert_pem + idp.keys("next idp").cert_pem
    monkeypatch.setattr(get_settings(), "saml_idp_certificate", both)
    rid = _start(client)
    r = _post(client, _answer(rid).signed(signer_keys=idp.keys("next idp")))
    assert r.headers["location"].endswith("/") and _signed_in(client)


# ── Answers that are wrong ──────────────────────────────────────────────────


def _refused(client, db, response) -> None:
    assert response.status_code == 303
    assert _error(response) == "saml_failed", response.headers["location"]
    assert not _signed_in(client)
    assert _logins(db) == []


# (what the answer gets, signed over, signed with whose key, with which algorithm)
WRONG = {
    "unsigned": ({}, "none", None, {}),
    "signed with another key": ({}, "assertion", "another idp", {}),
    "signed with SHA-1": ({}, "assertion", None, {"algorithm": "rsa-sha1", "digest": "sha1"}),
    "expired": (
        {"not_on_or_after": timedelta(minutes=-5), "confirmation_until": timedelta(minutes=-5)},
        "assertion",
        None,
        {},
    ),
    "confirmation expired": ({"confirmation_until": timedelta(minutes=-5)}, "assertion", None, {}),
    "not valid yet": ({"not_before": timedelta(minutes=5)}, "assertion", None, {}),
    "for another audience": (
        {"audience": "https://other-sp.example.test"},
        "assertion",
        None,
        {},
    ),
    "for another recipient": (
        {"recipient": "https://other-sp.example.test/acs"},
        "assertion",
        None,
        {},
    ),
    "for another destination": (
        {"destination": "https://other-sp.example.test/acs"},
        "response",
        None,
        {},
    ),
    "from another issuer": ({"issuer": "https://evil-idp.example.test"}, "assertion", None, {}),
    "a failed status": (
        {"status": "urn:oasis:names:tc:SAML:2.0:status:Requester"},
        "response",
        None,
        {},
    ),
    "a transient name id": ({"name_id_format": idp.TRANSIENT}, "assertion", None, {}),
    "no authentication statement": ({"authn_statement": False}, "assertion", None, {}),
    "no recipient": ({"recipient": None}, "assertion", None, {}),
}


@pytest.mark.parametrize("case", sorted(WRONG))
def test_a_wrong_answer_is_refused(client, saml_on, ana, db, case) -> None:
    answer_kw, where, signer, how = WRONG[case]
    rid = _start(client)
    keys = idp.keys(signer) if signer else None
    _refused(client, db, _post(client, _answer(rid, **answer_kw).signed(where, keys, **how)))


def _with_extension(response: etree._Element, *children: etree._Element) -> etree._Element:
    extensions = etree.Element(f"{SP_}Extensions")
    for child in children:
        extensions.append(child)
    response.insert(1, extensions)
    return response


def _signed_for_ana(rid: str, **kw) -> etree._Element:
    return idp.sign(_answer(rid, name_id="ana@example.test", **kw).assertion(signed_here=True))


def _forged(rid: str, **kw) -> etree._Element:
    return _answer(rid, name_id="admin@example.test", **kw).assertion()


def _hidden_in_extensions(rid: str) -> etree._Element:
    # The forged assertion where the assertion goes, the signed one hidden.
    return _with_extension(_answer(rid).response(_forged(rid)), _signed_for_ana(rid))


def _signature_moved_signed_one_nested(rid: str) -> etree._Element:
    # The signature moved into the forged assertion, still naming the signed
    # one, which sits inside the forged one.
    genuine = _signed_for_ana(rid)
    signature = genuine.find(f"{DS_}Signature")
    genuine.remove(signature)
    forged = _forged(rid)
    forged.insert(1, signature)
    forged.find(f"{S_}Subject").append(genuine)
    return _answer(rid).response(forged)


def _signature_moved_signed_one_aside(rid: str) -> etree._Element:
    genuine = _signed_for_ana(rid)
    signature = genuine.find(f"{DS_}Signature")
    genuine.remove(signature)
    forged = _forged(rid)
    forged.insert(1, signature)
    return _with_extension(_answer(rid).response(forged), genuine)


def _same_id_twice(rid: str) -> etree._Element:
    honest = _answer(rid, name_id="ana@example.test")
    genuine = idp.sign(honest.assertion(signed_here=True))
    forged = _forged(rid, assertion_id=honest.assertion_id)
    return _with_extension(_answer(rid).response(forged), genuine)


def _signed_response_wrapped(rid: str) -> etree._Element:
    inner = _answer(rid, name_id="ana@example.test").signed("response")
    signature = inner.find(f"{DS_}Signature")
    inner.remove(signature)
    outer = _answer(rid).response(_forged(rid))
    outer.insert(1, signature)
    return _with_extension(outer, inner)


def _second_assertion_in_signed_response(rid: str) -> etree._Element:
    whole = _answer(rid, name_id="ana@example.test").signed("response")
    whole.append(_forged(rid))
    return whole


def _forged_assertion_first(rid: str) -> etree._Element:
    return _answer(rid).response(_forged(rid), _signed_for_ana(rid))


WRAPPINGS = {
    "hidden in extensions": _hidden_in_extensions,
    "signature moved, signed one nested": _signature_moved_signed_one_nested,
    "signature moved, signed one aside": _signature_moved_signed_one_aside,
    "same id twice": _same_id_twice,
    "signed response wrapped": _signed_response_wrapped,
    "second assertion in a signed response": _second_assertion_in_signed_response,
    "forged assertion first": _forged_assertion_first,
}


@pytest.mark.parametrize("case", sorted(WRAPPINGS))
def test_signature_wrapping_is_refused(client, saml_on, ana, make_user, db, case) -> None:
    """The provider signed an assertion for Ana; each answer puts an unsigned
    assertion for an administrator where a careless reader would look."""
    make_user(Role.ADMIN, email="admin@example.test")
    rid = _start(client)
    document = WRAPPINGS[case](rid)
    with pytest.raises(saml.SamlError):
        saml.read_response(idp.encode(document), rid)
    _refused(client, db, _post(client, document))


def test_a_comment_in_the_name_id_does_not_shorten_it(client, saml_on, ana, db) -> None:
    """The provider signed an address that only begins like Ana's. A comment
    put into it after the signing (comments are not signed) must not make
    the reader see Ana's address."""
    rid = _start(client)
    document = _answer(rid, name_id="ana@example.test.evil.test").signed()
    name_id = document.find(f"{S_}Assertion/{S_}Subject/{S_}NameID")
    name_id.text = "ana@example.test"
    comment = etree.Comment("")
    comment.tail = ".evil.test"
    name_id.append(comment)
    assert saml.read_response(idp.encode(document), rid).name_id == "ana@example.test.evil.test"
    r = _post(client, document)
    assert _error(r) == "sso_not_provisioned" and not _signed_in(client)
    db.expire_all()
    assert db.get(User, ana.id).saml_subject is None


def test_a_dtd_or_an_entity_is_refused_before_it_is_read(client, saml_on, ana, db) -> None:
    rid = _start(client)
    body = etree.tostring(_answer(rid).signed())
    for prologue in (
        b'<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>',
        b'<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>',
        b'<!DOCTYPE r SYSTEM "http://169.254.169.254/latest/meta-data/">',
    ):
        with pytest.raises(saml.SamlError, match="DTD"):
            saml.read_response(idp.encode(prologue + body), rid)
    _refused(client, db, _post(client, b'<!DOCTYPE r [<!ENTITY x "y">]>' + body))


def test_an_encrypted_assertion_is_refused(client, saml_on, ana, db) -> None:
    rid = _start(client)
    answer = _answer(rid)
    encrypted = etree.Element(f"{S_}EncryptedAssertion")
    etree.SubElement(encrypted, "{http://www.w3.org/2001/04/xmlenc#}EncryptedData")
    _refused(client, db, _post(client, answer.response(encrypted)))


def test_an_answer_is_taken_once(client, saml_on, ana, db) -> None:
    rid = _start(client)
    state = client.cookies.get(saml.STATE_COOKIE)
    document = _answer(rid).signed()
    assert _post(client, document).headers["location"].endswith("/")
    # The same answer again, from a browser holding a copy of the same state.
    copy = _browser()
    copy.cookies.set(saml.STATE_COOKIE, state)
    replay = _post(copy, document)
    assert _error(replay) == "saml_failed" and not _signed_in(copy)
    # A fresh assertion for the same request is refused too: the request is spent.
    again = _browser()
    again.cookies.set(saml.STATE_COOKIE, state)
    assert _error(_post(again, _answer(rid).signed())) == "saml_failed"
    assert len(_logins(db)) == 1


def test_an_answer_for_another_browsers_request_is_refused(saml_on, ana, db) -> None:
    alice, mallory = _browser(), _browser()
    alice_rid = _start(alice)
    _start(mallory)
    document = _answer(alice_rid).signed()
    _refused(mallory, db, _post(mallory, document))
    assert _post(alice, document).headers["location"].endswith("/")
    assert _signed_in(alice)


def test_an_answer_nobody_asked_for_is_refused(client, saml_on, ana, db) -> None:
    """A provider's unsolicited answer, or one posted into a browser that
    started nothing (a sign-in forced on someone from another site)."""
    _refused(client, db, _post(client, _answer(None).signed()))
    rid = _start(_browser())
    _refused(client, db, _post(client, _answer(rid).signed()))


def test_the_answer_route_alone_goes_without_the_csrf_header(saml_on, ana) -> None:
    bare = TestClient(create_app())
    r = bare.post("/api/auth/saml/acs", data={"SAMLResponse": "eA=="}, follow_redirects=False)
    assert r.status_code == 303 and _error(r) == "saml_failed"
    login = bare.post("/api/auth/login", json={"email": ana.email, "password": PASSWORD})
    assert login.status_code == 403 and login.json()["detail"] == "Missing CSRF header"


def test_the_answer_route_takes_little(client, saml_on) -> None:
    from app import body_limit

    assert body_limit.limit_for("/api/auth/saml/acs") == 512 * 1024
    big = "A" * (600 * 1024)
    r = client.post("/api/auth/saml/acs", data={"SAMLResponse": big}, follow_redirects=False)
    assert r.status_code == 413


# ── Who the person is ───────────────────────────────────────────────────────


def test_unknown_people_get_an_account_only_where_that_is_switched_on(
    client, saml_on, db, monkeypatch
) -> None:
    rid = _start(client)
    answer = _answer(rid, name_id="new@example.test", attributes={"displayName": ["New Person"]})
    assert _error(_post(client, answer.signed())) == "sso_not_provisioned"
    monkeypatch.setattr(get_settings(), "saml_auto_provision", True)
    rid = _start(client)
    answer = _answer(rid, name_id="opaque-9", name_id_format=idp.PERSISTENT)
    answer.attributes = {"mail": ["New@Example.test"], "displayName": ["New Person"]}
    assert _post(client, answer.signed()).headers["location"].endswith("/")
    me = client.get("/api/auth/me").json()
    assert (me["email"], me["name"], me["role"]) == ("new@example.test", "New Person", "Developer")
    created = db.scalars(select(AuditLog).where(AuditLog.action == "user.create")).one()
    assert created.details["via"] == "saml_auto_provision"


def test_the_groups_attribute_gives_the_role(client, saml_on, ana, make_user, db) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    attribute = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
    mapping = sign_in_settings.validate(
        db,
        sign_in_settings.GroupMapping(
            enabled=True,
            claim=attribute,
            entries=(sign_in_settings.GroupRole("rs-leads", Role.LEAD),),
        ),
    )
    sign_in_settings.save(db, mapping, admin)
    db.commit()
    rid = _start(client)
    answer = _answer(rid, attributes={attribute: ["staff", "rs-leads"]})
    assert _post(client, answer.signed()).headers["location"].endswith("/")
    assert client.get("/api/auth/me").json()["role"] == "Lead"
    change = db.scalars(select(AuditLog).where(AuditLog.action == "user.role_change")).one()
    assert change.details["provider"] == "saml" and change.details["group"] == "rs-leads"

    other = _browser()
    rid = _start(other)
    r = _post(other, _answer(rid, attributes={attribute: ["staff"]}).signed())
    assert _error(r) == "sso_no_group" and not _signed_in(other)


def test_a_local_account_with_a_second_factor_is_asked_for_its_code(
    client, saml_on, ana, db, monkeypatch
) -> None:
    step = 58_000_000
    monkeypatch.setattr(totp, "step_at", lambda at=None: step)
    secret = totp.new_secret()
    ana.totp_secret_enc = second_factor.encrypt_secret(secret)
    ana.totp_enabled_at = ana.created_at
    db.commit()
    rid = _start(client)
    r = _post(client, _answer(rid).signed())
    assert r.headers["location"].endswith("/login?step=code")
    assert not _signed_in(client) and _logins(db) == []
    # The provider's identity is not the account's yet: that waits for the code.
    db.expire_all()
    assert db.get(User, ana.id).saml_subject is None
    ok = client.post("/api/auth/login/second-factor", json={"code": totp.code_for(secret, step)})
    assert ok.status_code == 200 and _signed_in(client)
    (entry,) = _logins(db)
    assert entry.details["method"] == "saml" and entry.details["second_factor"] == "totp"
    db.expire_all()
    assert db.get(User, ana.id).saml_subject == "ana@example.test"
    link = db.scalars(select(AuditLog).where(AuditLog.action == "user.sso_link")).one()
    assert link.details["via"] == "saml"
