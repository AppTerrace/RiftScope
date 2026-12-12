"""SAML 2.0 single sign-on, RiftScope as the service provider.

The sign-in is the one the Web Browser SSO profile describes, started here:

1. ``GET /api/auth/saml/login`` sends the browser to the identity provider
   with an ``AuthnRequest`` (the HTTP-Redirect binding), and keeps the
   request's id in a signed cookie of this browser's.
2. The provider posts its signed answer to ``POST /api/auth/saml/acs`` (the
   HTTP-POST binding). It is taken only if all of this holds:

   - it is XML with no DTD and no entity (refused before anything reads it);
   - it carries one assertion, not encrypted, and a signature — over the
     whole response or over the assertion — that verifies against the
     provider's certificate as configured (never one the message brings),
     with an algorithm newer than SHA-1 (signxml does the arithmetic);
   - the signature covers the element read: the reference names it by its
     id, every id in the document is unique, and only the signed element as
     the verifier returned it is read — so a second, unsigned assertion
     slipped in beside or around the signed one is never what is read
     (signature wrapping);
   - the issuer is the provider; the audience is RiftScope; the recipient and
     the destination are RiftScope's address for answers; the times
     (NotBefore, NotOnOrAfter) hold within a minute's skew;
   - it answers the request this browser made (InResponseTo against the
     cookie of step 1), so an answer meant for another browser, or one the
     provider sent unasked, is refused;
   - its assertion id, and its request id, have not been taken before.

Then the person is found and given a role as for OpenID Connect
(app/federation.py), and an account with a second factor is asked for its
code before a session starts.

The cookie of step 1 has to come back with a post from the provider's site,
which a browser sends only for a cookie marked ``SameSite=None``, and only
over https: SAML needs RiftScope on an https address.
"""

from __future__ import annotations

import base64
import binascii
import logging
import secrets
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any
from urllib.parse import urlencode

import jwt
from cryptography import x509
from fastapi import Request, Response
from lxml import etree
from signxml import SignatureConfiguration, XMLVerifier
from signxml.exceptions import InvalidCertificate, InvalidInput, InvalidSignature
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app import keys
from app.config import get_settings
from app.models import SamlReplay

log = logging.getLogger("riftscope.saml")

SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
HTTP_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
HTTP_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
ENTITY = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

STATE_COOKIE = "rs_saml"
STATE_PATH = "/api/auth/saml"
STATE_MINUTES = 10
_STATE_AUDIENCE = "riftscope:saml-request"
# A response is a few kilobytes; a long list of groups makes it tens.
MAX_RESPONSE_BYTES = 256 * 1024
CLOCK_SKEW = timedelta(seconds=60)
# How long a used assertion id is remembered, at most (it is refused for its
# own lifetime anyway; this bounds the table).
_REMEMBER_AT_MOST = timedelta(days=1)

_ID_ATTRIBUTES = ("ID", "Id", "id")
# The attribute names providers commonly use, when RS_SAML_EMAIL_ATTRIBUTES and
# RS_SAML_NAME_ATTRIBUTES are unset.
EMAIL_ATTRIBUTES = (
    "email,mail,urn:oid:0.9.2342.19200300.100.1.3,"
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
)
NAME_ATTRIBUTES = (
    "name,displayName,urn:oid:2.16.840.1.113730.3.1.241,"
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
)


class SamlError(Exception):
    """An answer refused. The reason goes to the server's log, not to the
    browser, which is told only that the sign-in failed."""


@dataclass(frozen=True)
class SamlAssertion:
    issuer: str
    name_id: str
    name_id_format: str
    assertion_id: str
    in_response_to: str
    # Until when the assertion could be presented: how long its id is kept.
    valid_until: datetime
    attributes: dict[str, list[str]] = field(default_factory=dict)

    def first(self, names: str) -> str:
        """The first value of the first of ``names`` (comma-separated) present."""
        for name in (n.strip() for n in names.split(",")):
            for value in self.attributes.get(name, []) if name else []:
                if value.strip():
                    return value.strip()
        return ""

    @property
    def email(self) -> str:
        found = self.first(get_settings().saml_email_attributes or EMAIL_ATTRIBUTES)
        if found:
            return found
        # No address attribute: a NameID that is an address will do.
        if "@" in self.name_id and not any(c.isspace() for c in self.name_id):
            return self.name_id
        return ""

    @property
    def name(self) -> str:
        return self.first(get_settings().saml_name_attributes or NAME_ATTRIBUTES)


# ── Addresses ───────────────────────────────────────────────────────────────


def _public() -> str:
    return get_settings().public_url.rstrip("/")


def acs_url() -> str:
    return f"{_public()}/api/auth/saml/acs"


def metadata_url() -> str:
    return f"{_public()}/api/auth/saml/metadata"


def sp_entity_id() -> str:
    return (get_settings().saml_sp_entity_id or "").strip() or metadata_url()


@lru_cache(maxsize=4)
def _certificates(pem: str) -> tuple[x509.Certificate, ...]:
    return tuple(x509.load_pem_x509_certificates(pem.strip().encode("ascii")))


def idp_certificates() -> tuple[x509.Certificate, ...]:
    """The provider's signing certificates as configured. A value that is not
    PEM gives none, so nothing verifies (and the system check says so)."""
    pem = get_settings().saml_idp_certificate or ""
    try:
        return _certificates(pem) if pem.strip() else ()
    except ValueError:
        return ()


# ── Step 1: the request ─────────────────────────────────────────────────────


def _instant(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def authn_request_url(now: datetime | None = None) -> tuple[str, str]:
    """Where to send the browser, and the id of the request it carries."""
    settings = get_settings()
    now = now or datetime.now(UTC)
    request_id = "_" + secrets.token_hex(20)
    request = etree.Element(f"{{{SAMLP}}}AuthnRequest", nsmap={"samlp": SAMLP, "saml": SAML})
    request.set("ID", request_id)
    request.set("Version", "2.0")
    request.set("IssueInstant", _instant(now))
    request.set("Destination", settings.saml_idp_sso_url or "")
    request.set("AssertionConsumerServiceURL", acs_url())
    request.set("ProtocolBinding", HTTP_POST)
    etree.SubElement(request, f"{{{SAML}}}Issuer").text = sp_entity_id()
    etree.SubElement(request, f"{{{SAMLP}}}NameIDPolicy").set("AllowCreate", "true")
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)  # raw DEFLATE, as the binding says
    deflated = compressor.compress(etree.tostring(request)) + compressor.flush()
    target = settings.saml_idp_sso_url or ""
    joiner = "&" if "?" in target else "?"
    query = urlencode({"SAMLRequest": base64.b64encode(deflated).decode("ascii")})
    return f"{target}{joiner}{query}", request_id


def issue_state(response: Response, request_id: str) -> None:
    """Tie the request to this browser: a signed cookie the provider's post
    brings back."""
    settings = get_settings()
    now = datetime.now(UTC)
    token = keys.sign_note(
        {
            "rid": request_id,
            "aud": _STATE_AUDIENCE,
            "iat": now,
            "exp": now + timedelta(minutes=STATE_MINUTES),
        }
    )
    response.set_cookie(
        settings.cookie_name(STATE_COOKIE),
        token,
        max_age=STATE_MINUTES * 60,
        httponly=True,
        secure=settings.secure_cookies,
        # The provider posts from its own site: only a SameSite=None cookie
        # comes along, and browsers keep one only when it is Secure.
        samesite="none" if settings.secure_cookies else "lax",
        path=settings.cookie_path(STATE_PATH),
    )


def read_state(request: Request) -> str | None:
    token = request.cookies.get(get_settings().cookie_name(STATE_COOKIE))
    if not token or len(token) > 2000:
        return None
    try:
        payload = keys.read_note(
            token,
            audience=_STATE_AUDIENCE,
            options={"require": ["exp", "aud", "rid"]},
        )
    except jwt.PyJWTError:
        return None
    rid = payload.get("rid")
    return rid if isinstance(rid, str) and rid else None


def clear_state(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        settings.cookie_name(STATE_COOKIE),
        path=settings.cookie_path(STATE_PATH),
        secure=settings.secure_cookies,
        httponly=True,
        samesite="none" if settings.secure_cookies else "lax",
    )


# ── Step 2: the answer ──────────────────────────────────────────────────────


def _parser() -> etree.XMLParser:
    return etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
        remove_comments=False,
    )


def _decode(posted: str) -> bytes:
    compact = "".join((posted or "").split())
    if not compact or len(compact) > MAX_RESPONSE_BYTES * 4 // 3 + 4:
        raise SamlError("no SAMLResponse, or one larger than accepted")
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as e:
        raise SamlError("SAMLResponse is not base64") from e


def parse_xml(raw: bytes) -> etree._Element:
    """The document, refused if it declares a DTD or an entity, before the
    parser is given it and after."""
    if len(raw) > MAX_RESPONSE_BYTES:
        raise SamlError("response larger than accepted")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise SamlError("response is not UTF-8") from e
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise SamlError("response declares a DTD or an entity")
    try:
        root = etree.fromstring(raw, parser=_parser())
    except etree.XMLSyntaxError as e:
        raise SamlError("response is not well-formed XML") from e
    docinfo = root.getroottree().docinfo
    if docinfo.internalDTD is not None or docinfo.externalDTD is not None or docinfo.doctype:
        raise SamlError("response declares a DTD")
    if any(True for _ in root.iter(etree.Entity)):
        raise SamlError("response holds an entity")
    return root


def _children(element: etree._Element, ns: str, tag: str) -> list[etree._Element]:
    return [c for c in element if isinstance(c.tag, str) and c.tag == f"{{{ns}}}{tag}"]


def _one(element: etree._Element, ns: str, tag: str, what: str) -> etree._Element:
    found = _children(element, ns, tag)
    if len(found) != 1:
        raise SamlError(f"expected one {what}, found {len(found)}")
    return found[0]


def _unique_ids(root: etree._Element) -> None:
    seen: set[str] = set()
    for element in root.iter():
        if not isinstance(element.tag, str):
            continue
        for name in _ID_ATTRIBUTES:
            value = element.get(name)
            if value is None:
                continue
            if value in seen:
                raise SamlError("an id appears twice in the response")
            seen.add(value)


def _verify_signed(root: etree._Element, location: str, expected_id: str | None) -> etree._Element:
    """The element the signature at ``location`` covers, as the verifier
    returns it, provided that it is the element with ``expected_id``."""
    if not expected_id:
        raise SamlError("the signed element has no id")
    certificates = idp_certificates()
    if not certificates:
        raise SamlError("no usable identity provider certificate is configured")
    config = SignatureConfiguration(location=location, expect_references=1)
    failure: Exception | None = None
    for certificate in certificates:
        try:
            result = XMLVerifier().verify(
                root, x509_cert=certificate, expect_config=config, parser=_parser()
            )
        except (InvalidSignature, InvalidInput, InvalidCertificate, ValueError) as e:
            failure = e
            continue
        if isinstance(result, list):  # expect_references=1 gives one
            raise SamlError("the signature has more than one reference")
        reference = result.signature_xml.find(f"{{{DS}}}SignedInfo/{{{DS}}}Reference")
        if reference is None or reference.get("URI") != f"#{expected_id}":
            raise SamlError("the signature covers another element than the one read")
        signed = result.signed_xml
        if signed is None or signed.get("ID") != expected_id:
            raise SamlError("the signed element is not the one read")
        return signed
    raise SamlError(f"the signature does not verify: {failure}")


def _signed_assertion(root: etree._Element) -> tuple[etree._Element, etree._Element | None]:
    """The assertion to read, from the signed data only; and the response as
    signed, when the signature is over the whole response."""
    if root.tag != f"{{{SAMLP}}}Response":
        raise SamlError("not a SAML Response")
    _unique_ids(root)
    if _children(root, SAML, "EncryptedAssertion"):
        raise SamlError("encrypted assertions are not supported")
    assertion = _one(root, SAML, "Assertion", "assertion")
    response_signatures = _children(root, DS, "Signature")
    if len(response_signatures) > 1:
        raise SamlError("more than one signature on the response")
    if response_signatures:
        signed_response = _verify_signed(root, "./", root.get("ID"))
        if signed_response.tag != f"{{{SAMLP}}}Response":
            raise SamlError("the signed element is not the response")
        return _one(signed_response, SAML, "Assertion", "assertion"), signed_response
    if len(_children(assertion, DS, "Signature")) != 1:
        raise SamlError("neither the response nor the assertion is signed")
    signed_assertion = _verify_signed(root, f"./{{{SAML}}}Assertion/", assertion.get("ID"))
    if signed_assertion.tag != f"{{{SAML}}}Assertion":
        raise SamlError("the signed element is not an assertion")
    return signed_assertion, None


def _instant_of(value: str | None, what: str) -> datetime:
    if not value:
        raise SamlError(f"{what} is missing")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as e:
        raise SamlError(f"{what} is not a time") from e
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _text(element: etree._Element | None) -> str:
    return (element.text or "").strip() if element is not None else ""


def _check_response(response: etree._Element, request_id: str, idp_entity_id: str) -> None:
    """What the response itself says, signed or not: success, for RiftScope's
    address, in answer to this browser's request, from the provider."""
    status = response.find(f"{{{SAMLP}}}Status/{{{SAMLP}}}StatusCode")
    answered = status.get("Value") if status is not None else None
    if answered != SUCCESS:
        raise SamlError(f"the provider answered {answered or 'no status'}")
    if response.get("Version") != "2.0":
        raise SamlError("not SAML 2.0")
    destination = response.get("Destination")
    if destination is not None and destination != acs_url():
        raise SamlError("the response is for another destination")
    in_response_to = response.get("InResponseTo")
    if in_response_to is not None and in_response_to != request_id:
        raise SamlError("the response answers another request")
    issuers = _children(response, SAML, "Issuer")
    if len(issuers) > 1 or (issuers and _text(issuers[0]) != idp_entity_id):
        raise SamlError("the response is from another issuer")


def _check_assertion(
    assertion: etree._Element, request_id: str, idp_entity_id: str, now: datetime
) -> SamlAssertion:
    if assertion.get("Version") != "2.0":
        raise SamlError("the assertion is not SAML 2.0")
    issuer = _one(assertion, SAML, "Issuer", "assertion issuer")
    if _text(issuer) != idp_entity_id or issuer.get("Format", ENTITY) != ENTITY:
        raise SamlError("the assertion is from another issuer")

    subject = _one(assertion, SAML, "Subject", "subject")
    name_id_element = _one(subject, SAML, "NameID", "NameID")
    name_id = _text(name_id_element)
    name_id_format = name_id_element.get("Format", "")
    if not name_id or len(name_id) > 255:
        raise SamlError("the NameID is empty or too long")
    if name_id_format == TRANSIENT:
        raise SamlError("a transient NameID cannot name an account: use a persistent one")

    valid_until: datetime | None = None
    confirmed = False
    for confirmation in _children(subject, SAML, "SubjectConfirmation"):
        if confirmation.get("Method") != BEARER:
            continue
        data = _children(confirmation, SAML, "SubjectConfirmationData")
        if len(data) != 1:
            continue
        d = data[0]
        if d.get("Recipient") != acs_url() or d.get("InResponseTo") != request_id:
            continue
        until = _instant_of(d.get("NotOnOrAfter"), "SubjectConfirmationData NotOnOrAfter")
        if now >= until + CLOCK_SKEW:
            continue
        before = d.get("NotBefore")
        if before is not None and now + CLOCK_SKEW < _instant_of(before, "NotBefore"):
            continue
        confirmed = True
        valid_until = until if valid_until is None else max(valid_until, until)
    if not confirmed or valid_until is None:
        raise SamlError(
            "no bearer confirmation for this address and this request that is valid now"
        )

    conditions = _one(assertion, SAML, "Conditions", "conditions")
    not_before = conditions.get("NotBefore")
    if not_before is not None and now + CLOCK_SKEW < _instant_of(not_before, "NotBefore"):
        raise SamlError("the assertion is not valid yet")
    not_on_or_after = conditions.get("NotOnOrAfter")
    if not_on_or_after is not None:
        expires = _instant_of(not_on_or_after, "NotOnOrAfter")
        if now >= expires + CLOCK_SKEW:
            raise SamlError("the assertion has expired")
        valid_until = max(valid_until, expires)
    restrictions = _children(conditions, SAML, "AudienceRestriction")
    if not restrictions:
        raise SamlError("the assertion names no audience")
    me = sp_entity_id()
    for restriction in restrictions:
        if me not in {_text(a) for a in _children(restriction, SAML, "Audience")}:
            raise SamlError("the assertion is for another audience")

    if not _children(assertion, SAML, "AuthnStatement"):
        raise SamlError("the assertion has no authentication statement")
    assertion_id = assertion.get("ID") or ""
    if not assertion_id:
        raise SamlError("the assertion has no id")

    attributes: dict[str, list[str]] = {}
    for statement in _children(assertion, SAML, "AttributeStatement"):
        for attribute in _children(statement, SAML, "Attribute"):
            name = attribute.get("Name") or ""
            if not name:
                continue
            values = [_text(v) for v in _children(attribute, SAML, "AttributeValue")]
            attributes.setdefault(name, []).extend(v for v in values if v)

    return SamlAssertion(
        issuer=idp_entity_id,
        name_id=name_id,
        name_id_format=name_id_format,
        assertion_id=assertion_id,
        in_response_to=request_id,
        valid_until=valid_until,
        attributes=attributes,
    )


def read_response(
    posted: Any, request_id: str | None, now: datetime | None = None
) -> SamlAssertion:
    """The assertion of a posted ``SAMLResponse``, every check above passed,
    or :class:`SamlError`."""
    settings = get_settings()
    if not request_id:
        raise SamlError("this browser made no request, or it expired")
    if not isinstance(posted, str):
        raise SamlError("no SAMLResponse")
    idp_entity_id = (settings.saml_idp_entity_id or "").strip()
    root = parse_xml(_decode(posted))
    assertion, signed_response = _signed_assertion(root)
    _check_response(
        signed_response if signed_response is not None else root, request_id, idp_entity_id
    )
    return _check_assertion(assertion, request_id, idp_entity_id, now or datetime.now(UTC))


def remember(db: Session, assertion: SamlAssertion, now: datetime | None = None) -> None:
    """Take the assertion's id and its request's id once: a second use of
    either is refused. The caller commits, before anything else is decided,
    so an answer is spent even if the sign-in it starts is refused."""
    now = now or datetime.now(UTC)
    keep_until = min(max(assertion.valid_until + CLOCK_SKEW, now), now + _REMEMBER_AT_MOST)
    db.execute(delete(SamlReplay).where(SamlReplay.expires_at < now))
    for key in (f"assertion:{assertion.assertion_id}", f"request:{assertion.in_response_to}"):
        taken = db.execute(
            insert(SamlReplay)
            .values(key=key[:300], expires_at=keep_until)
            .on_conflict_do_nothing(index_elements=["key"])
            .returning(SamlReplay.key)
        ).first()
        if taken is None:
            raise SamlError("this answer was used already")


# ── Metadata ────────────────────────────────────────────────────────────────


def metadata_xml() -> bytes:
    """What the identity provider's administrator gives it: RiftScope's entity
    id and the address it takes answers at."""
    entity = etree.Element(f"{{{MD}}}EntityDescriptor", nsmap={"md": MD})
    entity.set("entityID", sp_entity_id())
    sp = etree.SubElement(entity, f"{{{MD}}}SPSSODescriptor")
    sp.set("AuthnRequestsSigned", "false")
    sp.set("WantAssertionsSigned", "true")
    sp.set("protocolSupportEnumeration", SAMLP)
    for name_id_format in (PERSISTENT, EMAIL_FORMAT):
        etree.SubElement(sp, f"{{{MD}}}NameIDFormat").text = name_id_format
    acs = etree.SubElement(sp, f"{{{MD}}}AssertionConsumerService")
    acs.set("Binding", HTTP_POST)
    acs.set("Location", acs_url())
    acs.set("index", "0")
    acs.set("isDefault", "true")
    return etree.tostring(entity, xml_declaration=True, encoding="UTF-8")


def certificate_summary() -> list[dict[str, str]]:
    """The configured certificates, for the Admin screen: subject, expiry and
    SHA-256 fingerprint."""
    from cryptography.hazmat.primitives import hashes

    out = []
    for certificate in idp_certificates():
        out.append(
            {
                "subject": certificate.subject.rfc4514_string(),
                "not_after": certificate.not_valid_after_utc.isoformat(),
                "sha256": certificate.fingerprint(hashes.SHA256()).hex(":"),
            }
        )
    return out
