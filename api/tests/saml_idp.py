"""A stand-in SAML identity provider, for the tests of RiftScope's own SAML
sign-in (app/saml.py).

It makes a key and a self-signed certificate, reads the request a sign-in
sends it (the HTTP-Redirect binding), and writes the answer a provider posts
back — signed as real providers sign one (exclusive canonicalization, the
signature right after the issuer), over the assertion, the whole response or
both, or wrong in the one way a test asks for.
"""

from __future__ import annotations

import base64
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, methods

SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
DS = "http://www.w3.org/2000/09/xmldsig#"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"

ENTITY_ID = "https://idp.example.test/saml"
SSO_URL = "https://idp.example.test/saml/sso"


@dataclass(frozen=True)
class Keys:
    key_pem: bytes
    cert_pem: str


@lru_cache
def keys(name: str = "stand-in idp") -> Keys:
    """A key and a self-signed certificate for it; one per name."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return Keys(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )


def read_request(location: str) -> etree._Element:
    """The AuthnRequest a redirect to the provider carries."""
    query = parse_qs(urlsplit(location).query)
    raw = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15)
    return etree.fromstring(raw)


def _instant(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sub(parent: etree._Element, ns: str, tag: str, text: str | None = None, **attrs: str):
    element = etree.SubElement(parent, f"{{{ns}}}{tag}")
    for name, value in attrs.items():
        element.set(name, value)
    if text is not None:
        element.text = text
    return element


def _placeholder(parent: etree._Element) -> None:
    etree.SubElement(parent, f"{{{DS}}}Signature", nsmap={"ds": DS}).set("Id", "placeholder")


class _OldSigner(XMLSigner):
    """Signs with SHA-1 as an old provider still does; signxml will not by
    default, and RiftScope must refuse what comes of it."""

    def check_deprecated_methods(self) -> None:
        return None


def sign(element: etree._Element, signer_keys: Keys | None = None, **how: str) -> etree._Element:
    """``element`` signed (enveloped, its own id referenced), a new tree. It
    holds a placeholder where the signature goes, or the signature is added
    as its last child."""
    k = signer_keys or keys()
    old = "sha1" in how.get("algorithm", "") or "sha1" in how.get("digest", "")
    signer = (_OldSigner if old else XMLSigner)(
        method=methods.enveloped,
        signature_algorithm=how.get("algorithm", "rsa-sha256"),
        digest_algorithm=how.get("digest", "sha256"),
        c14n_algorithm=EXC_C14N,
    )
    return signer.sign(element, key=k.key_pem, cert=k.cert_pem)


@dataclass
class Answer:
    """One answer, every part of it changeable by a test."""

    request_id: str | None
    acs: str
    audience: str
    name_id: str = "ana@example.test"
    name_id_format: str = EMAIL
    attributes: dict[str, list[str]] = field(default_factory=dict)
    issuer: str = ENTITY_ID
    response_issuer: str | None = ENTITY_ID
    # Relative to now.
    not_before: timedelta | None = timedelta(minutes=-1)
    not_on_or_after: timedelta | None = timedelta(minutes=5)
    confirmation_until: timedelta = timedelta(minutes=5)
    destination: str | None = "acs"  # "acs": the acs address given
    recipient: str | None = "acs"
    status: str = SUCCESS
    assertion_id: str = field(default_factory=lambda: "_a" + uuid.uuid4().hex)
    response_id: str = field(default_factory=lambda: "_r" + uuid.uuid4().hex)
    authn_statement: bool = True

    def assertion(self, *, signed_here: bool = False) -> etree._Element:
        now = datetime.now(UTC)
        a = etree.Element(f"{{{SAML}}}Assertion", nsmap={"saml": SAML})
        a.set("ID", self.assertion_id)
        a.set("Version", "2.0")
        a.set("IssueInstant", _instant(now))
        _sub(a, SAML, "Issuer", self.issuer)
        if signed_here:
            _placeholder(a)
        subject = _sub(a, SAML, "Subject")
        _sub(subject, SAML, "NameID", self.name_id, Format=self.name_id_format)
        confirmation = _sub(
            subject, SAML, "SubjectConfirmation", Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"
        )
        data = _sub(
            confirmation,
            SAML,
            "SubjectConfirmationData",
            NotOnOrAfter=_instant(now + self.confirmation_until),
        )
        if self.recipient is not None:
            data.set("Recipient", self.acs if self.recipient == "acs" else self.recipient)
        if self.request_id is not None:
            data.set("InResponseTo", self.request_id)
        conditions = _sub(a, SAML, "Conditions")
        if self.not_before is not None:
            conditions.set("NotBefore", _instant(now + self.not_before))
        if self.not_on_or_after is not None:
            conditions.set("NotOnOrAfter", _instant(now + self.not_on_or_after))
        restriction = _sub(conditions, SAML, "AudienceRestriction")
        _sub(restriction, SAML, "Audience", self.audience)
        if self.authn_statement:
            statement = _sub(
                a, SAML, "AuthnStatement", AuthnInstant=_instant(now), SessionIndex="_s1"
            )
            context = _sub(statement, SAML, "AuthnContext")
            _sub(
                context,
                SAML,
                "AuthnContextClassRef",
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
            )
        if self.attributes:
            statement = _sub(a, SAML, "AttributeStatement")
            for name, values in self.attributes.items():
                attribute = _sub(statement, SAML, "Attribute", Name=name)
                for value in values:
                    _sub(attribute, SAML, "AttributeValue", value)
        return a

    def response(self, *children: etree._Element, signed_here: bool = False) -> etree._Element:
        r = etree.Element(f"{{{SAMLP}}}Response", nsmap={"samlp": SAMLP, "saml": SAML})
        r.set("ID", self.response_id)
        r.set("Version", "2.0")
        r.set("IssueInstant", _instant(datetime.now(UTC)))
        if self.destination is not None:
            r.set("Destination", self.acs if self.destination == "acs" else self.destination)
        if self.request_id is not None:
            r.set("InResponseTo", self.request_id)
        if self.response_issuer is not None:
            _sub(r, SAML, "Issuer", self.response_issuer)
        if signed_here:
            _placeholder(r)
        status = _sub(r, SAMLP, "Status")
        _sub(status, SAMLP, "StatusCode", Value=self.status)
        for child in children:
            r.append(child)
        return r

    def signed(self, where: str = "assertion", signer_keys: Keys | None = None, **how: str):
        """The whole answer, signed over ``where``: "assertion", "response",
        "both" or "none"."""
        assertion = self.assertion(signed_here=where in ("assertion", "both"))
        if where in ("assertion", "both"):
            assertion = sign(assertion, signer_keys, **how)
        response = self.response(assertion, signed_here=where in ("response", "both"))
        if where in ("response", "both"):
            response = sign(response, signer_keys, **how)
        return response


def encode(document: etree._Element | bytes) -> str:
    raw = document if isinstance(document, bytes) else etree.tostring(document)
    return base64.b64encode(raw).decode("ascii")
