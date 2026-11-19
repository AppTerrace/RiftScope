"""Build small, real APK files for the APK-analysis tests.

Not a mock of the analyser's input: these writers produce the actual binary
formats — Android binary XML, a resource table, DEX, a v1 signature block and
an APK Signing Block — so the tests exercise the same parsers an uploaded app
does. Each writer emits only what the format needs to be well formed.
"""

from __future__ import annotations

import io
import struct
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import NameOID

NO = 0xFFFFFFFF
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Framework attribute ids (android:name, android:exported, …).
ATTR_IDS = {
    "label": 0x01010001,
    "name": 0x01010003,
    "permission": 0x01010006,
    "readPermission": 0x01010007,
    "writePermission": 0x01010008,
    "protectionLevel": 0x01010009,
    "sharedUserId": 0x0101000B,
    "enabled": 0x0101000E,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "authorities": 0x01010018,
    "grantUriPermissions": 0x0101001B,
    "value": 0x01010024,
    "resource": 0x01010025,
    "scheme": 0x01010027,
    "host": 0x01010028,
    "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270,
    "testOnly": 0x01010272,
    "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC,
    "autoVerify": 0x010104EE,
    "networkSecurityConfig": 0x01010527,
    "isSplitRequired": 0x01010591,
    "requiredSplitTypes": 0x0101064E,
    # Not read by id in the analyser, but real attributes carry one.
    "cleartextTrafficPermitted": 0x010104ED,
    "src": 0x01010119,
    "includeSubdomains": 0x010104F0,
}


class Ref(int):
    """A resource reference (``@xml/…``) as an attribute value."""


@dataclass
class Node:
    tag: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list[Node] = field(default_factory=list)
    text: str = ""


def el(tag: str, *children: Node, text: str = "", **attrs: Any) -> Node:
    return Node(tag, dict(attrs), list(children), text)


# ── String pool ──────────────────────────────────────────────────────────────


def _utf8_len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])


def string_pool(strings: list[str], utf8: bool = True) -> bytes:
    offsets: list[int] = []
    pieces: list[bytes] = []
    size = 0
    for s in strings:
        offsets.append(size)
        if utf8:
            raw = s.encode("utf-8")
            piece = _utf8_len(len(s)) + _utf8_len(len(raw)) + raw + b"\x00"
        else:
            raw = s.encode("utf-16-le")
            piece = struct.pack("<H", len(raw) // 2) + raw + b"\x00\x00"
        pieces.append(piece)
        size += len(piece)
    body = b"".join(pieces)
    body += b"\x00" * (-len(body) % 4)
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    return (
        struct.pack(
            "<HHIIIIII",
            0x0001,
            header_size,
            strings_start + len(body),
            len(strings),
            0,
            0x100 if utf8 else 0,
            strings_start,
            0,
        )
        + b"".join(struct.pack("<I", o) for o in offsets)
        + body
    )


# ── Binary XML ───────────────────────────────────────────────────────────────


def axml(root: Node, *, utf8: bool = True, strip_attr_names: bool = False) -> bytes:
    """``root`` as Android binary XML. With ``strip_attr_names`` the names of
    framework attributes are emptied, as some build tools do; only their
    resource ids then say what they are."""
    names: list[str] = []  # attribute names with a framework id, first
    others: list[str] = []

    def collect(n: Node) -> None:
        for k in n.attrs:
            if k in ATTR_IDS and k not in names:
                names.append(k)
        for c in n.children:
            collect(c)

    collect(root)

    other_at: dict[str, int] = {}  # a manifest can hold tens of thousands of strings

    def intern(s: str) -> int:
        if s in names:
            return names.index(s)
        if s not in other_at:
            other_at[s] = len(others)
            others.append(s)
        return len(names) + other_at[s]

    parts: list[bytes] = []

    def emit(n: Node) -> None:
        attrs = b""
        for k, v in n.attrs.items():
            name_idx = intern(k)
            ns = intern(ANDROID_NS) if k in ATTR_IDS else NO
            if isinstance(v, Ref):
                raw, kind, data = NO, 0x01, int(v)
            elif isinstance(v, bool):
                raw, kind, data = NO, 0x12, 0xFFFFFFFF if v else 0
            elif isinstance(v, int):
                raw, kind, data = NO, 0x10, v
            else:
                raw = data = intern(str(v))
                kind = 0x03
            attrs += struct.pack("<IIIHBBI", ns, name_idx, raw, 8, 0, kind, data)
        tag = intern(n.tag)
        parts.append(
            struct.pack("<HHI", 0x0102, 16, 16 + 20 + len(attrs))
            + struct.pack("<II", 1, NO)
            + struct.pack("<IIHHHHHH", NO, tag, 20, 20, len(n.attrs), 0, 0, 0)
            + attrs
        )
        if n.text:
            parts.append(
                struct.pack("<HHI", 0x0104, 16, 28)
                + struct.pack("<II", 1, NO)
                + struct.pack("<IHBBI", intern(n.text), 8, 0, 0, 0)
            )
        for c in n.children:
            emit(c)
        parts.append(
            struct.pack("<HHI", 0x0103, 16, 24)
            + struct.pack("<II", 1, NO)
            + struct.pack("<II", NO, tag)
        )

    emit(root)
    chunks = b"".join(parts)
    pool = string_pool([("" if strip_attr_names else n) for n in names] + others, utf8)
    resource_map = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(names)) + b"".join(
        struct.pack("<I", ATTR_IDS[n]) for n in names
    )
    body = pool + resource_map + chunks
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


# ── Resource table ───────────────────────────────────────────────────────────


@dataclass
class Resources:
    """A one-package resource table. ``add`` returns the resource id to refer
    to from the manifest."""

    package_id: int = 0x7F
    # type name -> [(entry name, value)]
    types: dict[str, list[tuple[str, Any]]] = field(default_factory=dict)

    def add(self, kind: str, name: str, value: Any) -> Ref:
        entries = self.types.setdefault(kind, [])
        entries.append((name, value))
        type_id = list(self.types).index(kind) + 1
        return Ref((self.package_id << 24) | (type_id << 16) | (len(entries) - 1))

    def build(self, *, utf8: bool = True) -> bytes:
        values: list[str] = []
        keys: list[str] = []
        type_chunks = b""
        for type_id, (_kind, entries) in enumerate(self.types.items(), start=1):
            header_size = 20 + 64
            body = b""
            offsets = b""
            for name, value in entries:
                offsets += struct.pack("<I", len(body))
                if name not in keys:
                    keys.append(name)
                if isinstance(value, Ref):
                    kind, data = 0x01, int(value)
                elif isinstance(value, bool):
                    kind, data = 0x12, 0xFFFFFFFF if value else 0
                elif isinstance(value, int):
                    kind, data = 0x10, value
                else:
                    if value not in values:
                        values.append(value)
                    kind, data = 0x03, values.index(value)
                body += struct.pack("<HHI", 8, 0, keys.index(name))
                body += struct.pack("<HBBI", 8, 0, kind, data)
            entries_start = header_size + len(offsets)
            type_chunks += (
                struct.pack("<HHI", 0x0201, header_size, entries_start + len(body))
                + struct.pack("<BBHII", type_id, 0, 0, len(entries), entries_start)
                + struct.pack("<I", 64)
                + b"\x00" * 60
                + offsets
                + body
            )
        type_pool = string_pool(list(self.types), utf8)
        key_pool = string_pool(keys, utf8)
        package_header = 288
        package = (
            struct.pack("<HHI", 0x0200, package_header, 0)  # size patched below
            + struct.pack("<I", self.package_id)
            + "com.example".encode("utf-16-le").ljust(256, b"\x00")
            + struct.pack("<IIIII", package_header, 0, package_header + len(type_pool), 0, 0)
            + type_pool
            + key_pool
            + type_chunks
        )
        package = package[:4] + struct.pack("<I", len(package)) + package[8:]
        body = string_pool(values, utf8) + package
        return struct.pack("<HHII", 0x0002, 12, 12 + len(body), 1) + body


# ── DEX ──────────────────────────────────────────────────────────────────────

RETURN_VOID = (0x000E,)
RETURN_TRUE = (0x1012, 0x000F)  # const/4 v0, 1; return v0
RETURN_FALSE = (0x0012, 0x000F)  # const/4 v0, 0; return v0


def cipher_call(transformation: str) -> tuple:
    """``Cipher.getInstance("…")``: const-string v0, then invoke-static {v0}."""
    return (
        0x001A,
        ("string", transformation),
        0x1071,
        ("invoke", "Ljavax/crypto/Cipher;", "getInstance"),
        0x0000,
        0x000E,
    )


@dataclass
class DexClass:
    name: str
    superclass: str = "Ljava/lang/Object;"
    interfaces: tuple[str, ...] = ()
    # method name -> code units; an item ("invoke", class, method) becomes that
    # method's index, ("field", class, name) that field's and ("string", value)
    # that string's. None = abstract.
    methods: dict[str, tuple | None] = field(default_factory=dict)


def _uleb(n: int) -> bytes:
    out = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out += bytes([byte | 0x80])
        else:
            return out + bytes([byte])


def dex(
    classes: list[DexClass] | None = None,
    *,
    strings: list[str] | None = None,
    method_refs: list[tuple[str, str]] | None = None,
    field_refs: list[tuple[str, str]] | None = None,
    types: list[str] | None = None,
) -> bytes:
    """A DEX file with the given classes and references. ``strings`` are
    constants the code would hold (URLs, keys, cipher names)."""
    classes = classes or []
    string_list: list[str] = []
    type_list: list[str] = []
    methods: list[tuple[str, str]] = []
    fields: list[tuple[str, str]] = []

    def s(v: str) -> int:
        if v not in string_list:
            string_list.append(v)
        return string_list.index(v)

    def t(v: str) -> int:
        s(v)
        if v not in type_list:
            type_list.append(v)
        return type_list.index(v)

    def m(owner: str, name: str) -> int:
        t(owner)
        s(name)
        if (owner, name) not in methods:
            methods.append((owner, name))
        return methods.index((owner, name))

    def f(owner: str, name: str) -> int:
        t(owner)
        s(name)
        if (owner, name) not in fields:
            fields.append((owner, name))
        return fields.index((owner, name))

    def operand(unit: tuple) -> int:
        if unit[0] == "string":
            return s(unit[1])
        return f(unit[1], unit[2]) if unit[0] == "field" else m(unit[1], unit[2])

    for v in strings or []:
        s(v)
    for v in types or []:
        t(v)
    for owner, name in method_refs or []:
        m(owner, name)
    for owner, name in field_refs or []:
        t(owner)
        s(name)
        fields.append((owner, name))
    for c in classes:
        t(c.name)
        t(c.superclass)
        for i in c.interfaces:
            t(i)
        for name, code in c.methods.items():
            m(c.name, name)
            for unit in code or ():
                if isinstance(unit, tuple):
                    operand(unit)

    header = 0x70
    string_ids_off = header
    type_ids_off = string_ids_off + 4 * len(string_list)
    field_ids_off = type_ids_off + 4 * len(type_list)
    method_ids_off = field_ids_off + 8 * len(fields)
    class_defs_off = method_ids_off + 8 * len(methods)
    data_off = class_defs_off + 32 * len(classes)

    data = b""

    def place(blob: bytes, align: int = 1) -> int:
        nonlocal data
        data += b"\x00" * (-(data_off + len(data)) % align)
        at = data_off + len(data)
        data += blob
        return at

    string_offs = [place(_uleb(len(v)) + v.encode("utf-8") + b"\x00") for v in string_list]
    class_rows = b""
    for c in classes:
        interfaces_off = 0
        if c.interfaces:
            interfaces_off = place(
                struct.pack("<I", len(c.interfaces))
                + b"".join(struct.pack("<H", t(i)) for i in c.interfaces),
                4,
            )
        entries: list[tuple[int, int]] = []
        for name, code in c.methods.items():
            code_off = 0
            if code is not None:
                units = [operand(u) if isinstance(u, tuple) else u for u in code]
                code_off = place(
                    struct.pack("<HHHHII", 1, 1, 0, 0, 0, len(units))
                    + b"".join(struct.pack("<H", u) for u in units),
                    4,
                )
            entries.append((m(c.name, name), code_off))
        entries.sort()
        class_data = _uleb(0) + _uleb(0) + _uleb(0) + _uleb(len(entries))
        last = 0
        for index, code_off in entries:
            class_data += _uleb(index - last) + _uleb(1) + _uleb(code_off)
            last = index
        class_data_off = place(class_data)
        class_rows += struct.pack(
            "<8I", t(c.name), 1, t(c.superclass), interfaces_off, NO, 0, class_data_off, 0
        )

    tables = (
        b"".join(struct.pack("<I", o) for o in string_offs)
        + b"".join(struct.pack("<I", s(v)) for v in type_list)
        + b"".join(struct.pack("<HHI", t(o), t(o), s(n)) for o, n in fields)
        + b"".join(struct.pack("<HHI", t(o), 0, s(n)) for o, n in methods)
        + class_rows
    )
    size = data_off + len(data)
    head = b"dex\n035\x00" + b"\x00" * 24  # checksum and signature: not verified
    head += struct.pack("<III", size, header, 0x12345678)
    head += struct.pack("<II", 0, 0)  # link
    head += struct.pack("<I", 0)  # map
    head += struct.pack(
        "<12I",
        len(string_list),
        string_ids_off,
        len(type_list),
        type_ids_off,
        0,
        0,
        len(fields),
        field_ids_off if fields else 0,
        len(methods),
        method_ids_off if methods else 0,
        len(classes),
        class_defs_off if classes else 0,
    )
    head += struct.pack("<II", len(data), data_off)
    assert len(head) == header
    return head + tables + data


# ── Signing ──────────────────────────────────────────────────────────────────


@lru_cache(maxsize=16)
def certificate(
    common_name: str = "Example Release", bits: int = 2048, digest: str = "sha256"
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(
                NameOID.ORGANIZATION_NAME, "Android" if "Debug" in common_name else "Example"
            ),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .sign(key, {"sha256": hashes.SHA256(), "sha1": hashes.SHA1()}[digest])  # noqa: S303
    )
    return cert, key


def _prefixed(blob: bytes) -> bytes:
    return struct.pack("<I", len(blob)) + blob


def _signing_block(cert: x509.Certificate, scheme_ids: list[int]) -> bytes:
    der = cert.public_bytes(Encoding.DER)
    signed_data = _prefixed(b"") + _prefixed(_prefixed(der)) + _prefixed(b"")
    signer = _prefixed(signed_data) + _prefixed(b"") + _prefixed(b"")
    value = _prefixed(_prefixed(signer))
    pairs = b"".join(
        struct.pack("<QI", 4 + len(value), scheme_id) + value for scheme_id in scheme_ids
    )
    size = len(pairs) + 8 + 16
    return struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"


def apk(
    manifest: Node | bytes,
    *,
    dex_files: list[bytes] | None = None,
    resources: Resources | bytes | None = None,
    files: dict[str, bytes] | None = None,
    sign: tuple[str, ...] = ("v1", "v2"),
    cert: x509.Certificate | None = None,
    key: rsa.RSAPrivateKey | None = None,
    utf8: bool = True,
    strip_attr_names: bool = False,
) -> bytes:
    """An APK: a ZIP with the manifest, code, resources and signature given."""
    if cert is None or key is None:
        cert, key = certificate()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        raw = (
            manifest
            if isinstance(manifest, bytes)
            else axml(manifest, utf8=utf8, strip_attr_names=strip_attr_names)
        )
        z.writestr("AndroidManifest.xml", raw)
        for i, blob in enumerate(dex_files or []):
            z.writestr("classes.dex" if i == 0 else f"classes{i + 1}.dex", blob)
        if resources is not None:
            z.writestr(
                "resources.arsc",
                resources if isinstance(resources, bytes) else resources.build(utf8=utf8),
            )
        for name, blob in (files or {}).items():
            z.writestr(name, blob)
        if "v1" in sign:
            z.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")
            z.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n\r\n")
            z.writestr(
                "META-INF/CERT.RSA",
                pkcs7.PKCS7SignatureBuilder()
                .set_data(b"Signature-Version: 1.0\r\n\r\n")
                .add_signer(cert, key, hashes.SHA256())
                .sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]),
            )
    data = buf.getvalue()
    ids = [i for name, i in (("v2", 0x7109871A), ("v3", 0xF05368C0)) if name in sign]
    if ids:
        # The APK Signing Block goes between the entries and the central
        # directory; the end-of-central-directory record then points past it.
        eocd = data.rfind(b"PK\x05\x06")
        (cd_offset,) = struct.unpack_from("<I", data, eocd + 16)
        block = _signing_block(cert, ids)
        data = (
            data[:cd_offset]
            + block
            + data[cd_offset : eocd + 16]
            + struct.pack("<I", cd_offset + len(block))
            + data[eocd + 20 :]
        )
    return data


# ── A manifest in a few words ────────────────────────────────────────────────


def manifest(
    *,
    package: str = "com.example.app",
    version_name: str = "1.0.0",
    version_code: int = 1,
    min_sdk: int | None = 26,
    target_sdk: int | None = 35,
    application: dict[str, Any] | None = None,
    components: list[Node] | None = None,
    permissions: list[str] | None = None,
    declared: dict[str, Any] | None = None,
) -> Node:
    """A <manifest> that is safe by default: not debuggable, no backup, no
    exported components. Tests switch on the one thing they are about."""
    sdk: dict[str, Any] = {}
    if min_sdk is not None:
        sdk["minSdkVersion"] = min_sdk
    if target_sdk is not None:
        sdk["targetSdkVersion"] = target_sdk
    app_attrs: dict[str, Any] = {"allowBackup": False, "label": "Example"}
    app_attrs.update(application or {})
    children = [el("uses-sdk", **sdk)] if sdk else []
    children += [el("uses-permission", name=p) for p in permissions or []]
    children += [
        el("permission", name=n, protectionLevel=level) for n, level in (declared or {}).items()
    ]
    children.append(el("application", *(components or []), **app_attrs))
    return el(
        "manifest", *children, package=package, versionName=version_name, versionCode=version_code
    )


def launcher_activity(name: str = ".MainActivity") -> Node:
    return el(
        "activity",
        el(
            "intent-filter",
            el("action", name="android.intent.action.MAIN"),
            el("category", name="android.intent.category.LAUNCHER"),
        ),
        name=name,
        exported=True,
    )
