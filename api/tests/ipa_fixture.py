"""IPA files built in memory, for the tests of ``app/ipa``: an app bundle
with an Info.plist, a provisioning profile, a Mach-O executable made byte by
byte, a framework and a few files — each part as a build tool writes it, and
each with a switch for the weakness a check looks for.
"""

from __future__ import annotations

import io
import plistlib
import struct
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any

BUNDLE_ID = "com.example.bank.mobile"
# Shaped like an AWS access key id; made up.
AWS_KEY = "AKIAQ3ZT7WLD5NPX2KRV"


def macho(
    *,
    pie: bool = True,
    stack_execution: bool = False,
    encrypted: bool | None = None,
    canary: bool = True,
    entitlements: dict[str, Any] | None = None,
    libraries: tuple[str, ...] = ("/usr/lib/libSystem.B.dylib",),
    strings: bytes = b"",
    fat: bool = False,
) -> bytes:
    """A 64-bit ARM Mach-O executable: a header, load commands, and what
    follows them — a signature with its entitlements, and some strings."""
    commands = b""
    count = 0
    for library in libraries:
        name = library.encode() + b"\x00"
        name += b"\x00" * (-len(name) % 8)
        commands += struct.pack("<IIIIII", 0xC, 24 + len(name), 24, 2, 0x10000, 0x10000) + name
        count += 1
    if encrypted is not None:
        commands += struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x8000, int(encrypted), 0)
        count += 1
    tail = strings
    if canary:
        tail += b"\x00___stack_chk_guard\x00___stack_chk_fail\x00"
    signature = b""
    if entitlements is not None:
        body = plistlib.dumps(entitlements)
        blob = b"\xfa\xde\x71\x71" + struct.pack(">I", 8 + len(body)) + body
        signature = b"\xfa\xde\x0c\xc0" + struct.pack(">II", 12 + len(blob), 1) + blob
    header_size = 32
    sig_offset = header_size + len(commands) + 16 + len(tail)
    if signature:
        commands += struct.pack("<IIII", 0x1D, 16, sig_offset, len(signature))
        count += 1
    else:
        tail = b"\x00" * 16 + tail  # keeps the layout the same either way
    flags = (0x200000 if pie else 0) | (0x20000 if stack_execution else 0) | 0x85
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, count, len(commands), flags, 0)
    thin = header + commands + tail + signature
    if not fat:
        return thin
    # A fat file: an x86_64 slice that says nothing, then the ARM one.
    other = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0)
    first, second = 4096, 4096 + 4096
    out = struct.pack(">II", 0xCAFEBABE, 2)
    out += struct.pack(">iiIII", 0x01000007, 3, first, len(other), 12)
    out += struct.pack(">iiIII", 0x0100000C, 0, second, len(thin), 14)
    out += b"\x00" * (first - len(out)) + other
    out += b"\x00" * (second - len(out)) + thin
    return out


def profile(
    *, kind: str = "development", expired: bool = False, name: str = "Bank Dev Profile"
) -> bytes:
    """An embedded.mobileprovision: a property list inside a signed envelope
    (here, bytes before and after it, as the envelope's own are)."""
    grants: dict[str, Any] = {"application-identifier": f"TEAM123456.{BUNDLE_ID}"}
    doc: dict[str, Any] = {
        "Name": name,
        "TeamName": "Example Bank Ltd",
        "TeamIdentifier": ["TEAM123456"],
        "ExpirationDate": datetime.now(UTC).replace(tzinfo=None)
        + timedelta(days=-3 if expired else 300),
        "Entitlements": grants,
    }
    if kind == "development":
        grants["get-task-allow"] = True
        doc["ProvisionedDevices"] = ["00008030-000A1D2E3C4B5A69"]
    elif kind == "ad_hoc":
        grants["get-task-allow"] = False
        doc["ProvisionedDevices"] = ["00008030-000A1D2E3C4B5A69"]
    elif kind == "enterprise":
        doc["ProvisionsAllDevices"] = True
    return (
        b"0\x82\x1f\x00\x06\x09*\x86H\x86\xf7\r\x01\x07\x02" + plistlib.dumps(doc) + b"\x00\x31\x82"
    )


def info_plist(**over: Any) -> dict[str, Any]:
    return {
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleExecutable": "Bank",
        "CFBundleName": "Bank",
        "CFBundleDisplayName": "Example Bank",
        "CFBundleShortVersionString": "4.2.0",
        "CFBundleVersion": "4200",
        "MinimumOSVersion": "16.0",
        "DTSDKName": "iphoneos18.2",
        "UIDeviceFamily": [1, 2],
        **over,
    }


def ipa(
    *,
    info: dict[str, Any] | None = None,
    binary: bytes | None = None,
    provisioning: bytes | None = None,
    files: dict[str, bytes] | None = None,
    binary_plist: bool = True,
    app: str = "Bank.app",
) -> bytes:
    """An IPA as a zip: ``Payload/<app>/`` with the parts given."""
    out = io.BytesIO()
    doc = info if info is not None else info_plist()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        root = f"Payload/{app}/"
        archive.writestr(
            root + "Info.plist",
            plistlib.dumps(doc, fmt=plistlib.FMT_BINARY if binary_plist else plistlib.FMT_XML),
        )
        executable = str(doc.get("CFBundleExecutable") or "")
        if executable:
            archive.writestr(root + executable, binary if binary is not None else macho())
        if provisioning is not None:
            archive.writestr(root + "embedded.mobileprovision", provisioning)
        archive.writestr(root + "PkgInfo", b"APPL????")
        archive.writestr(root + "_CodeSignature/CodeResources", b"<plist/>")
        archive.writestr(
            root + "Frameworks/Alamofire.framework/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "org.alamofire.Alamofire",
                    "CFBundleShortVersionString": "5.9.1",
                }
            ),
        )
        archive.writestr(root + "Frameworks/Alamofire.framework/Alamofire", macho(canary=False))
        archive.writestr(root + "Frameworks/libswiftCore.dylib", macho(canary=False))
        for name, data in (files or {}).items():
            archive.writestr(root + name, data)
    return out.getvalue()


def weak_ipa() -> bytes:
    """An app with every weakness the checks look for."""
    return ipa(
        info=info_plist(
            MinimumOSVersion="12.4",
            NSAppTransportSecurity={
                "NSAllowsArbitraryLoads": True,
                "NSAllowsArbitraryLoadsInWebContent": True,
                "NSExceptionDomains": {
                    "api.bank.example": {
                        "NSExceptionAllowsInsecureHTTPLoads": True,
                        "NSIncludesSubdomains": True,
                    },
                    "legacy.partner.example": {"NSExceptionMinimumTLSVersion": "TLSv1.0"},
                    "fine.example": {"NSExceptionRequiresForwardSecrecy": False},
                },
            },
            CFBundleURLTypes=[{"CFBundleURLSchemes": ["examplebank", "fb1234567890"]}],
            UIFileSharingEnabled=True,
            NSCameraUsageDescription="To scan a cheque",
        ),
        binary=macho(
            pie=False,
            stack_execution=True,
            canary=False,
            entitlements={"get-task-allow": True, "keychain-access-groups": ["TEAM123456.*"]},
            strings=b"\x00http://api.bank.example/v1/login\x00https://cdn.example.net/app.json\x00",
        ),
        provisioning=profile(kind="development"),
        files={
            "Config.plist": plistlib.dumps(
                {"awsAccessKey": AWS_KEY, "endpoint": "https://api.bank.example/v2/accounts"},
                fmt=plistlib.FMT_BINARY,
            ),
            "Assets.car": b"\x00" * 64,
        },
    )


def sound_ipa() -> bytes:
    """The same app, built as it should be: nothing for a check to report."""
    return ipa(
        info=info_plist(
            NSAppTransportSecurity={"NSExceptionDomains": {}},
            NSCameraUsageDescription="To scan a cheque",
        ),
        binary=macho(
            entitlements={"keychain-access-groups": ["TEAM123456.*"]},
            strings=b"\x00https://api.bank.example/v2/accounts\x00",
        ),
        files={"Config.plist": plistlib.dumps({"endpoint": "https://api.bank.example/v2"})},
    )
