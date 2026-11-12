"""License keys and activation requests (docs/licensing.md §8).

KEY and REQUEST are fixed vectors: the Update Server's tests decode the same
strings, so both implementations read one format. They decode the same whatever zlib
built them; encoding is checked by round trips."""

from datetime import date

import pytest

from app.offline import license as lic_mod
from app.offline import licensekey

PUBLIC_KEY = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n"
    b"-----END PUBLIC KEY-----\n"
)
KEY = (
    "RSK1-07RFY-M6TSW-89VTP-3NY13-AYM0P-F96ND-JYBPZ-W242Q-SRFGA-MV89G-T1M94-Y88RY-FNAHD-"
    "HQTTX-WWQQ5-15N2H-CGSHN-AXDNM-2WDD4-2ZD1D-KTRTA-8RZCE-YZ7ZK-0BAS6-JG5D2-4GYB9-N36CP-"
    "Q6MTD-8D9M4-8MXB8-D464H-K7E09-X1MWV-G6GS3-CC9N6-CVK1D-5M89D-YX36D-HJR2B-F9K1G-TAF32-"
    "F7H34-D5357-W3J9Q-6MRNK-KSRQ0-3A2AG-MJ39S-7611V-11X8Q-H4GW1-RAEBK-2TQJG-8KJJV-5908P-"
    "TW449-0GF4V-DDN03-ZDF7G-X"
)
REQUEST = (
    "RSR1-06NMD-T1QT0-SX9GT-87RWC-RGAB7-64MKY-11JT2-68R38-CHP64-TK6DS-GYKT5-40J5N-BHZ4V-"
    "HA0BS-ZW49G-CR9T2-CC8C7-HA6CT-X8D1N-TGS34-ND807-F54FJ-0"
)


def test_the_fixed_key_decodes_to_a_license_that_verifies() -> None:
    status = lic_mod.verify(licensekey.decode_license(KEY), PUBLIC_KEY, date(2026, 12, 1))
    assert status.state == lic_mod.LicenseState.VALID
    lic = status.license
    assert lic is not None and (lic.license_id, lic.edition, lic.org) == (
        "RS-0123456789AB",
        "professional",
        "Acme Corporation",
    )
    assert lic.limits == {
        "active_targets": 320,
        "concurrent_scans": 6,
        "organizations": 3,
        "seats": 12,
    }


def test_keys_are_read_however_they_were_pasted() -> None:
    for text in (
        KEY.lower(),
        KEY.replace("-", " "),
        KEY.replace("-", "\n"),
        "  " + KEY + "\n",
        KEY.replace("0", "O"),  # Crockford reads O as 0, and I or L as 1
    ):
        assert licensekey.decode_license(text) == licensekey.decode_license(KEY)


def test_a_round_trip_keeps_the_signed_bytes(tmp_path) -> None:
    document = licensekey.decode_license(KEY)
    again = licensekey.decode_license(licensekey.encode_license(document))
    assert again == document


@pytest.mark.parametrize(
    "text, said",
    [
        (KEY[:-6] + ("1" if KEY[-6] != "1" else "2") + KEY[-5:], "incomplete or mistyped"),
        (KEY[: len(KEY) // 2], "incomplete or mistyped"),
        ("RSK1-UUUUU", "not a character"),
        (REQUEST, "should start with RSK1"),
        ("hello", "should start with RSK1"),
        ("RSK1-", "too short"),
        ("RSK1-" + "0" * 9000, "not a license key"),
    ],
)
def test_what_is_not_a_key_is_said_plainly(text: str, said: str) -> None:
    with pytest.raises(licensekey.LicenseKeyError) as e:
        licensekey.decode_license(text)
    assert said in str(e.value)


def test_activation_requests() -> None:
    assert licensekey.decode_request(REQUEST) == {
        "license_id": "RS-0123456789AB",
        "instance": "rsi_" + "ab" * 16,
        "org": "Acme Corporation",
        "engine": "0.1.0",
        "requested_at": "2026-11-12",
    }
    made = licensekey.encode_request(
        license_id="RS-0123456789AB",
        instance="rsi_" + "cd" * 16,
        org="Ünïcode Org",
        engine="1.2.3",
        requested_at=date(2027, 1, 2),
    )
    assert licensekey.decode_request(made)["org"] == "Ünïcode Org"
    with pytest.raises(licensekey.LicenseKeyError):
        licensekey.decode_request(KEY)
    with pytest.raises(licensekey.LicenseKeyError):
        licensekey.encode_request(
            license_id="RS-1", instance="not-an-id", org="x", engine="1", requested_at=date.today()
        )


def test_the_activation_field_round_trips() -> None:
    from app.offline import signing

    signer = signing.LocalSigner.generate()
    lic = lic_mod.License(
        "RS-ACT000000001",
        "Acme",
        0,
        [],
        "2026-01-01",
        "2027-01-01",
        edition="standard",
        activation="required",
    )
    raw = licensekey.decode_license(licensekey.encode_license(lic_mod.issue(lic, signer)))
    parsed = lic_mod.verify(raw, signer.public_key_pem(), date(2026, 6, 1)).license
    assert parsed is not None and parsed.activation == "required"
