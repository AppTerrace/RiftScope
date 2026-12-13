"""deploy/save-images.sh and deploy/verify-images.sh (matrix row E10b): the
image file of an air-gapped installation carries a checksum file and a
signature, and a changed file is not verified.

The scripts are run for real, with OpenSSL and sha256sum as they are on this
machine. ``docker`` is a stand-in that answers the four commands the scripts
give it; what this does not exercise is Docker itself. The keys are made
here, for the test."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.offline import signing

ROOT = Path(__file__).resolve().parents[2]
SAVE = ROOT / "deploy" / "save-images.sh"
VERIFY = ROOT / "deploy" / "verify-images.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None or shutil.which("sha256sum") is None,
    reason="needs openssl and sha256sum",
)

# `docker pull|tag|image inspect|save`, done here: an image's layers are made
# from its name (and from STAND_IN_SALT, to play a host that holds another
# image under that name).
STAND_IN = r"""#!/usr/bin/env python3
import hashlib, os, sys

args = sys.argv[1:]
with open(os.environ["STAND_IN_LOG"], "a") as log:
    log.write(" ".join(args) + "\n")
missing = os.environ.get("STAND_IN_MISSING", "")
salt = os.environ.get("STAND_IN_SALT", "")
if args[:1] in (["pull"], ["tag"]):
    sys.exit(0)
if args[:2] == ["image", "inspect"]:
    name = args[-1]
    if name == missing:
        sys.exit(1)
    assert "{{range .RootFS.Layers}}" in " ".join(args), args
    for layer in ("base", "code"):
        print("sha256:" + hashlib.sha256((salt + name + layer).encode()).hexdigest())
    sys.exit(0)
if args[:1] == ["save"]:
    sys.stdout.buffer.write(("images: " + " ".join(args[1:]) + "\n").encode() * 2000)
    sys.exit(0)
sys.exit(f"stand-in: not understood: {args}")
"""


def _pair(tmp_path: Path, name: str) -> tuple[Path, Path, str]:
    """An Ed25519 key pair as PEM files, and the id the product gives the
    public half."""
    key = Ed25519PrivateKey.generate()
    private = tmp_path / f"{name}-private.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    public = tmp_path / f"{name}-public.pem"
    public.write_bytes(public_pem)
    return private, public, signing.key_id(public_pem)


@pytest.fixture
def env(tmp_path):
    stand_in = tmp_path / "docker-stand-in"
    stand_in.write_text(STAND_IN)
    stand_in.chmod(stand_in.stat().st_mode | stat.S_IXUSR)
    return {
        **os.environ,
        "RS_DOCKER": str(stand_in),
        "STAND_IN_LOG": str(tmp_path / "docker.log"),
    }


def _run(
    script: Path, *args: str, env: dict, key: Path | None = None, **more: str
) -> subprocess.CompletedProcess:
    """Run a script; `key` is the file the signing key's setting names."""
    signing = {"RS_RELEASE_SIGNING_KEY": str(key)} if key else {}
    return subprocess.run(  # noqa: S603
        ["sh", str(script), *args],  # noqa: S607
        env={**env, **signing, **more},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.fixture
def saved(tmp_path, env):
    """A signed set, the vendor's key pair, and another key pair."""
    private, public, key_id = _pair(tmp_path, "vendor")
    out = tmp_path / "out"
    r = _run(SAVE, str(out), env=env, key=private)
    assert r.returncode == 0, r.stderr
    assert f"Signed with the key {key_id}" in r.stdout
    return out, public, key_id


def test_a_saved_set_is_whole_signed_and_verifies(saved, env, tmp_path) -> None:
    out, public, key_id = saved
    assert sorted(p.name for p in out.iterdir()) == [
        "IMAGES",
        "SHA256SUMS",
        "SHA256SUMS.sig",
        "riftscope-images.tar.gz",
    ]
    # The three images of the offline stack, the database by the tag it is
    # started under, pulled by digest first.
    names = [line.split()[0] for line in (out / "IMAGES").read_text().splitlines()]
    assert names == ["riftscope/api:offline", "riftscope/web:offline", "postgres:16"]
    log = (tmp_path / "docker.log").read_text().splitlines()
    assert log[0].startswith("pull postgres:16@sha256:") and log[1].endswith(" postgres:16")
    assert log[-1] == "save riftscope/api:offline riftscope/web:offline postgres:16"

    r = _run(VERIFY, str(out), str(public), env=env)
    assert r.returncode == 0, r.stderr
    # The identifier is the one the product shows for the same key.
    assert f"signed by the key {key_id}" in r.stdout

    r = _run(VERIFY, "--loaded", str(out), str(public), env=env)
    assert r.returncode == 0 and r.stdout.count("Loaded: ") == 3


def test_a_changed_image_file_is_not_verified(saved, env) -> None:
    out, public, _ = saved
    tarball = out / "riftscope-images.tar.gz"
    data = bytearray(tarball.read_bytes())
    data[len(data) // 2] ^= 0x01
    tarball.write_bytes(bytes(data))
    r = _run(VERIFY, str(out), str(public), env=env)
    assert r.returncode == 1
    assert "NOT VERIFIED" in r.stderr and "does not match its checksum" in r.stderr
    assert "Do not load" in r.stderr and "Verified" not in r.stdout


def test_new_checksums_for_a_changed_file_do_not_carry_the_signature(saved, env) -> None:
    """Whoever changes the file can make the checksums again; not the
    signature."""
    out, public, _ = saved
    (out / "riftscope-images.tar.gz").write_bytes(b"another image file")
    sums = subprocess.run(  # noqa: S603
        ["sha256sum", "riftscope-images.tar.gz", "IMAGES"],  # noqa: S607
        cwd=out,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    (out / "SHA256SUMS").write_text(sums)
    r = _run(VERIFY, str(out), str(public), env=env)
    assert r.returncode == 1 and "is not signed by this key" in r.stderr


def test_another_key_s_signature_is_not_the_vendor_s(saved, env, tmp_path) -> None:
    out, public, _ = saved
    intruder_private, intruder_public, _ = _pair(tmp_path, "intruder")
    # Signed again by someone else: verifies against their key only.
    r = _run(SAVE, "--sign-only", str(out), env=env, key=intruder_private)
    assert r.returncode == 0, r.stderr
    assert _run(VERIFY, str(out), str(intruder_public), env=env).returncode == 0
    r = _run(VERIFY, str(out), str(public), env=env)
    assert r.returncode == 1 and "is not signed by this key" in r.stderr


def test_what_is_missing_or_added_is_not_verified(saved, env, tmp_path) -> None:
    out, public, _ = saved
    private = tmp_path / "vendor-private.pem"

    # A private key handed in as the key to verify with.
    r = _run(VERIFY, str(out), str(private), env=env)
    assert r.returncode == 1 and "is a private key" in r.stderr

    # A checksum file that names a third file, signed or not.
    sums = out / "SHA256SUMS"
    kept = sums.read_text()
    sums.write_text(kept + "0" * 64 + "  extra\n")
    _run(SAVE, "--sign-only", str(out), env=env, key=private)
    r = _run(VERIFY, str(out), str(public), env=env)
    assert r.returncode == 1
    sums.write_text(kept)

    # No signature at all.
    (out / "SHA256SUMS.sig").unlink()
    r = _run(VERIFY, str(out), str(public), env=env)
    assert r.returncode == 1 and "holds no SHA256SUMS.sig" in r.stderr

    assert _run(VERIFY, str(out), env=env).returncode == 2  # no key named


def test_the_images_on_the_host_are_held_to_the_signed_list(saved, env) -> None:
    out, public, _ = saved
    r = _run(VERIFY, "--loaded", str(out), str(public), env=env, STAND_IN_SALT="another build ")
    assert r.returncode == 1 and "is not the one the signed list names" in r.stderr
    r = _run(VERIFY, "--loaded", str(out), str(public), env=env, STAND_IN_MISSING="postgres:16")
    assert r.returncode == 1 and "is not on this host" in r.stderr
    # The file was good; the message is about the host, not the file.
    assert "NOT THE VERIFIED IMAGES" in r.stderr and "Do not load" not in r.stderr


def test_without_a_key_the_set_says_it_is_unsigned(env, tmp_path) -> None:
    out = tmp_path / "unsigned"
    r = _run(SAVE, str(out), env=env)
    assert r.returncode == 0 and "NOT SIGNED" in r.stdout
    assert not (out / "SHA256SUMS.sig").exists() and (out / "SHA256SUMS").exists()
    _, public, _ = _pair(tmp_path, "vendor")
    r = _run(VERIFY, str(out), str(public), env=env)
    assert r.returncode == 1 and "holds no SHA256SUMS.sig" in r.stderr

    # A release asks for the signature, and gets nothing in its place.
    required = tmp_path / "required"
    r = _run(SAVE, "--require-signature", str(required), env=env)
    assert r.returncode == 3 and not required.exists()


def test_a_set_saved_elsewhere_is_signed_later(env, tmp_path) -> None:
    """The key need not be on the machine that builds."""
    out = tmp_path / "out"
    assert _run(SAVE, str(out), env=env).returncode == 0
    private, public, key_id = _pair(tmp_path, "vendor")
    r = _run(SAVE, "--sign-only", str(out), env=env, key=private)
    assert r.returncode == 0 and key_id in r.stdout
    assert _run(VERIFY, str(out), str(public), env=env).returncode == 0
    # Not a set whose files changed since the checksums were made.
    (out / "IMAGES").write_text("riftscope/api:offline sha256:" + "0" * 64 + "\n")
    r = _run(SAVE, "--sign-only", str(out), env=env, key=private)
    assert r.returncode == 1 and "not signed" in r.stderr


def test_an_image_that_was_not_built_stops_the_save(env, tmp_path) -> None:
    out = tmp_path / "out"
    r = _run(SAVE, str(out), env=env, STAND_IN_MISSING="riftscope/web:offline")
    assert r.returncode == 1 and "No image riftscope/web:offline" in r.stderr
    assert not (out / "SHA256SUMS").exists()
