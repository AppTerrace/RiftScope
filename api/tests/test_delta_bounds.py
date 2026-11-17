"""A delta may do what the target's signed manifest describes, and no more.

The download of a delta is held to the hash the signed catalog lists, and what
it rebuilds is verified like a full package. These tests are about what
happens in between: the manifest's signature is asked for first, and the
delta is then held to that manifest — the files it lists, at the sizes it
lists — so that a small delta cannot write a large file, hold a large line in
memory, or leave a file in the release that no signature covers.
"""

import io
import os

import pytest

from app.offline import bundle as bundle_mod
from app.offline import delta as delta_mod
from app.offline import package as package_mod
from app.offline import packages, trust
from tests import defpack


def _lines(numbers) -> str:
    return "".join(f'{{"id": "CVE-2026-{n:05d}", "product": "nginx"}}\n' for n in numbers)


def _package(numbers, sequence: int, **more: str) -> bytes:
    return defpack.package("cve-db", {"cve-db.jsonl": _lines(numbers), **more}, sequence=sequence)


@pytest.fixture
def base(tmp_path):
    """Release #1 as it is installed (its content directory), release #2, and
    a place to rebuild it."""
    one = _package(range(1, 60), 1, **{"notes.txt": "one\n"})
    two = _package(range(1, 61), 2, **{"notes.txt": "one\n"})
    installed = tmp_path / "installed"
    for path, body in defpack._package_files(one).items():
        target = installed / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
    return one, two, str(installed), tmp_path


def _apply(tmp_path, data: bytes, installed: str, name: str = "rebuilt") -> str:
    path = tmp_path / f"{name}.riftdelta"
    path.write_bytes(data)
    dest = str(tmp_path / name)
    delta_mod.apply_file(str(path), installed, dest, signed=packages.manifest_signed)
    return dest


def _verify(dest: str) -> None:
    for key in trust.trusted():
        with package_mod.verify_package(dest, key.pem):
            return
    raise AssertionError("no trusted key")


def test_a_delta_the_server_builds_is_applied_and_verifies(base) -> None:
    one, two, installed, tmp_path = base
    dest = _apply(tmp_path, defpack.delta(one, two), installed)
    _verify(dest)
    with open(os.path.join(dest, "content", "cve-db.jsonl")) as fh:
        assert fh.read() == _lines(range(1, 61))
    assert not os.path.exists(os.path.join(dest, "patches"))


def test_a_file_the_manifest_does_not_list_is_not_written(base) -> None:
    """Before, the file was written beside the listed ones, the rebuilt
    directory verified, and the content was then read — the unlisted file
    with it."""
    one, two, installed, tmp_path = base
    crafted = defpack.delta(one, two, also={"extra.yaml": b"apiVersion: other\n"})
    with pytest.raises(delta_mod.DeltaError, match="do not list the same files"):
        _apply(tmp_path, crafted, installed)
    assert not os.path.exists(tmp_path / "rebuilt" / "content" / "extra.yaml")


def test_a_directory_with_a_file_its_manifest_does_not_list_does_not_verify(base) -> None:
    one, two, installed, tmp_path = base
    dest = _apply(tmp_path, defpack.delta(one, two), installed)
    _verify(dest)
    with open(os.path.join(dest, "content", "extra.yaml"), "w") as fh:
        fh.write("apiVersion: other\n")
    with pytest.raises(bundle_mod.ContentTampered, match="does not list"):
        _verify(dest)
    os.remove(os.path.join(dest, "content", "extra.yaml"))
    os.symlink("/etc/hostname", os.path.join(dest, "content", "link"))
    with pytest.raises(bundle_mod.ContentTampered, match="does not list"):
        _verify(dest)


def test_a_manifest_no_trusted_key_signed_ends_it_before_anything_is_unpacked(base) -> None:
    one, two, installed, tmp_path = base
    other = _package(range(1, 62), 2, **{"notes.txt": "one\n"})
    # The manifest of one package under the signature of another.
    good, swapped = defpack.delta(one, two), defpack.delta(one, other)
    import gzip
    import tarfile

    def parts(data: bytes) -> dict[str, bytes]:
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as tar:
            return {m.name: tar.extractfile(m).read() for m in tar.getmembers()}

    a, b = parts(good), parts(swapped)
    crafted = defpack.targz(
        [(name, b[name] if name == "manifest.json" else body) for name, body in a.items()]
    )
    with pytest.raises(delta_mod.DeltaError, match="not signed by a trusted key"):
        _apply(tmp_path, crafted, installed)
    assert os.listdir(tmp_path / "rebuilt" / "content") == []


def test_an_added_file_is_the_size_its_manifest_lists(base) -> None:
    one, _two, installed, tmp_path = base
    two = _package(range(1, 61), 2, **{"notes.txt": "two\n"})
    with pytest.raises(delta_mod.DeltaError, match="not the size its manifest lists"):
        _apply(tmp_path, defpack.delta(one, two, sizes={"notes.txt": 400_000_000}), installed)
    _verify(_apply(tmp_path, defpack.delta(one, two), installed, "plain"))


def test_a_patch_larger_than_a_patch_of_the_file_can_be_is_refused(base) -> None:
    one, two, installed, tmp_path = base
    huge = b"+1\n" + b"A" * 2_000_000 + b"\n"
    with pytest.raises(delta_mod.DeltaError, match="larger than a patch of it can be"):
        _apply(tmp_path, defpack.delta(one, two, patches={"cve-db.jsonl": huge}), installed)


def test_a_patch_writes_no_more_than_the_manifest_lists(base) -> None:
    """A patch that copies the base and then adds lines of its own, up to the
    size a patch may have: it stops where the listed size is reached."""
    one, two, installed, tmp_path = base
    listed = len(_lines(range(1, 61)))
    grown = b"=59\n+1\n" + b"B" * (listed // 2) + b"\n" + b"+1\n" + b"C" * (listed // 2) + b"\n"
    with pytest.raises(delta_mod.DeltaError, match="larger file than its manifest lists"):
        _apply(tmp_path, defpack.delta(one, two, patches={"cve-db.jsonl": grown}), installed)
    built = tmp_path / "rebuilt" / "content" / "cve-db.jsonl"
    assert not built.exists() or built.stat().st_size <= listed


def test_a_line_of_a_patch_is_not_read_past_what_may_be_written() -> None:
    patch = io.BytesIO(b"+1\n" + b"A" * 5_000_000 + b"\n")
    out = io.BytesIO()
    with pytest.raises(delta_mod.DeltaError, match="larger file"):
        delta_mod.line_patch_apply(io.BytesIO(b""), patch, out, 100)
    assert patch.tell() <= 3 + 101 and out.tell() == 0
    # A header is a few bytes; a "header" that goes on is not read to its end.
    endless = io.BytesIO(b"=" + b"1" * 5_000_000)
    with pytest.raises(delta_mod.DeltaError, match="malformed"):
        delta_mod.line_patch_apply(io.BytesIO(b"a\n"), endless, io.BytesIO(), 100)
    assert endless.tell() <= 32


def test_a_patch_is_applied_as_before_within_its_limit() -> None:
    patch = b"=1\n-1\n+2\nx\ny\n=2\n"
    out = io.BytesIO()
    # The base's last line has no line end.
    delta_mod.line_patch_apply(io.BytesIO(b"a\nb\nc\nd"), io.BytesIO(patch), out, 9)
    assert out.getvalue() == b"a\nx\ny\nc\nd"
    with pytest.raises(delta_mod.DeltaError, match="larger file"):
        delta_mod.line_patch_apply(io.BytesIO(b"a\nb\nc\nd"), io.BytesIO(patch), io.BytesIO(), 8)
