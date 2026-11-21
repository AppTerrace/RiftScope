"""A large file sent in pieces (app/routers/uploads.py, app/staging.py): the
pieces, their limits, whose upload it is, and what is left on disk."""

from __future__ import annotations

import os
import pathlib
import time

import pytest

from app import staging, uploads
from app.rbac import Role
from tests.pieces import begin, piece, send_in_pieces

DATA = bytes(range(256)) * 5  # 1,280 bytes, each position told from its neighbours


@pytest.fixture
def tester(make_user, login):
    return login(make_user(Role.TESTER))


def test_pieces_add_up_to_the_file(tester, staging_dir):
    r = begin(tester, "apk", DATA, "app.apk")
    assert r.status_code == 201
    body = r.json()
    assert (body["kind"], body["size"], body["received"]) == ("apk", len(DATA), 0)
    assert body["chunk_bytes"] == staging.CHUNK_BYTES
    upload_id = send_in_pieces(tester, "apk", DATA, "app.apk", size=500)
    staged = _on_disk(upload_id)
    assert staged.complete and staged.filename == "app.apk"
    with open(staged.path, "rb") as fh:
        assert fh.read() == DATA


def _on_disk(upload_id: str) -> staging.StagedUpload:
    staged = staging._load(upload_id)
    assert staged is not None
    return staged


def test_a_piece_must_start_where_the_upload_ends(tester):
    upload_id = begin(tester, "apk", DATA).json()["id"]
    assert piece(tester, upload_id, 0, DATA[:500]).json()["received"] == 500
    # The same piece again (its answer was lost): told where the upload is…
    r = piece(tester, upload_id, 0, DATA[:500])
    assert r.status_code == 409 and r.json()["detail"]["received"] == 500
    # …and a piece that skips ahead is refused the same way.
    assert piece(tester, upload_id, 900, DATA[900:]).status_code == 409
    # Carrying on from there finishes it.
    assert piece(tester, upload_id, 500, DATA[500:]).json()["received"] == len(DATA)
    with open(_on_disk(upload_id).path, "rb") as fh:
        assert fh.read() == DATA


def test_an_upload_takes_no_more_than_it_declared(tester, monkeypatch):
    upload_id = begin(tester, "apk", b"x" * 100).json()["id"]
    r = piece(tester, upload_id, 0, b"x" * 101)
    assert r.status_code == 413 and "100 bytes" in r.json()["detail"]
    assert piece(tester, upload_id, 0, b"").status_code == 400
    # One request carries one piece, not the whole file.
    monkeypatch.setattr(staging, "MAX_CHUNK_BYTES", 50)
    r = piece(tester, upload_id, 0, b"x" * 51)
    assert r.status_code == 413 and "One piece" in r.json()["detail"]
    assert tester.post("/api/uploads", json={"kind": "apk", "size": 0}).status_code == 422


def test_each_kind_of_file_has_its_own_limit_and_permission(make_user, login, monkeypatch):
    tester = login(make_user(Role.TESTER))
    # A tester analyses APKs but does not manage the system's content.
    assert begin(tester, "apk", DATA).status_code == 201
    for kind in ("nuclei_templates", "bundle"):
        r = begin(tester, kind, DATA)
        assert r.status_code == 403 and "system:manage" in r.json()["detail"]
    # …and reads a browser's recording for a target's functions.
    assert begin(tester, "har", DATA).status_code == 201
    r = begin(tester, "firmware", DATA)
    assert r.status_code == 422 and "apk, bundle, har, nuclei_templates" in r.json()["detail"]
    tester.post("/api/auth/logout")
    assert begin(tester, "apk", DATA).status_code == 401

    admin = login(make_user(Role.ADMIN))
    assert begin(admin, "bundle", DATA).status_code == 201
    monkeypatch.setattr(uploads, "MAX_TEMPLATES_BYTES", 1024 * 1024)
    r = admin.post("/api/uploads", json={"kind": "nuclei_templates", "size": 1024 * 1024 + 1})
    assert r.status_code == 413 and r.json()["detail"] == "Archive exceeds 1 MB"
    assert begin(admin, "nuclei_templates", DATA).status_code == 201
    admin.post("/api/auth/logout")

    dev = login(make_user(Role.DEVELOPER))  # may read analyses, may not upload
    assert begin(dev, "apk", DATA).status_code == 403


def test_an_upload_can_be_cancelled(tester, staging_dir):
    upload_id = send_in_pieces(tester, "apk", DATA)
    assert tester.delete(f"/api/uploads/{upload_id}").status_code == 204
    assert list(staging_dir.iterdir()) == []
    assert tester.delete(f"/api/uploads/{upload_id}").status_code == 404
    assert tester.delete("/api/uploads/..%2F..%2Fetc%2Fpasswd").status_code == 404


def test_an_upload_belongs_to_whoever_started_it(make_user, login):
    first = login(make_user(Role.TESTER, email="first@example.test"))
    upload_id = begin(first, "apk", DATA).json()["id"]
    piece(first, upload_id, 0, DATA[:300])
    first.post("/api/auth/logout")

    second = login(make_user(Role.TESTER, email="second@example.test"))
    assert piece(second, upload_id, 300, DATA[300:]).status_code == 404
    assert second.delete(f"/api/uploads/{upload_id}").status_code == 404
    assert _on_disk(upload_id).received == 300  # untouched


def test_abandoned_uploads_are_removed_and_one_user_holds_only_a_few(staging_dir):
    old = staging.begin("user-1", "apk", "old.apk", 10)
    staging.append(old, 0, b"12345")
    stale = time.time() - staging.MAX_IDLE_SECONDS - 60
    os.utime(old.path, (stale, stale))
    (staging_dir / "stray.part").write_bytes(b"x")
    os.utime(staging_dir / "stray.part", (stale, stale))

    kept = [
        staging.begin("user-1", "apk", f"{n}.apk", 10) for n in range(staging.MAX_OPEN_PER_USER + 1)
    ]
    other = staging.begin("user-2", "apk", "theirs.apk", 10)
    with pytest.raises(staging.UploadNotFound):
        staging.get(old.id, "user-1")  # not added to for an hour
    assert not (staging_dir / "stray.part").exists()
    with pytest.raises(staging.UploadNotFound):
        staging.get(kept[0].id, "user-1")  # the oldest made way for the newest
    assert [staging.get(u.id, "user-1").filename for u in kept[1:]] == ["1.apk", "2.apk", "3.apk"]
    assert staging.get(other.id, "user-2").received == 0


def test_a_claimed_upload_is_a_file_with_the_suffix_asked_for(staging_dir):
    up = staging.begin("user-1", "nuclei_templates", "t.tar.gz", 3)
    staging.append(up, 0, b"abc")
    with pytest.raises(staging.UploadNotFound):
        staging.get(up.id, "user-1", "apk")  # begun as another kind of file
    path = staging.claim(staging.get(up.id, "user-1", "nuclei_templates"), ".tar.gz")
    assert path.endswith(".tar.gz") and pathlib.Path(path).read_bytes() == b"abc"
    # It is out of the store: not found again, and not claimed twice.
    with pytest.raises(staging.UploadNotFound):
        staging.get(up.id, "user-1")
    with pytest.raises(staging.UploadNotFound):
        staging.claim(up, ".tar.gz")
    # A file left behind by a request that died is swept like any other.
    stale = time.time() - staging.MAX_IDLE_SECONDS - 60
    os.utime(path, (stale, stale))
    staging.sweep()
    assert list(staging_dir.iterdir()) == []
