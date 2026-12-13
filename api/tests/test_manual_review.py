"""Reviewers compare saved records. No request leaves the application."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from sqlalchemy import select

from app.models import AuditLog
from app.rbac import Role
from app.routers.methodology import _review_reasons
from tests.test_route_walk import _client_for

CASE = "WSTG-SESS-06"


def _mark(response):
    assert response.status_code == 200, response.text[:200]
    return next(i["mark"] for i in response.json()["items"] if i["id"] == CASE)


def test_review_reasons_are_advisory_and_use_record_times():
    mark = {
        "status": "not_applicable",
        "finding_id": None,
        "note": " ",
        "marked_at": "2026-12-13T10:00:00+07:00",
    }
    source = {"state": "ran", "at": "2026-12-13T03:01:00+00:00"}
    row = {"mark": mark, "sources": [source], "finding_count": 1}
    assert _review_reasons(row) == ["missing_note", "finding_conflict", "newer_record"]
    assert mark["status"] == "not_applicable"
    mark.update(status="tested", note="Recorded in the signed workpapers.")
    source["at"] = "2026-12-13T03:00:00+00:00"
    assert _review_reasons(row) == []
    assert _review_reasons({"mark": None}) == []


def test_reviewers_cannot_overwrite_or_remove_each_others_work(db, make_user, make_target):
    target = make_target()
    readers = [_client_for(make_user(Role.TESTER)), _client_for(make_user(Role.LEAD))]
    base = f"/api/targets/{target.id}/methodology"
    url = f"{base}/{CASE}"

    def race(revision, note):
        barrier = Barrier(2)

        def submit(i):
            barrier.wait(timeout=10)
            return readers[i].put(
                url,
                params={"if_revision": revision},
                json={"status": "tested", "note": note + str(i) if note else ""},
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(submit, (0, 1)))
        assert sorted(r.status_code for r in responses) == [200, 409]
        return _mark(next(r for r in responses if r.status_code == 200))

    old = race("absent", "")
    assert old["review_reasons"] == ["missing_note"]
    current = race(old["revision"], "Reviewed by ")
    assert current["revision"] != old["revision"]
    assert current["review_reasons"] == []
    assert readers[0].delete(url, params={"if_revision": old["revision"]}).status_code == 409
    assert _mark(readers[1].get(base)) == current
    deleted = readers[1].delete(url, params={"if_revision": current["revision"]})
    assert _mark(deleted) is None
    stale = readers[0].put(
        url, params={"if_revision": current["revision"]}, json={"status": "tested"}
    )
    assert stale.status_code == 409
    assert _mark(readers[0].get(base)) is None
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "methodology.mark")).all()) == 2


def test_saved_and_historical_notes_mask_credentials_in_the_matrix_and_new_audit_events(
    client, login, make_user, make_target, db
):
    from app.models import MethodologyMark

    target = make_target()
    tester = make_user(Role.TESTER)
    tester.name = ""
    db.commit()
    login(tester)
    base = f"/api/targets/{target.id}/methodology"
    sample = "synthetic-example-credential-123456"
    note = f"Review complete.\nAuthorization: Bearer {sample}"
    saved = _mark(client.put(f"{base}/{CASE}", json={"status": "tested", "note": note}))
    assert sample not in saved["note"]
    assert "[REDACTED:" in saved["note"]
    assert saved["marked_by_name"] == ""
    event = db.scalars(select(AuditLog).where(AuditLog.action == "methodology.mark")).one()
    assert sample not in str(event.details)
    stored = db.scalars(select(MethodologyMark)).one()
    assert sample not in stored.note
    # Simulate a previous release storing a plain note. No rewrite on read.
    stored.note = note
    db.commit()
    assert sample not in _mark(client.get(base))["note"]
    db.refresh(stored)
    assert stored.note == note
