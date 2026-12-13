"""Only stored synthetic records, with no workers or network activity."""

from copy import deepcopy

import pytest

from app import round_quality, scan_diagnostics
from app.models import ScanSchedule
from app.rbac import Role
from app.serializers import scan_out
from tests import test_pentest_reviews
from tests.stored_diagnostics import stored_diagnostics
from tests.test_route_walk import _client_for

records = test_pentest_reviews.records


def test_summary_lists_detail_comparison_and_schedule_agree_on_diagnostics(db, records, make_user):
    actor, target, _, (first, second) = records
    schedule = ScanSchedule(
        project_id=target.project_id,
        target_id=target.id,
        name="Archived",
        cadence="daily",
        time_of_day="12:00",
        created_by=actor.id,
        changed_by=actor.id,
        enabled=False,
    )
    db.add(schedule)
    db.flush()
    first.schedule_id = schedule.id
    marker = "Private diagnostic sample"
    secret = "synthetic-marker-confidential"
    diagnostic = f"{marker}\nAuthorization: Bearer {secret}"
    first.partial_reason = first.error = diagnostic
    first.timeline = [
        {"key": "sample", "detail": diagnostic, "error": diagnostic, "state": "partial"}
    ]
    first.engines = {
        "sample": {
            "available": True,
            "complete": False,
            "detail": "Stopped " + diagnostic,
            "noted": [diagnostic],
            "said": diagnostic,
            "held_back": diagnostic,
            "refused_example": diagnostic,
            "refused": 1,
            "confined": True,
            "findings": 0,
        },
        "missing": {"complete": False, "detail": "Not run " + diagnostic},
    }
    db.commit()
    paths = [
        f"/api/targets/{target.id}/pentests",
        f"/api/scans/{first.id}",
        f"/api/targets/{target.id}/scans",
        f"/api/projects/{target.project_id}/scans",
        "/api/scans",
        f"/api/scans/{first.id}/compare/{second.id}",
        f"/api/schedules/{schedule.id}",
        f"/api/targets/{target.id}/schedules",
        "/api/schedules",
    ]
    for user in (actor, make_user(Role.ADMIN)):
        admin = user.role == Role.ADMIN
        client = _client_for(user)
        for path in paths:
            result = client.get(path)
            assert result.status_code == 200, (path, result.text[:120])
            assert (marker in result.text) is admin, path
            assert secret not in result.text, path
        row = client.get(paths[1]).json()
        assert row["partial_reason"]
        assert row["timeline"][0]["state"] == "partial"
        assert row["engines"]["sample"]["complete"] is False
        if admin:
            assert marker in row["engines"]["sample"]["noted"][0]
            assert marker in row["timeline"][0]["detail"]
        else:
            assert stored_diagnostics(db, row).partial_reason == diagnostic
            assert row["partial_reason"] == "Incomplete results"
            assert row["timeline"][0]["detail"] == ""
            assert row["engines"]["sample"] == {
                "available": True,
                "complete": False,
                "detail": "Stopped",
                "findings": 0,
            }
            assert row["engines"]["missing"]["detail"] == "Not run"
    db.refresh(first)
    assert first.partial_reason == first.error == first.timeline[0]["detail"] == diagnostic
    assert first.engines["sample"]["noted"] == [diagnostic]


def test_progress_masking_does_not_mutate_shared_data(records, make_user):
    actor, _, _, (scan, _) = records
    shared = {
        "stages": [{"state": "done", "detail": "Internal explanation", "error": "Internal"}],
        "detail": "Internal",
        "error": "Internal",
    }
    original = deepcopy(shared)
    row = scan_out(scan, viewer=actor)
    row.progress = shared
    scan_diagnostics.present(row, actor)
    assert shared == original
    assert "Internal" not in str(row.progress)
    row.progress = shared
    scan_diagnostics.present(row, make_user(Role.ADMIN))
    assert row.progress == original
    assert shared == original


@pytest.mark.parametrize(
    "entry",
    [
        None,
        "malformed",
        {"available": True},
        {"failed": "invalid"},
        {"partial": True},
        {"failed": True},
        {"available": False},
        {"available": True, "complete": True},
        {"complete": False, "detail": "Interrupted"},
        {"complete": False, "detail": "  STOPPED early"},
        {"complete": False, "detail": "not run today"},
    ],
)
def test_private_details_never_change_the_check_classification(entry):
    masked = scan_diagnostics._entry(entry, False)
    assert round_quality.check_state(masked) == round_quality.check_state(entry)
