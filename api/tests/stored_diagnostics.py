"""Check the public response and the retained diagnostic separately in tests."""

from uuid import UUID

from sqlalchemy.orm import Session

from app.models import Scan


def stored_diagnostics(db: Session, response: dict) -> Scan:
    """Assert the reader received no raw diagnostics before checking stored text."""
    if response["error"]:
        assert response["error"] == "Run ended early. Ask an administrator for details."
    if response["partial_reason"]:
        assert response["partial_reason"] == "Incomplete results"
    private = {"said", "noted", "held_back", "refused_example", "refused", "confined", "error"}
    progress = response.get("progress") or {}
    assert not progress.get("detail") and private.isdisjoint(progress)
    for stage in [*response["timeline"], *progress.get("stages", [])]:
        assert not stage.get("detail") and private.isdisjoint(stage)
    for entry in response["engines"].values():
        assert entry.get("detail", "") in ("", "Not run", "Stopped")
        assert private.isdisjoint(entry)
    record = db.get(Scan, UUID(response["id"]), populate_existing=True)
    assert record is not None
    return record
