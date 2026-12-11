"""The family a round names model-written requests by, and its switch.

A model writes requests only where everything says so at once: the project's
own switch (its Rules of Engagement), the Full AI level, a configured model,
the license — and a person who puts the family into a round and approves the
plan. Each of them missing is said, in words, where the families are listed.
"""

# ruff: noqa: F811 — the fixtures of the pentest tests are used by name.
from __future__ import annotations

import pytest

from app.models import User
from app.rbac import Role
from app.scanning import families
from app.scanning.families import Situation

from .test_composer import _model_settings
from .test_pentest_rounds import _family, _no_browser, _recon_done, _target, quick  # noqa: F401

FAMILY = families.FAMILIES[families.MODEL_REQUESTS]


def test_the_family_runs_only_where_a_model_may_write() -> None:
    # Nobody found out: it cannot run, and that is said.
    assert "nobody asked" in families.unavailable(FAMILY, Situation(pages=3))
    why = "the project does not let a model write requests"
    assert families.unavailable(FAMILY, Situation(pages=3, model_requests=why)) == why
    # Allowed, and nothing to work on yet: a reconnaissance comes first.
    assert "reconnaissance comes first" in families.unavailable(
        FAMILY, Situation(model_requests="")
    )
    assert families.unavailable(FAMILY, Situation(pages=3, model_requests="")) == ""
    assert families.unavailable(FAMILY, Situation(functions=2, model_requests="")) == ""
    # It does not need both keys to run: without them it may only look.
    assert FAMILY.both_keys is False and FAMILY.coverage_keys == ("model_requests",)


def test_what_a_round_with_it_asks_of_the_planner() -> None:
    reads = families.plan_arguments([FAMILY], Situation(pages=3, model_requests=""))
    assert reads["model_requests"] is True and reads["destructive"] is False
    assert reads["attack_classes"] is False and reads["only_checks"] == []
    keys = families.plan_arguments(
        [FAMILY], Situation(pages=3, model_requests="", destructive=True)
    )
    assert keys["model_requests"] is True and keys["destructive"] is True
    # A family that slipped through where no model may write asks for nothing.
    refused = families.plan_arguments([FAMILY], Situation(pages=3, model_requests="no model"))
    assert refused["model_requests"] is False
    # A round without it is as it always was.
    recon = families.FAMILIES[families.RECONNAISSANCE]
    assert families.plan_arguments([recon], Situation())["model_requests"] is False


def _shown(c, target) -> dict:
    """The family as the target's open pentest lists it."""
    listed = c.get(f"/api/targets/{target.id}/pentests").json()
    return _family(next(p for p in listed if p["status"] == "open"), "model_requests")


def _pentest(db, make_project, make_user, login, *, destructive: bool = True):
    target = _target(db, make_project, 9, destructive=destructive)
    c = login(make_user(Role.LEAD))
    pentest = _recon_done(db, target, db.query(User).filter(User.role == Role.LEAD).first())
    return c, target, pentest


def test_the_switch_is_the_projects_and_each_thing_missing_is_said(
    client, make_user, login, make_project, db, monkeypatch, permit
) -> None:
    c, target, pentest = _pentest(db, make_project, make_user, login)
    permit(target.project, "model_requests")  # the record allows it; the switch is still off
    shown = lambda: _shown(c, target)  # noqa: E731

    # No model configured: said, whatever the project allows.
    assert shown()["available"] is False and "no model is configured" in shown()["reason"]

    _model_settings(monkeypatch)
    off = shown()
    assert off["available"] is False
    assert "the project does not let a model write requests" in off["reason"]
    assert off["title"] == "Requests a model writes" and "never a finding" in off["does"]
    alone = c.post(f"/api/pentests/{pentest.id}/rounds", json={"families": ["model_requests"]})
    assert alone.status_code == 422 and "does not let a model write requests" in alone.text

    # The project's Rules of Engagement allow it: switched on by who manages
    # the project, and off by default.
    project = c.get(f"/api/projects/{target.project_id}").json()
    assert project["allow_model_requests"] is False
    manager = login(make_user(Role.ADMIN))
    patched = manager.patch(
        f"/api/projects/{target.project_id}", json={"allow_model_requests": True}
    )
    assert patched.status_code == 200 and patched.json()["allow_model_requests"] is True
    assert shown()["available"] is True

    planned = c.post(f"/api/pentests/{pentest.id}/rounds", json={"families": ["model_requests"]})
    assert planned.status_code == 201, planned.text
    second = planned.json()["rounds"][1]
    assert [f["key"] for f in second["families"]] == ["model_requests"]
    assert second["status"] == "awaiting_approval" and second["destructive"] is True
    plan = c.get(f"/api/scans/{second['scan_id']}").json()["plan"]
    assert plan["model_requests"] is True and plan["model_request_max"] == 2000
    assert plan["model_cases"] == 12 and plan["destructive_classes"] == []
    assert any("Requests a model writes" in note and "VALUES" in note for note in plan["notes"])
    # It is handed the pages the first round was served — the target's own.
    assert {p["path"] for p in plan["pages"]} == {"/item"}  # beside the base address


def test_without_the_destructive_grant_its_round_only_reads(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    c, target, pentest = _pentest(db, make_project, make_user, login, destructive=False)
    _model_settings(monkeypatch)
    target.project.allow_model_requests = True
    db.commit()
    planned = c.post(f"/api/pentests/{pentest.id}/rounds", json={"families": ["model_requests"]})
    assert planned.status_code == 201, planned.text
    second = planned.json()["rounds"][1]
    assert second["destructive"] is False
    plan = c.get(f"/api/scans/{second['scan_id']}").json()["plan"]
    assert plan["model_requests"] is True
    assert any("writes no value" in note for note in plan["notes"])


@pytest.mark.parametrize("level", ["none", "less", "half"])
def test_below_the_full_level_no_model_writes(
    client, make_user, login, make_project, db, monkeypatch, level
) -> None:
    from app.ai import service
    from app.config import get_settings

    c, target, pentest = _pentest(db, make_project, make_user, login)
    real = get_settings().model_copy(
        update={
            "ai_mode": "self_hosted",
            "ai_base_url": "http://10.0.0.5:8000/v1",
            "ai_model": "fake-model",
            "ai_level": level,
            "air_gapped": False,
        }
    )
    monkeypatch.setattr(service, "get_settings", lambda: real)
    target.project.allow_model_requests = True
    db.commit()
    shown = _shown(c, target)
    assert shown["available"] is False and "below Full" in shown["reason"]


# ── in an engagement ─────────────────────────────────────────────────────────


def test_an_engagement_lets_a_model_write_only_where_it_names_that() -> None:
    from types import SimpleNamespace

    from app import engagements

    named = [families.MODEL_REQUESTS]
    lets = engagements.lets_a_model_write
    assert lets(SimpleNamespace(families=named, ai_level=None))
    assert lets(SimpleNamespace(families=[*named, "enumeration"], ai_level="full"))
    # "Whichever the designer proposes" never meant requests a model writes.
    assert not lets(SimpleNamespace(families=[], ai_level=None))
    assert not lets(SimpleNamespace(families=None, ai_level="full"))
    assert not lets(SimpleNamespace(families=["enumeration"], ai_level="full"))
    # …and an engagement that holds models below Full holds this one too.
    assert not lets(SimpleNamespace(families=named, ai_level="half"))
    assert not lets(SimpleNamespace(families=named, ai_level="none"))


_DESIGNED = {
    "families": [
        {"family": "model_requests", "why": "let the model look"},
        {"family": "enumeration", "why": "directories were not asked for"},
    ],
    "pages": [],
    "forms": [],
    "left_for_person": [],
    "rationale": "Both.",
    "notes": [],
}


def _engagement_round(db, make_project, make_user, login, monkeypatch, *, named: list[str]):
    """A pentest whose reconnaissance ran, an engagement approved with
    ``named`` families, a round designer that proposes requests a model
    writes — and the round the engagement then starts."""
    from app import engagements
    from app.ai import composer, service
    from app.db import get_sessionmaker
    from tests.attack_target import serving
    from tests.test_ai_safety import FakeProvider

    from .test_pentest_rounds import _finished, _first_round, _open

    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        target.project.allow_model_requests = True
        db.commit()
        _model_settings(monkeypatch)
        monkeypatch.setattr(service, "model_provider", lambda _s: FakeProvider(_DESIGNED))
        writer = FakeProvider({"done": True, "why": "nothing to try"})
        monkeypatch.setattr(composer, "model_provider", lambda _s: writer)
        limits = {"max_rounds": 1, "max_requests": 50000, "both_keys": False, "families": named}
        assert lead.put(f"/api/pentests/{pid}/engagement", json=limits).status_code == 200
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200
        said = engagements.tick(get_sessionmaker())
        assert said and said[0].endswith("round 2 started"), said
        second = _open(lead, target.id)["rounds"][1]
        scan = _finished(lead, second["scan_id"])
        return second, scan, writer


def test_an_engagement_that_names_none_runs_its_round_without_them(
    client, make_user, login, make_project, db, quick, monkeypatch
) -> None:
    second, scan, writer = _engagement_round(
        db, make_project, make_user, login, monkeypatch, named=[]
    )
    assert [f["key"] for f in second["families"]] == ["enumeration"]
    assert "model_requests" not in scan["plan"] and writer.calls == []


def test_an_engagement_that_names_them_runs_them(
    client, make_user, login, make_project, db, quick, monkeypatch
) -> None:
    second, scan, writer = _engagement_round(
        db, make_project, make_user, login, monkeypatch, named=["model_requests", "enumeration"]
    )
    assert {f["key"] for f in second["families"]} == {"enumeration", "model_requests"}
    assert scan["plan"]["model_requests"] is True and scan["status"] == "completed"
    # The model was asked, said it had nothing to try, and the run went on.
    assert writer.calls and scan["engines"]["model_requests"]["model"]["by_end"] == {
        "done": len(writer.calls)
    }
