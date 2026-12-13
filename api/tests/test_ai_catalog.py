"""The model catalog (app/ai/catalog.yaml) and what it took out of the
engine: the hosted mode carries no provider's name, models and prices are
data, and every seat can have an address of its own. Matrix row C4; roadmap
package P1-9."""

from __future__ import annotations

import re
import types
from pathlib import Path

import pytest
import yaml

from app.ai import catalog, pricing, routing
from app.ai import settings as ai_settings
from app.ai.providers import (
    HOSTED_BACKENDS,
    MODEL_MODE_NAMES,
    AiConfigError,
    AiMode,
    current_mode,
    hosted_backend,
    is_hosted,
    mode_name,
)
from app.rbac import Role

APP = Path(__file__).resolve().parents[1] / "app"


def _doc() -> dict:
    with catalog.FILE.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@pytest.fixture
def own_catalog(tmp_path, monkeypatch):
    """An installation's own catalog file is in force."""

    def _use(change) -> None:
        doc = _doc()
        change(doc)
        path = tmp_path / "catalog.yaml"
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        monkeypatch.setenv(catalog.OWN_FILE_VARIABLE, str(path))
        catalog.current.cache_clear()

    yield _use
    monkeypatch.delenv(catalog.OWN_FILE_VARIABLE, raising=False)
    catalog.current.cache_clear()


# ── the file ─────────────────────────────────────────────────────────────────


def test_the_catalog_this_build_ships_can_be_taken() -> None:
    held = catalog.current()
    assert catalog.is_built_in() and held.version
    assert held.backend in HOSTED_BACKENDS
    assert held.default_model in held.suggested
    # A preset names a model for each seat, and each of them has a price.
    assert set(held.presets) == {"balanced", "lowest"}
    for seats in held.presets.values():
        assert set(seats) == set(catalog.SEATS)
        assert set(seats.values()) <= set(held.prices)


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda d: d.update(extra=1), "unknown field"),
        (lambda d: d.update(kind="Other"), "kind AiModelCatalog"),
        (lambda d: d["hosted"].update(default_model="a/b"), "a model's name"),
        (lambda d: d["hosted"].update(backend="Some Vendor"), "name of a backend"),
        (lambda d: d["hosted"]["presets"]["balanced"].pop("run"), "a model for each"),
        (lambda d: d["prices"].update({"m": {"input": 1, "output": 2}}), "the four prices"),
        (
            lambda d: d["prices"].update(
                {"m": {"input": -1, "output": 2, "cache_read": 0, "cache_write": 0}}
            ),
            "between 0 and",
        ),
    ],
)
def test_a_catalog_that_cannot_be_taken_is_refused_with_the_reason(change, says) -> None:
    doc = _doc()
    change(doc)
    with pytest.raises(catalog.CatalogError, match=says):
        catalog.parse(doc)


def test_a_file_that_is_not_there_stops_with_its_name(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv(catalog.OWN_FILE_VARIABLE, str(tmp_path / "none.yaml"))
    catalog.current.cache_clear()
    try:
        with pytest.raises(catalog.CatalogError, match=r"none\.yaml: cannot be read"):
            catalog.current()
    finally:
        monkeypatch.delenv(catalog.OWN_FILE_VARIABLE)
        catalog.current.cache_clear()


# ── a change of models is a change of data ───────────────────────────────────


def test_a_new_model_and_its_price_come_from_an_installations_own_file(own_catalog) -> None:
    def change(doc: dict) -> None:
        doc["version"] = "2027-03-01"
        doc["hosted"]["default_model"] = "next-large-1"
        doc["hosted"]["suggested"] = ["next-large-1", "next-small-1"]
        doc["hosted"]["presets"] = {
            "balanced": {
                "planning": "next-large-1",
                "run": "next-small-1",
                "reading": "next-small-1",
            }
        }
        doc["prices"] = {
            "next-large-1": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75},
            "next-small-1": {"input": 0.2, "output": 1.0, "cache_read": 0.02, "cache_write": 0.25},
        }

    own_catalog(change)
    assert not catalog.is_built_in() and catalog.default_model() == "next-large-1"
    assert ai_settings.hosted_models() == ("next-large-1", "next-small-1")
    # The presets on offer: one model, and the one the file has models for.
    assert [(p["key"], p["planning"], p["reading"]) for p in routing.presets()] == [
        ("one", "", ""),
        ("balanced", "next-large-1", "next-small-1"),
    ]
    cfg = types.SimpleNamespace(ai_prices={})
    assert pricing.price_of(cfg, "next-large-1").document()["output"] == 15.0
    assert pricing.cost(cfg, "next-small-1", {"input_tokens": 1_000_000}) == pytest.approx(0.2)
    # A model the file no longer lists has no price: said, never taken for free.
    assert pricing.price_of(cfg, "claude-opus-5-5").known is False


def test_no_hosted_models_name_stands_in_the_engine() -> None:
    """A model id of the hosted backend is in the catalog and in the
    backend's own file, and nowhere else in the product's code."""
    named = set(catalog.current().prices) | set(catalog.current().suggested)
    looks_like_one = re.compile(
        "|".join(re.escape(n) for n in sorted(named, key=len, reverse=True))
    )
    allowed = {APP / "ai" / "providers" / "anthropic.py"}
    found = [
        f"{path.relative_to(APP)}: {m.group(0)}"
        for path in sorted(APP.rglob("*.py"))
        if path not in allowed
        for m in [looks_like_one.search(path.read_text(encoding="utf-8"))]
        if m
    ]
    assert found == []


# ── the mode is "hosted", whoever answers it ─────────────────────────────────


def test_the_hosted_mode_has_no_providers_name_and_its_older_name_still_means_it() -> None:
    assert {m.value for m in AiMode} == {"disabled", "heuristic", "self_hosted", "hosted"}
    assert AiMode("anthropic") is AiMode.HOSTED
    assert mode_name("anthropic") == "hosted" and mode_name("self_hosted") == "self_hosted"
    assert is_hosted("anthropic") and is_hosted("hosted") and not is_hosted("self_hosted")
    # A record stored before the rename is still counted as a model's.
    assert {"hosted", "anthropic", "self_hosted"} == set(MODEL_MODE_NAMES)
    with pytest.raises(ValueError, match="not a valid AiMode"):
        AiMode("some-vendor")


def _cfg(**more):
    base = dict(
        ai_enabled=True,
        ai_mode="hosted",
        air_gapped=False,
        ai_base_url=None,
        ai_api_key="k",
        ai_model="big",
        ai_hosted_backend=None,
        ai_timeout_s=60,
        ai_planning_timeout_s=150,
        ai_roles={},
    )
    base.update(more)
    return types.SimpleNamespace(**base)


def test_an_installation_that_still_says_the_older_name_runs_as_before() -> None:
    assert current_mode(_cfg(ai_mode="anthropic")) is AiMode.HOSTED


def test_the_backend_of_the_hosted_mode_is_named_by_data() -> None:
    assert hosted_backend(_cfg()) is HOSTED_BACKENDS[catalog.current().backend]
    with pytest.raises(AiConfigError, match="no hosted backend named 'elsewhere'"):
        current_mode(_cfg(ai_hosted_backend="elsewhere"))


def test_the_older_name_is_stored_as_the_mode_is_named_today(
    make_user, login, db, monkeypatch
) -> None:
    from app.models import AiSettingsRow

    admin = login(make_user(Role.ADMIN))
    key = "sk-test-0123456789abcdefWXYZ"  # noqa: S105 - made up for this test
    saved = admin.put(
        "/api/ai/settings",
        json={"mode": "anthropic", "model": catalog.default_model(), "api_key": key},
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["mode"] == "hosted"
    assert db.get(AiSettingsRow, 1).mode == "hosted"
    said = saved.json()
    assert said["hosted_backend"] == catalog.current().backend
    assert said["catalog_version"] == catalog.current().version and said["catalog_own"] is False
    assert [m["value"] for m in said["modes"]] == ["heuristic", "hosted", "self_hosted", "disabled"]


# ── every seat can have an address of its own ────────────────────────────────


@pytest.mark.parametrize("seat", list(routing.Seat))
def test_a_seat_with_an_address_of_its_own_is_asked_there(seat: routing.Seat) -> None:
    role = {
        routing.Seat.PLANNING: "planner",
        routing.Seat.RUN: routing.DIRECTOR,
        routing.Seat.READING: "remediation",
    }[seat]
    address = f"http://10.0.0.{9 + list(routing.Seat).index(seat)}:8000/v1"
    cfg = _cfg(
        ai_run_model="middle",
        ai_reading_model="small",
        **{f"ai_{seat.value}_base_url": address, f"ai_{seat.value}_api_key": "seat-key"},
    )
    at = routing.route(cfg, role)
    assert (at.seat, at.address) == (seat, address)
    assert (at.settings.ai_mode, at.settings.ai_base_url, at.settings.ai_api_key) == (
        "self_hosted",
        address,
        "seat-key",
    )
    # The other seats are asked where they were: the hosted model, with its key.
    for other in routing.Seat:
        if other is seat:
            continue
        elsewhere = routing._seat_route(cfg, role, other, "")
        assert (elsewhere.address, elsewhere.settings.ai_mode, elsewhere.settings.ai_api_key) == (
            "",
            "hosted",
            "k",
        )
    shown = {s["seat"]: s["own_address"] for s in routing.describe(cfg)["seats"]}
    assert shown == {s.value: s is seat for s in routing.Seat}
    assert cfg.ai_mode == "hosted"  # the settings themselves are as they were
