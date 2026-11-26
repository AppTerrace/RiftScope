"""Admin › AI settings: which model answers, chosen on a screen (app/ai/settings.py).

The key is write-only and encrypted at rest; what is saved here wins over the
environment, and the operator's switches (off, air-gapped, the self-hosted
address) stay the environment's.
"""

import sys
import types

import httpx
import pytest
from sqlalchemy import select

from app import crypto
from app.ai import service
from app.ai import settings as ai_settings
from app.ai.providers import ProviderError
from app.ai.providers.self_hosted import SelfHostedProvider
from app.apk import pipeline
from app.config import get_settings
from app.models import AiSettingsRow, AuditLog
from app.rbac import Role
from tests.test_ai import _finding

KEY = "sk-ant-test-0123456789abcdefWXYZ"
URL = "/api/ai/settings"


@pytest.fixture(autouse=True)
def _environment(monkeypatch) -> None:
    """The environment these tests start from: the built-in proposer, no key."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    s = get_settings()
    for name, value in (
        ("ai_enabled", True),
        ("ai_mode", "heuristic"),
        ("ai_model", "claude-opus-5-5"),
        ("ai_api_key", None),
        ("ai_base_url", None),
        ("air_gapped", False),
    ):
        monkeypatch.setattr(s, name, value)


def _hosted(admin, model: str = "claude-sonnet-5-5", **more):
    return admin.put(URL, json={"mode": "anthropic", "model": model, **more})


def test_only_system_management_reads_or_changes_them(make_user, login) -> None:
    lead = login(make_user(Role.LEAD))
    assert lead.get(URL).status_code == 403
    assert lead.put(URL, json={"mode": "disabled"}).status_code == 403
    assert lead.post(f"{URL}/test").status_code == 403


def test_nothing_saved_follows_the_environment(make_user, login) -> None:
    s = login(make_user(Role.ADMIN)).get(URL).json()
    assert (s["mode"], s["mode_source"]) == ("heuristic", "environment")
    assert (s["model"], s["model_source"]) == ("claude-opus-5-5", "environment")
    assert (s["has_saved_key"], s["key_source"], s["key_hint"]) == (False, "none", "")
    assert s["environment"] == {
        "mode": "heuristic",
        "model": "claude-opus-5-5",
        "has_key": False,
        "base_url_set": False,
    }
    why = {m["value"]: m["unavailable"] for m in s["modes"]}
    assert why["heuristic"] == "" and why["disabled"] == ""
    assert "API key" in why["anthropic"] and "RS_AI_BASE_URL" in why["self_hosted"]
    assert "claude-opus-5-5" in s["hosted_models"]
    assert s["status"]["mode"] == "heuristic" and s["updated_at"] is None


def test_the_key_is_saved_encrypted_and_never_returned(make_user, login, db) -> None:
    admin = login(make_user(Role.ADMIN))
    r = _hosted(admin, api_key=f"  {KEY}\n")
    assert r.status_code == 200, r.text
    assert KEY not in r.text
    s = r.json()
    assert (s["mode"], s["mode_source"]) == ("anthropic", "saved")
    assert (s["model"], s["model_source"]) == ("claude-sonnet-5-5", "saved")
    assert (s["has_saved_key"], s["key_source"], s["key_hint"]) == (True, "saved", "WXYZ")
    assert s["status"]["mode"] == "anthropic"
    assert s["status"]["model_label"] == "claude-sonnet-5-5 (hosted)"
    assert s["updated_by_name"] == "Admin" and s["updated_at"]
    assert KEY not in admin.get(URL).text

    row = db.get(AiSettingsRow, 1)
    assert KEY.encode() not in bytes(row.api_key_enc)
    assert crypto.decrypt_json(bytes(row.api_key_enc)) == {"api_key": KEY}
    eff = ai_settings.effective(db)
    assert (eff.ai_mode, eff.ai_model, eff.ai_api_key) == ("anthropic", "claude-sonnet-5-5", KEY)
    # The process's own settings are not written to: the next request reads the row.
    assert get_settings().ai_api_key is None and get_settings().ai_mode == "heuristic"

    # Everyone who may ask sees which model answers, on the AI Console.
    console = admin.get("/api/ai").json()
    assert console["mode"] == "anthropic" and console["configured_mode"] == "anthropic"

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "ai_settings.update")).one()
    assert entry.details == {
        "mode": {"from": None, "to": "anthropic"},
        "model": {"from": None, "to": "claude-sonnet-5-5"},
        "api_key": "set",
    }


@pytest.mark.parametrize(
    ("body", "says"),
    [
        ({"mode": "anthropic", "model": "claude-opus-5-5"}, "API key is needed"),
        ({"mode": "anthropic", "api_key": KEY}, "A model is needed"),
        ({"mode": "anthropic", "model": "x y", "api_key": KEY}, "model's name"),
        ({"mode": "anthropic", "model": "a/../messages", "api_key": KEY}, "model's name"),
        ({"mode": "anthropic", "model": "m", "api_key": "short"}, "between 8 and 512"),
        ({"mode": "anthropic", "model": "m", "api_key": "sk-ant has a space"}, "no spaces"),
        ({"mode": "self_hosted", "model": "llama3"}, "RS_AI_BASE_URL"),
    ],
)
def test_a_change_that_could_not_answer_is_refused_whole(make_user, login, db, body, says) -> None:
    r = login(make_user(Role.ADMIN)).put(URL, json=body)
    assert r.status_code == 422 and says in r.json()["detail"], r.text
    assert db.get(AiSettingsRow, 1) is None
    assert db.scalars(select(AuditLog).where(AuditLog.action == "ai_settings.update")).all() == []


def test_a_mode_that_is_no_mode_is_not_taken(make_user, login) -> None:
    r = login(make_user(Role.ADMIN)).put(URL, json={"mode": "openai", "model": "gpt"})
    assert r.status_code == 422


def test_a_refusal_never_repeats_the_key(make_user, login) -> None:
    long_key = "sk-ant-" + "Q" * 600
    r = login(make_user(Role.ADMIN)).put(
        URL, json={"mode": "anthropic", "model": "claude-opus-5-5", "api_key": long_key}
    )
    assert r.status_code == 422 and "between 8 and 512" in r.json()["detail"]
    assert "QQQQ" not in r.text


def test_the_hosted_model_stays_refused_on_an_air_gapped_installation(
    make_user, login, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "air_gapped", True)
    admin = login(make_user(Role.ADMIN))
    r = _hosted(admin, api_key=KEY)
    assert r.status_code == 422 and "air-gapped" in r.json()["detail"]
    why = {m["value"]: m["unavailable"] for m in admin.get(URL).json()["modes"]}
    assert "air-gapped" in why["anthropic"]


def test_the_servers_switch_wins_over_what_is_saved(make_user, login, db, monkeypatch) -> None:
    admin = login(make_user(Role.ADMIN))
    assert _hosted(admin, api_key=KEY).status_code == 200
    monkeypatch.setattr(get_settings(), "ai_enabled", False)
    s = admin.get(URL).json()
    assert s["enabled"] is False and s["status"]["mode"] == "disabled"
    assert admin.get("/api/ai").json()["mode"] == "disabled"


def test_keeping_removing_and_giving_back(make_user, login, db) -> None:
    admin = login(make_user(Role.ADMIN))
    assert _hosted(admin, api_key=KEY).status_code == 200

    # No key in the request: the saved one stays.
    s = _hosted(admin, model="claude-opus-5-5").json()
    assert (s["model"], s["has_saved_key"], s["key_hint"]) == ("claude-opus-5-5", True, "WXYZ")

    # The hosted model cannot be left without its key.
    r = _hosted(admin, clear_api_key=True)
    assert r.status_code == 422 and "API key is needed" in r.json()["detail"]
    db.expire_all()
    assert db.get(AiSettingsRow, 1).api_key_enc is not None

    s = admin.put(URL, json={"mode": "heuristic", "clear_api_key": True}).json()
    assert (s["mode"], s["has_saved_key"], s["key_source"]) == ("heuristic", False, "none")
    db.expire_all()
    row = db.get(AiSettingsRow, 1)
    assert row.api_key_enc is None and row.api_key_hint == "" and row.model is None
    changes = db.scalars(
        select(AuditLog).where(AuditLog.action == "ai_settings.update").order_by(AuditLog.id)
    ).all()
    assert [c.details["api_key"] for c in changes] == ["set", "unchanged", "removed"]

    # Null gives the mode and the model back to the environment.
    s = admin.put(URL, json={"mode": None}).json()
    assert (s["mode"], s["mode_source"], s["model_source"]) == (
        "heuristic",
        "environment",
        "environment",
    )


def test_the_saved_key_is_the_hosted_models_alone(make_user, login, db, monkeypatch) -> None:
    """A self-hosted endpoint is never sent the Claude key that was saved."""
    s = get_settings()
    monkeypatch.setattr(s, "ai_base_url", "http://llm.internal:8000/v1")
    monkeypatch.setattr(s, "ai_api_key", "local-endpoint-key")
    admin = login(make_user(Role.ADMIN))
    assert _hosted(admin, api_key=KEY).status_code == 200
    assert ai_settings.effective(db).ai_api_key == KEY

    r = admin.put(URL, json={"mode": "self_hosted", "model": "llama3"})
    assert r.status_code == 200, r.text
    db.expire_all()
    eff = ai_settings.effective(db)
    assert (eff.ai_mode, eff.ai_model, eff.ai_api_key) == (
        "self_hosted",
        "llama3",
        "local-endpoint-key",
    )
    assert r.json()["has_saved_key"] is True  # kept for when the mode goes back


def test_a_key_the_server_can_no_longer_read_is_no_key(make_user, login, db, monkeypatch) -> None:
    person = make_user(Role.ADMIN)
    assert _hosted(login(person), api_key=KEY).status_code == 200
    monkeypatch.setattr(get_settings(), "secret_key", "another-secret-" + "k" * 32)
    admin = login(person)  # the key that changed signed the session too
    s = admin.get(URL).json()
    assert (s["key_unreadable"], s["has_saved_key"], s["key_hint"]) == (True, False, "")
    assert s["status"]["mode"] == "misconfigured" and "RS_AI_API_KEY" in s["status"]["error"]
    assert ai_settings.effective(db).ai_api_key is None
    # Entering it again puts it right.
    s = _hosted(admin, api_key=KEY).json()
    assert (s["key_unreadable"], s["has_saved_key"]) == (False, True)


def test_a_proposal_is_asked_with_what_was_saved(
    make_user, login, make_target, db, monkeypatch
) -> None:
    admin = login(make_user(Role.ADMIN))
    assert _hosted(admin, api_key=KEY).status_code == 200
    finding = _finding(db, make_target())
    asked: dict = {}

    def provider(settings):
        asked.update(mode=settings.ai_mode, model=settings.ai_model, key=settings.ai_api_key)
        raise ProviderError("no model in a test")

    monkeypatch.setattr(service, "model_provider", provider)
    r = admin.post("/api/ai/proposals", json={"agent": "triage", "subject_id": str(finding.id)})
    assert r.status_code == 502
    assert asked == {"mode": "anthropic", "model": "claude-sonnet-5-5", "key": KEY}


def test_the_review_of_an_upload_follows_what_was_saved(make_user, login, db, monkeypatch) -> None:
    """The worker reads the same row: a hosted model chosen on the screen is a
    hosted model to the upload's review, which sends no code to it unasked."""
    monkeypatch.setattr(get_settings(), "apk_review_hosted", False)
    assert pipeline.review_policy(db=db)[0] == pipeline.QUEUED
    assert _hosted(login(make_user(Role.ADMIN)), api_key=KEY).status_code == 200
    db.expire_all()
    state, why = pipeline.review_policy(db=db)
    assert state == pipeline.SKIPPED and "hosted model" in why


# ── the connection test ─────────────────────────────────────────────────────


class _FakeAnthropic(types.ModuleType):
    """Stands in for the ``anthropic`` package: ``models.retrieve`` answers, or
    raises, from a script."""

    class AnthropicError(Exception):
        pass

    class APIConnectionError(AnthropicError):
        pass

    class APITimeoutError(APIConnectionError):
        pass

    class APIStatusError(AnthropicError):
        status_code = 500

    class AuthenticationError(APIStatusError):
        status_code = 401

    class PermissionDeniedError(APIStatusError):
        status_code = 403

    class NotFoundError(APIStatusError):
        status_code = 404

    def __init__(self, reply) -> None:
        super().__init__("anthropic")
        self.reply = reply
        self.client_kwargs: dict = {}
        self.asked_for: list[str] = []
        module = self

        class _Models:
            def retrieve(self, model_id: str):
                module.asked_for.append(model_id)
                if isinstance(module.reply, Exception):
                    raise module.reply
                return module.reply

        class Anthropic:
            def __init__(self, **kwargs) -> None:
                module.client_kwargs = kwargs
                self.models = _Models()

        self.Anthropic = Anthropic


def test_the_test_looks_the_model_up_with_the_saved_key(make_user, login, monkeypatch) -> None:
    admin = login(make_user(Role.ADMIN))
    # Nothing to reach while the built-in proposer answers.
    r = admin.post(f"{URL}/test").json()
    assert r["ok"] is True and "built-in proposer" in r["message"]

    assert _hosted(admin, api_key=KEY).status_code == 200
    fake = _FakeAnthropic(types.SimpleNamespace(display_name="Claude Sonnet 5.5"))
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    r = admin.post(f"{URL}/test")
    assert r.json() == {"ok": True, "message": "The key is valid and Claude Sonnet 5.5 is there."}
    assert fake.asked_for == ["claude-sonnet-5-5"]
    assert fake.client_kwargs["api_key"] == KEY and fake.client_kwargs["max_retries"] == 0
    assert KEY not in r.text


@pytest.mark.parametrize(
    ("error", "says"),
    [
        ("AuthenticationError", "The key was refused"),
        ("PermissionDeniedError", "This key may not use that model"),
        ("NotFoundError", "This key has no model named claude-sonnet-5-5"),
        ("APITimeoutError", "did not answer within"),
        ("APIConnectionError", "could not be reached from this server"),
        ("APIStatusError", "answered with an error (HTTP 500)"),
    ],
)
def test_the_test_says_why_in_its_own_words(make_user, login, monkeypatch, error, says) -> None:
    admin = login(make_user(Role.ADMIN))
    assert _hosted(admin, api_key=KEY).status_code == 200
    fake = _FakeAnthropic(None)
    fake.reply = getattr(fake, error)("upstream body: request_id req_SECRET")
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    r = admin.post(f"{URL}/test").json()
    assert r["ok"] is False and says in r["message"], r
    assert "req_SECRET" not in r["message"]  # the provider's own text is not passed on


def test_a_self_hosted_endpoint_is_asked_for_its_models() -> None:
    def serving(names, status=200):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/v1/models"
            assert request.headers["authorization"] == "Bearer local-key"
            return httpx.Response(status, json={"data": [{"id": n} for n in names]})

        return SelfHostedProvider(
            "http://llm.internal:8000/v1",
            "llama3",
            "local-key",
            transport=httpx.MockTransport(handler),
        )

    assert serving(["llama3", "other"]).check(5) == "the endpoint answered and serves llama3"
    with pytest.raises(ProviderError, match="serves no model named llama3"):
        serving(["other"]).check(5)
    with pytest.raises(ProviderError, match="refused the key"):
        serving([], status=401).check(5)
    assert "no model list" in serving([], status=404).check(5)
    with pytest.raises(ProviderError, match="HTTP 503"):
        serving([], status=503).check(5)
