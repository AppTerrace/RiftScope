"""The AI layer's guard rails: what a model may see, what a model's answer may be,
and what approving a proposal may change.

No external model is ever called. Model-backed mode is exercised with a fake
provider handed to the service, the self-hosted client with a fake HTTP
transport, and the hosted client with a stand-in for the optional SDK.
"""

import json
import re
import sys
import threading
import time
import types
import uuid

import httpx
import pytest
from sqlalchemy import select

from app import redaction as shared_redaction
from app.ai import redaction, service
from app.ai.agents import AgentError
from app.ai.agents import spec as spec_agent
from app.ai.providers import (
    AiMode,
    Generation,
    InvalidModelOutput,
    ModelRefused,
    ModelTimeout,
    ModelTruncated,
    Provider,
    ProviderError,
    ProviderInfo,
)
from app.ai.providers.anthropic import AnthropicProvider
from app.ai.providers.self_hosted import SelfHostedProvider
from app.ai.types import ProposalStatus
from app.crypto import encrypt_json
from app.db import get_sessionmaker
from app.enums import (
    CatalogFunctionStatus,
    Confidence,
    FindingStatus,
    ResolutionStack,
    ScanEngine,
    Severity,
    SpecFormat,
    TargetAuthKind,
)
from app.models import (
    AiProposal,
    AuditLog,
    CatalogFunction,
    Finding,
    ResolutionGuide,
    SpecDocument,
    Target,
    User,
)
from app.rbac import Role
from app.scanning import normalize

# ── helpers ──────────────────────────────────────────────────────────────────


def _finding(db, target, **kw) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:10],
        title=kw.get("title", "Stored XSS in the comment form"),
        description=kw.get("description", "A comment is rendered without encoding."),
        severity=kw.get("severity", Severity.HIGH),
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        cwe=kw.get("cwe", "CWE-79"),
        owasp_category="A03:2021",
        endpoint="/comments",
        param=kw.get("param", "body"),
        evidence=kw.get("evidence", "GET /comments -> 200"),
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_score=8.1,
        status=kw.get("status", FindingStatus.OPEN),
        fix_note=kw.get("fix_note", ""),
        is_manual=True,
    )
    db.add(f)
    db.commit()
    return f


def _spec(db, target, count: int, filename: str = "api.yaml") -> SpecDocument:
    spec = SpecDocument(
        project_id=target.project_id,
        target_id=target.id,
        filename=filename,
        content_type="application/yaml",
        source_format=SpecFormat.OPENAPI,
        size=10,
        sha256="y" * 64,
        data=b"openapi: 3",
        uploaded_by=target.created_by,
    )
    db.add(spec)
    db.flush()
    for i in range(count):
        db.add(
            CatalogFunction(
                spec_document_id=spec.id,
                project_id=target.project_id,
                target_id=target.id,
                name=f"operation {i}",
                method="GET",
                path=f"/items/{i:03d}" if i else "/health",
                status=CatalogFunctionStatus.PENDING,
            )
        )
    db.commit()
    return spec


class FakeProvider(Provider):
    """Stands in for a model: answers from a script, records what it was sent."""

    def __init__(self, *answers) -> None:
        self.info = ProviderInfo(mode=AiMode.SELF_HOSTED, model="fake-model", offline=True)
        self.answers = list(answers)
        self.calls: list[types.SimpleNamespace] = []

    def generate(self, system: str, user: str, *, max_tokens: int, timeout_s: int) -> Generation:
        self.calls.append(
            types.SimpleNamespace(
                system=system, user=user, max_tokens=max_tokens, timeout_s=timeout_s
            )
        )
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if callable(answer):
            answer = answer(user)
        if isinstance(answer, Exception):
            raise answer
        return Generation(
            data=answer,
            raw_text="",
            model="fake-model",
            mode=AiMode.SELF_HOSTED,
            usage={"input_tokens": 100, "output_tokens": 20},
        )


@pytest.fixture
def model_mode(monkeypatch):
    """Put the service in model-backed mode with a scripted provider."""

    def _use(*answers, **settings) -> FakeProvider:
        provider = FakeProvider(*answers)
        cfg = types.SimpleNamespace(
            ai_enabled=True,
            ai_mode="self_hosted",
            air_gapped=True,
            ai_base_url="http://llm.internal:8000/v1",
            ai_model="fake-model",
            ai_timeout_s=settings.get("ai_timeout_s", 60),
            ai_total_timeout_s=settings.get("ai_total_timeout_s", 240),
        )
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(service, "model_provider", lambda _settings: provider)
        return provider

    return _use


_RATING = {
    "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    "severity": "medium",
    "confidence": "high",
    "priority": "p3",
    "false_positive": False,
    "rationale": "Reachable without authentication.",
}
_FALSE_POSITIVE = {**_RATING, "false_positive": True, "rationale": "Output is encoded."}


def _propose(client, agent: str, subject_id) -> dict:
    r = client.post("/api/ai/proposals", json={"agent": agent, "subject_id": str(subject_id)})
    assert r.status_code == 201, r.text
    return r.json()


def _forget_state(db, proposal_id: str) -> None:
    """Make a proposal look like one stored before subject states were recorded."""
    db.get(AiProposal, uuid.UUID(proposal_id)).subject_state = None
    db.commit()


# ── redaction: secrets in JSON and quoted form (REVIEW #6) ───────────────────

_SECRETS_IN_JSON = [
    ('{"password":"hunter2-is-secret"}', "hunter2-is-secret"),
    ('{"user": "bob", "password": "correct horse battery staple"}', "horse battery"),
    ('{"Authorization": "Basic dXNlcjpodW50ZXIyLXNlY3JldA=="}', "dXNlcjpodW50ZXIy"),
    ('"Proxy-Authorization": "Bearer abc.def.ghi-jkl"', "abc.def.ghi-jkl"),
    ('{"Cookie": "sid=9f8e7d6c5b4a; theme=dark"}', "9f8e7d6c5b4a"),
    ('{"set-cookie": ["sid=aa11bb22cc33; Path=/", "t=zz99yy88"]}', "aa11bb22cc33"),
    ('{"sessionId": "f3a9c2e17b00", "page": 2}', "f3a9c2e17b00"),
    ("{'api_key': 'k-1234567890'}", "k-1234567890"),
    ('{"client_secret" : "s3cr3t/with+chars=="}', "s3cr3t/with+chars"),
    ('{"access_token":"tok_live_998877", "expires_in": 3600}', "tok_live_998877"),
    ('{"body": "{\\"token\\":\\"nested-secret-value\\"}"}', "nested-secret-value"),
    ('{"X-Api-Key": "abc123def456"}', "abc123def456"),
    ("config = {'db_password' => 'p@ss w0rd!'}", "p@ss w0rd!"),
    ('headers: {"x-auth-token": "ZXhhbXBsZS10b2tlbg"}', "ZXhhbXBsZS10b2tlbg"),
]

_SECRETS_ELSEWHERE = [
    ("Authorization: Basic dXNlcjpodW50ZXIyLXNlY3JldA==", "dXNlcjpodW50ZXIy"),
    ('Authorization: Digest username="bob", response="6629fae49393a053"', "6629fae49393"),
    ("X-Api-Key: abcd1234efgh5678", "abcd1234efgh5678"),
    ("GET /cb?session=deadbeefcafe&next=/home", "deadbeefcafe"),
    ("PHPSESSID=q1w2e3r4t5y6u7; path=/", "q1w2e3r4t5y6u7"),
    ("JSESSIONID=0123456789ABCDEF.node1", "0123456789ABCDEF"),
    ("connect.sid=s%3Aabcdefghijkl.mnopqrstu", "abcdefghijkl"),
    ('password = "two words"', "two words"),
    ("retry with Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ== against the proxy", "QWxhZGRpbjpvcGVu"),
    ("token cut off eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0", "eyJhbGciOiJIUzI1"),
]


@pytest.mark.parametrize(("text", "secret"), _SECRETS_IN_JSON + _SECRETS_ELSEWHERE)
def test_redaction_masks_secrets_in_every_form(text: str, secret: str) -> None:
    assert secret in text  # the sample really carries it
    for name, out in (
        ("model input", redaction.redact(text).text),
        ("stored evidence", normalize.redact(text)),  # the same rules, shared
    ):
        assert secret not in out, f"{name}: {out}"
        assert "[REDACTED:" in out, f"{name}: {out}"


def test_redaction_keeps_json_shape_and_non_secrets() -> None:
    doc = {
        "username": "bob",
        "password": "hunter2-is-secret",
        "Authorization": "Basic dXNlcjpodW50ZXIy",
        "page": 3,
        "note": "plain text stays",
    }
    r = redaction.redact(json.dumps(doc))
    out = json.loads(r.text)  # still valid JSON: the quotes around values are kept
    assert out == {
        "username": "bob",
        "password": "[REDACTED:secret]",
        "Authorization": "[REDACTED:auth_header]",
        "page": 3,
        "note": "plain text stays",
    }
    assert r.hits == {"secret": 1, "auth_header": 1}
    # Words that merely contain a session/secret word are left alone.
    plain = "inside=true&assess=high&considered=yes a session started; the cookie policy is strict"
    assert redaction.redact(plain).text == plain


def test_evidence_redaction_keeps_what_a_finding_needs() -> None:
    """The scan engine uses the same rules but keeps cookie flags, hashes and
    timestamps: they are the evidence, not secrets."""
    line = "Set-Cookie: sid=abc123secret; Path=/; HttpOnly; SameSite=Lax, theme=dark; Path=/"
    out = normalize.redact(line)
    assert "abc123secret" not in out and "dark" not in out
    assert out == (
        "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly; SameSite=Lax, "
        "theme=[REDACTED:cookie]; Path=/"
    )
    digest = "sha256 " + "ab12" * 16 + " seen at 1731234567890"
    assert normalize.redact(digest) == digest  # evidence profile
    assert "[REDACTED:" in redaction.redact(digest).text  # a model gets neither
    assert normalize.redact("card 4111 1111 1111 1111") == "card [REDACTED:card_number]"
    assert shared_redaction.EVIDENCE_SKIP != shared_redaction.MODEL_SKIP


def test_redaction_runs_in_linear_time_on_hostile_input() -> None:
    """Evidence is whatever a target sent. No pattern may be made to retry a
    long run from each of its characters."""
    hostile = [
        "eyJ-" * 50_000,
        "a." * 100_000,
        "ab" * 100_000 + "://",
        "tokentoken" * 20_000,
        "-----BEGIN PRIVATE KEY-----" * 8_000,
        '"' * 200_000,
        '"password' * 20_000,
        "session" * 30_000 + "=",
        "A1+/" * 50_000,
        "1 2-" * 50_000,
    ]
    started = time.monotonic()
    for text in hostile:
        assert len(text) >= 150_000
        redaction.redact(text)
        normalize.redact(text)
    assert time.monotonic() - started < 20


# ── the target's stored credentials are scrubbed from model input (#6) ───────

_TOKEN = "s3cr3t-Target-T0ken-9f8e7d"
_COOKIE_VALUE = "c00kie-va1ue-for-the-scanner"


def _target_with_credentials(db, make_target):
    target = make_target(ready=True)
    target.auth_kind = TargetAuthKind.HEADER
    target.auth_config = {"header_name": "Authorization"}
    target.auth_secret_enc = encrypt_json({"header_value": f"Bearer {_TOKEN}"})
    # A second target in the same project, with a cookie credential of its own.
    other = Target(
        project_id=target.project_id,
        type="web_app",
        label="Admin",
        base_url="https://admin.example.test",
        hostname="admin.example.test",
        verification_token="x",
        created_by=target.created_by,
        auth_kind=TargetAuthKind.COOKIE,
        auth_config={},
        auth_secret_enc=encrypt_json({"cookie": f"sid={_COOKIE_VALUE}; theme=dark"}),
    )
    db.add(other)
    db.commit()
    return target


def test_stored_target_credentials_never_reach_a_model(
    client, make_user, login, make_target, db, model_mode
):
    """A tester pasted the scanner's own credential into a manual finding, in a
    shape no pattern recognises. The exact stored values are masked anyway —
    for any target of the project, in data and in structured context."""
    login(make_user(Role.LEAD))
    target = _target_with_credentials(db, make_target)
    finding = _finding(
        db,
        target,
        title=f"Replay works with {_TOKEN}",
        description=f"Sent the header value {_TOKEN} and got the admin page.",
        evidence=f"probe used {_COOKIE_VALUE} from the other target, and Bearer {_TOKEN}",
    )
    provider = model_mode(_RATING)
    p = _propose(client, "triage", finding.id)

    (call,) = provider.calls
    sent = call.system + call.user
    assert _TOKEN not in sent and _COOKIE_VALUE not in sent
    assert "[REDACTED:credential]" in sent
    assert p["redaction"]["credential"] >= 3

    # The spec agent puts the filename in its structured context; that is
    # scrubbed as part of the finished prompt.
    spec = _spec(db, target, 2, filename=f"export-{_TOKEN}.yaml")
    provider = model_mode(lambda user: {"dispositions": [], "notes": []})
    p = _propose(client, "spec", spec.id)
    assert _TOKEN not in provider.calls[0].user
    assert p["redaction"]["credential"] >= 1

    # The built-in proposer sees scrubbed data too (nothing is stored unscrubbed).
    scrubber = redaction.credential_scrubber(db, target.project_id)
    assert scrubber(f"x {_TOKEN} y") == "x [REDACTED:credential] y"
    assert redaction.credential_scrubber(db, None)("unchanged") == "unchanged"


def test_login_username_is_not_treated_as_a_secret(make_target, db) -> None:
    target = make_target(ready=True)
    target.auth_kind = TargetAuthKind.FORM
    target.auth_config = {"login_url": "https://api.example.test/login", "username": "admin"}
    target.auth_secret_enc = encrypt_json({"password": "Tr0ub4dor&3-long"})
    db.commit()
    scrub = redaction.credential_scrubber(db, target.project_id)
    assert scrub("the admin panel accepts Tr0ub4dor&3-long") == (
        "the admin panel accepts [REDACTED:credential]"
    )


# ── a model's answer: wrong shape, cut off, refused, slow (REVIEW #22) ───────


def test_model_answer_in_the_wrong_shape_is_a_502_that_says_why(
    client, make_user, login, make_target, db, model_mode
):
    login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    for answer, expect in (
        ({"severity": "catastrophic", "confidence": "high", "priority": "p1"}, "severity"),
        ({"severity": "high"}, "confidence"),
        ({"severity": ["high"], "confidence": None, "priority": 1}, "severity"),
        ({}, "severity"),
    ):
        model_mode(answer)
        r = client.post(
            "/api/ai/proposals", json={"agent": "triage", "subject_id": str(finding.id)}
        )
        assert r.status_code == 502, r.text
        detail = r.json()["detail"]
        assert "did not fit the triage proposal format" in detail and expect in detail
    assert db.query(AiProposal).count() == 0


def test_model_failures_are_reported_as_what_they_are(
    client, make_user, login, make_target, db, model_mode
):
    login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    for error, expect in (
        (ModelTruncated("the model's reply was cut off at its output limit"), "cut off"),
        (ModelRefused("the hosted model declined this request (category: cyber)"), "declined"),
        (ModelTimeout("the hosted model did not answer within 60s"), "did not answer"),
        (InvalidModelOutput("the model returned no text content"), "no text content"),
    ):
        model_mode(error)
        r = client.post(
            "/api/ai/proposals", json={"agent": "triage", "subject_id": str(finding.id)}
        )
        assert r.status_code == 502 and expect in r.json()["detail"], r.text


def test_model_text_is_made_storable(client, make_user, login, make_target, db, model_mode):
    login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    model_mode({**_RATING, "rationale": "NUL \x00 and bell \x07 from the model"})
    p = _propose(client, "triage", finding.id)
    assert p["rationale"] == "NUL  and bell  from the model"


def _self_hosted(handler) -> SelfHostedProvider:
    return SelfHostedProvider(
        "http://llm.internal:8000/v1", "local-model", transport=httpx.MockTransport(handler)
    )


def _completion(message: dict, finish: str = "stop", **extra) -> dict:
    return {"choices": [{"message": message, "finish_reason": finish}], **extra}


def _ask(provider: Provider, max_tokens: int = 500, timeout_s: int = 30) -> Generation:
    return provider.generate("system", "user", max_tokens=max_tokens, timeout_s=timeout_s)


def test_self_hosted_reads_ordinary_and_awkward_replies() -> None:
    seen = {}

    def ok(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json=_completion(
                {"content": '{"a": 1}'}, usage={"prompt_tokens": 11, "completion_tokens": 4}
            ),
        )

    gen = _ask(_self_hosted(ok))
    assert gen.data == {"a": 1} and gen.usage == {"input_tokens": 11, "output_tokens": 4}
    assert seen["body"]["max_tokens"] == 500 and seen["body"]["temperature"] == 0

    parts = {"content": [{"type": "text", "text": '{"a":'}, {"type": "text", "text": " 2}"}]}
    replies = [
        (_completion(parts, usage=None), {"a": 2}),
        (
            _completion({"content": '```json\n{"a": 3}\n```'}, usage={"prompt_tokens": None}),
            {"a": 3},
        ),
    ]
    for body, expected in replies:
        gen = _ask(_self_hosted(lambda _r, body=body: httpx.Response(200, json=body)))
        assert gen.data == expected and gen.usage == {"input_tokens": 0, "output_tokens": 0}


def test_self_hosted_reports_unusable_replies_cleanly() -> None:
    cases = [
        (_completion({"content": None}), InvalidModelOutput, "no text content"),
        (_completion({"content": None, "tool_calls": [{}]}, "tool_calls"), InvalidModelOutput, ""),
        (_completion({"content": ""}), InvalidModelOutput, "no text content"),
        (_completion({"content": 42}), InvalidModelOutput, "no text content"),
        (
            _completion({"content": '{"dispositions": [{"function_'}, "length"),
            ModelTruncated,
            "cut off",
        ),
        (_completion({"content": None}, "content_filter"), ModelRefused, "declined"),
        (
            _completion({"content": None, "refusal": "I can't help with that."}),
            ModelRefused,
            "can't help",
        ),
        (_completion({"content": "not json at all"}), InvalidModelOutput, "no JSON object"),
        (_completion({"content": "[1, 2]"}), InvalidModelOutput, ""),
        ({"choices": []}, ProviderError, "unexpected response shape"),
        ({"choices": ["x"]}, ProviderError, "unexpected response shape"),
        ({"error": {"message": "model not loaded"}}, ProviderError, "unexpected response shape"),
        (["not", "an", "object"], ProviderError, "unexpected response shape"),
    ]
    for body, exc, expect in cases:
        with pytest.raises(exc) as caught:
            _ask(_self_hosted(lambda _r, body=body: httpx.Response(200, json=body)))
        assert expect in str(caught.value), (body, str(caught.value))

    with pytest.raises(ProviderError, match="HTTP 503"):
        _ask(_self_hosted(lambda _r: httpx.Response(503, text="loading")))
    with pytest.raises(ProviderError, match="non-JSON"):
        _ask(_self_hosted(lambda _r: httpx.Response(200, text="<html>proxy error</html>")))

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    with pytest.raises(ProviderError, match="unreachable"):
        _ask(_self_hosted(refuse))


def test_self_hosted_call_is_bounded_in_time(monkeypatch) -> None:
    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    with pytest.raises(ModelTimeout, match="within 7s"):
        _ask(_self_hosted(slow), timeout_s=7)

    # A server that keeps the connection busy past the deadline is cut off too:
    # httpx's own timeout only limits the wait for each chunk.
    from app.ai.providers import self_hosted

    clock = iter([0.0, 100.0, 200.0, 300.0])
    monkeypatch.setattr(self_hosted, "_now", lambda: next(clock))
    body = json.dumps(_completion({"content": "{}"})).encode()
    with pytest.raises(ModelTimeout, match="did not finish"):
        _ask(_self_hosted(lambda _r: httpx.Response(200, content=body)), timeout_s=30)


class _FakeAnthropic(types.ModuleType):
    """A stand-in for the optional ``anthropic`` SDK: records how the client was
    built and called, and replies from a script."""

    class AnthropicError(Exception):
        pass

    class APITimeoutError(AnthropicError):
        pass

    def __init__(self, reply) -> None:
        super().__init__("anthropic")
        self.reply = reply
        self.client_kwargs: dict = {}
        self.request: dict = {}
        module = self

        class _Messages:
            def create(self, **kwargs):
                module.request = kwargs
                if isinstance(module.reply, Exception):
                    raise module.reply
                return module.reply

        class Anthropic:
            def __init__(self, **kwargs) -> None:
                module.client_kwargs = kwargs
                self.messages = _Messages()

        self.Anthropic = Anthropic


def _message(text: str | None, stop_reason: str, **extra) -> types.SimpleNamespace:
    content = [types.SimpleNamespace(type="thinking", thinking="")]
    if text is not None:
        content.append(types.SimpleNamespace(type="text", text=text))
    return types.SimpleNamespace(
        content=content,
        stop_reason=stop_reason,
        stop_details=extra.get("stop_details"),
        usage=types.SimpleNamespace(input_tokens=120, output_tokens=45),
    )


def _hosted(monkeypatch, reply) -> tuple[AnthropicProvider, _FakeAnthropic]:
    fake = _FakeAnthropic(reply)
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    return AnthropicProvider("test-key", "claude-opus-5-5"), fake


def test_hosted_provider_checks_why_the_reply_ended(monkeypatch) -> None:
    provider, fake = _hosted(monkeypatch, _message('{"severity": "high"}', "end_turn"))
    gen = _ask(provider, max_tokens=1500, timeout_s=60)
    assert gen.data == {"severity": "high"}
    assert gen.usage == {"input_tokens": 120, "output_tokens": 45}
    # One retry, and the time allowed is split across the attempts: the call
    # takes about timeout_s at worst, not (retries + 1) x timeout_s.
    assert fake.client_kwargs["max_retries"] == 1 and fake.client_kwargs["timeout"] == 30
    # Thinking is spent from the same budget as the answer, so there is headroom.
    assert fake.request["max_tokens"] == 7500
    assert fake.request["thinking"] == {"type": "adaptive"}
    assert fake.request["model"] == "claude-opus-5-5"

    provider, _ = _hosted(monkeypatch, _message('{"dispositions": [{"functio', "max_tokens"))
    with pytest.raises(ModelTruncated, match="cut off at its output limit"):
        _ask(provider)

    refusal = types.SimpleNamespace(category="cyber", explanation="Declined by policy.")
    provider, _ = _hosted(monkeypatch, _message(None, "refusal", stop_details=refusal))
    with pytest.raises(ModelRefused) as caught:
        _ask(provider)
    assert "category: cyber" in str(caught.value) and "Declined by policy." in str(caught.value)

    provider, _ = _hosted(monkeypatch, _message(None, "refusal"))  # no details given
    with pytest.raises(ModelRefused, match="declined this request"):
        _ask(provider)

    for stop in ("pause_turn", "tool_use", "model_context_window_exceeded"):
        provider, _ = _hosted(monkeypatch, _message(None, stop))
        with pytest.raises(ProviderError):
            _ask(provider)

    provider, _ = _hosted(monkeypatch, _message(None, "end_turn"))  # only a thinking block
    with pytest.raises(InvalidModelOutput, match="empty reply"):
        _ask(provider)

    provider, fake = _hosted(monkeypatch, None)
    fake.reply = fake.APITimeoutError("timed out")
    with pytest.raises(ModelTimeout, match="within 30s"):
        _ask(provider, timeout_s=30)
    fake.reply = fake.AnthropicError("529 overloaded")
    with pytest.raises(ProviderError, match="overloaded"):
        _ask(provider)


# ── the spec agent beyond thirty functions (REVIEW #22) ──────────────────────

_FN_ID = re.compile(r'"function_id": "([0-9a-f-]{36})"')


def _answer_batch(user: str) -> dict:
    ids = _FN_ID.findall(user)
    return {
        "dispositions": [
            {
                "function_id": fid,
                "disposition": "approve",
                "data_sensitivity": "internal",
                "reason": "In scope.",
            }
            for fid in ids
        ],
        "notes": [f"batch of {len(ids)}"],
    }


def test_spec_agent_batches_a_large_catalog(client, make_user, login, make_target, db, model_mode):
    login(make_user(Role.LEAD))
    spec = _spec(db, make_target(ready=True), 95)
    provider = model_mode(_answer_batch)
    p = _propose(client, "spec", spec.id)

    assert [len(_FN_ID.findall(c.user)) for c in provider.calls] == [40, 40, 15]
    # Each call's output budget covers the functions it was asked about.
    for call in provider.calls:
        asked = len(_FN_ID.findall(call.user))
        assert call.max_tokens >= spec_agent.TOKENS_PER_FUNCTION * asked
        assert call.timeout_s <= 60
    ids = [d["function_id"] for d in p["proposed"]["dispositions"]]
    assert len(ids) == len(set(ids)) == 95
    assert p["usage"] == {"input_tokens": 300, "output_tokens": 60, "requests": 3}
    assert "95 of 95 pending functions reviewed" in p["summary"]

    assert client.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    db.expire_all()
    statuses = {f.status for f in db.query(CatalogFunction).all()}
    assert statuses == {CatalogFunctionStatus.APPROVED}


def test_spec_agent_keeps_what_was_answered_when_the_model_stops(
    client, make_user, login, make_target, db, model_mode
):
    login(make_user(Role.LEAD))
    spec = _spec(db, make_target(ready=True), 95)
    model_mode(_answer_batch, ModelTimeout("the self-hosted model did not answer within 60s"))
    p = _propose(client, "spec", spec.id)
    assert len(p["proposed"]["dispositions"]) == 40
    note = p["proposed"]["notes"][0]
    assert "1 of 3 batches" in note and "40 of 95" in note and "did not answer" in note
    assert "40 of 95 pending functions reviewed" in p["summary"]

    a = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert a.status_code == 200 and a.json()["apply_ref"] == "catalog_functions:40"
    db.expire_all()
    pending = (
        db.query(CatalogFunction)
        .filter(CatalogFunction.status == CatalogFunctionStatus.PENDING)
        .count()
    )
    assert pending == 55  # still there for the next proposal


def test_spec_agent_ignores_answers_it_did_not_ask_for(
    client, make_user, login, make_target, db, model_mode
):
    login(make_user(Role.LEAD))
    spec = _spec(db, make_target(ready=True), 3)

    def chatty(user: str) -> dict:
        answer = _answer_batch(user)
        first = answer["dispositions"][0]
        stranger = {**first, "function_id": str(uuid.uuid4())}
        answer["dispositions"] += [{**first, "disposition": "exclude"}, stranger]
        return answer

    model_mode(chatty)
    p = _propose(client, "spec", spec.id)
    kept = p["proposed"]["dispositions"]
    assert len(kept) == 3 and {d["disposition"] for d in kept} == {"approve"}  # first wins


def test_proposal_time_budget(client, make_user, login, make_target, db, model_mode):
    login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    provider = model_mode(_RATING, ai_total_timeout_s=0)
    r = client.post("/api/ai/proposals", json={"agent": "triage", "subject_id": str(finding.id)})
    assert r.status_code == 502 and "time budget ran out" in r.json()["detail"]
    assert provider.calls == []

    # A call is given the smaller of the per-call limit and what is left overall.
    provider = model_mode(_RATING, ai_timeout_s=60, ai_total_timeout_s=20)
    _propose(client, "triage", finding.id)
    assert 1 <= provider.calls[0].timeout_s <= 20


# ── approving a proposal obeys the finding lifecycle (REVIEW #7) ─────────────


def _status(db, finding) -> FindingStatus:
    db.expire_all()
    return db.get(Finding, finding.id).status


def test_false_positive_proposal_applies_to_an_open_finding(
    client, make_user, login, make_target, db, model_mode
):
    login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    model_mode(_FALSE_POSITIVE)
    p = _propose(client, "triage", finding.id)
    # A model that calls a finding a false positive has proposed a retest and
    # nothing else: the evidence it read is the target's own text, which can
    # argue for its own harmlessness (AI-5).
    assert p["title"] == "Doubted: check it again before deciding"
    assert p["proposed"]["false_positive"] is False and p["proposed"]["retest_suggested"] is True
    a = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert a.status_code == 200 and a.json()["apply_ref"] == "retest_suggested"
    assert _status(db, finding) == FindingStatus.OPEN
    db.expire_all()
    assert "Doubted by the triage agent" in db.get(Finding, finding.id).triage_note
    assert "Output is encoded." in db.get(Finding, finding.id).triage_note
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.update").order_by(AuditLog.id.desc())
    ).first()
    assert entry.details["retest_suggested"] is True and "to" not in entry.details
    assert entry.details["ai_proposal"] == p["id"]


@pytest.mark.parametrize(
    "later",
    [FindingStatus.CLOSED, FindingStatus.RISK_ACCEPTED, FindingStatus.FIX_CLAIMED],
)
def test_stale_false_positive_proposal_cannot_override_the_lifecycle(
    client, make_user, login, make_target, db, model_mode, later
):
    """The proposal was written while the finding was open. Since then people
    moved it on. Approving the old proposal must not drag it to false positive."""
    login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    model_mode(_FALSE_POSITIVE)
    p = _propose(client, "triage", finding.id)
    finding.status = later
    db.commit()

    r = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "changed after this proposal was made (status)" in r.text
    assert _status(db, finding) == later

    # A proposal stored before a doubt stopped being a verdict still says
    # "false positive". Whatever the finding's state, it is not applied.
    _forget_state(db, p["id"])
    old = db.get(AiProposal, uuid.UUID(p["id"]))
    old.proposed = {**old.proposed, "false_positive": True, "retest_suggested": False}
    db.commit()
    r = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "does not mark a finding a false positive" in r.text
    assert _status(db, finding) == later
    assert db.get(AiProposal, uuid.UUID(p["id"])).status == ProposalStatus.PENDING
    # It can still be rejected, which is the way out.
    assert client.post(f"/api/ai/proposals/{p['id']}/reject", json={}).status_code == 200


def test_rating_proposal_never_overwrites_a_confirmed_severity(
    client, make_user, login, make_target, db
):
    login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True), severity=Severity.HIGH)
    p = _propose(client, "triage", finding.id)  # built-in proposer: a "high" rating
    confirmed = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    r = client.post(
        f"/api/findings/{finding.id}/confirm-severity", json={"cvss4_vector": confirmed}
    )
    assert r.status_code == 200 and r.json()["severity_confirmed"] is True
    human = r.json()

    r = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "changed after this proposal was made" in r.text
    assert "severity confirmation" in r.text
    _forget_state(db, p["id"])
    r = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "confirmed by a person" in r.text

    now = client.get(f"/api/findings/{finding.id}").json()
    for key in ("severity", "cvss4_vector", "cvss4_score", "priority", "severity_confirmed"):
        assert now[key] == human[key]

    # A new proposal for the confirmed finding is refused the same way.
    p2 = _propose(client, "triage", finding.id)
    assert client.post(f"/api/ai/proposals/{p2['id']}/approve").status_code == 409


def test_spec_proposal_leaves_decided_functions_alone(client, make_user, login, make_target, db):
    lead = make_user(Role.LEAD)
    login(lead)
    spec = _spec(db, make_target(ready=True), 4)
    p = _propose(client, "spec", spec.id)  # built-in: exclude /health, approve the rest
    fns = {f.path: f for f in db.query(CatalogFunction).all()}

    # Since the proposal, a tester took one function out of scope and approved
    # the health check on purpose.
    r = client.patch(f"/api/functions/{fns['/items/001'].id}", json={"status": "excluded"})
    assert r.status_code == 200
    r = client.patch(f"/api/functions/{fns['/health'].id}", json={"status": "approved"})
    assert r.status_code == 200

    a = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert a.status_code == 200, a.text
    assert a.json()["apply_ref"] == "catalog_functions:2 (skipped 2 already decided)"
    db.expire_all()
    after = {f.path: f.status for f in db.query(CatalogFunction).all()}
    assert after == {
        "/health": CatalogFunctionStatus.APPROVED,  # the person's decision stands
        "/items/001": CatalogFunctionStatus.EXCLUDED,  # not pulled back into scope
        "/items/002": CatalogFunctionStatus.APPROVED,
        "/items/003": CatalogFunctionStatus.APPROVED,
    }


def test_spec_proposal_is_refused_once_people_decided_everything(
    client, make_user, login, make_target, db
):
    login(make_user(Role.LEAD))
    target = make_target(ready=True)
    spec = _spec(db, target, 3)
    p = _propose(client, "spec", spec.id)
    # A person approves the catalog with nothing ticked: everything is excluded.
    r = client.post(f"/api/specs/{spec.id}/approve", json={"approved_function_ids": []})
    assert r.status_code == 200
    r = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "catalog approval" in r.text
    _forget_state(db, p["id"])
    r = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "already been decided" in r.text
    db.expire_all()
    assert {f.status for f in db.query(CatalogFunction).all()} == {CatalogFunctionStatus.EXCLUDED}


def test_a_proposal_can_only_be_decided_once(client, make_user, login, make_target, db):
    """Two requests both read the proposal as pending. The second must find the
    first one's decision under the row lock, not act on its stale copy."""
    lead = make_user(Role.LEAD)
    login(lead)
    finding = _finding(db, make_target(ready=True))
    p = _propose(client, "remediation", finding.id)
    pid = uuid.UUID(p["id"])

    make_session = get_sessionmaker()
    with make_session() as one, make_session() as two:
        first = one.get(AiProposal, pid)
        second = two.get(AiProposal, pid)
        assert first.status == second.status == ProposalStatus.PENDING
        service.approve(one, first, one.get(User, lead.id))
        with pytest.raises(AgentError, match="already been decided"):
            service.approve(two, second, two.get(User, lead.id))
        with pytest.raises(AgentError, match="already been decided"):
            service.reject(two, two.get(AiProposal, pid), two.get(User, lead.id))
    db.expire_all()
    assert db.get(AiProposal, pid).status == ProposalStatus.APPLIED
    approvals = db.scalars(select(AuditLog).where(AuditLog.action == "ai.approve")).all()
    assert len(approvals) == 1


def test_concurrent_approval_waits_for_the_lock(client, make_user, login, make_target, db):
    lead = make_user(Role.LEAD)
    login(lead)
    finding = _finding(db, make_target(ready=True))
    p = _propose(client, "remediation", finding.id)
    pid = uuid.UUID(p["id"])
    make_session = get_sessionmaker()
    outcome: dict = {}

    def approve_in_another_request() -> None:
        with make_session() as s:
            stale = s.get(AiProposal, pid)  # read while still pending
            outcome["read"] = stale.status
            ready.set()
            go.wait(5)
            try:
                service.approve(s, stale, s.get(User, lead.id))
                outcome["result"] = "approved"
            except AgentError as e:
                outcome["result"] = str(e)

    ready, go = threading.Event(), threading.Event()
    worker = threading.Thread(target=approve_in_another_request)
    with make_session() as holder:
        # This request is mid-decision: it holds the row lock.
        locked = holder.scalar(
            select(AiProposal).where(AiProposal.id == pid).with_for_update(of=AiProposal)
        )
        worker.start()
        assert ready.wait(5)
        go.set()
        worker.join(0.7)
        assert worker.is_alive(), "the second approval did not wait for the lock"
        locked.status = ProposalStatus.REJECTED
        holder.commit()
    worker.join(10)
    assert outcome == {
        "read": ProposalStatus.PENDING,
        "result": "this proposal has already been decided",
    }
    db.expire_all()
    assert db.get(Finding, finding.id).fix_note == ""  # nothing was applied


# ── remediation: the finding's note and the shared library (REVIEW #8) ───────


def test_remediation_approval_adds_to_an_existing_fix_note(
    client, make_user, login, make_target, db
):
    login(make_user(Role.LEAD, email="lead@example.test"))
    human_note = "Agreed with the client: encode in the template layer, ticket WEB-412."
    finding = _finding(db, make_target(ready=True), fix_note=human_note)
    p = _propose(client, "remediation", finding.id)
    proposed = p["proposed"]["permanent_fix"]

    a = client.post(f"/api/ai/proposals/{p['id']}/approve")
    assert a.status_code == 200
    assert a.json()["apply_ref"].endswith("(added below the existing fix note)")
    db.expire_all()
    note = db.get(Finding, finding.id).fix_note
    assert note.startswith(human_note + "\n\n[AI-proposed remediation, approved by Lead on ")
    assert note.endswith(proposed)

    # Approving the same advice again does not stack copies of it.
    p2 = _propose(client, "remediation", finding.id)
    a2 = client.post(f"/api/ai/proposals/{p2['id']}/approve")
    assert a2.status_code == 200 and a2.json()["apply_ref"] == f"finding:{finding.id}"
    db.expire_all()
    assert db.get(Finding, finding.id).fix_note == note


@pytest.fixture
def scratch_library(db):
    """Library entries for made-up CWEs, removed afterwards: the resolution
    library is reference data shared by the whole test session."""
    cwes = ("CWE-99801", "CWE-99802")
    db.add(
        ResolutionGuide(
            cwe=cwes[0],
            stack=ResolutionStack.GENERIC,
            title="House guidance for widget flaws",
            summary="Written and reviewed by the team.",
            short_term="Disable the widget.",
            permanent_fix="Rebuild the widget with the safe API.",
            code_example="widget.safe()",
            code_language="python",
            references=["https://wiki.example.test/widgets"],
        )
    )
    db.commit()
    yield cwes
    db.rollback()
    db.query(ResolutionGuide).filter(ResolutionGuide.cwe.in_(cwes)).delete(
        synchronize_session=False
    )
    db.commit()


def _guide(db, cwe: str) -> ResolutionGuide | None:
    db.expire_all()
    return db.scalar(
        select(ResolutionGuide).where(
            ResolutionGuide.cwe == cwe, ResolutionGuide.stack == ResolutionStack.GENERIC
        )
    )


_ADVICE = {
    "summary": "Model-written summary.",
    "short_term": "Model-written mitigation.",
    "permanent_fix": "Model-written permanent fix.",
    "code_example": "widget.fixed()",
    "code_language": "python",
    "references": ["https://example.test/model"],
}


def test_promotion_to_the_library_is_explicit_audited_and_admin_only(
    client, make_user, login, make_target, db, model_mode, scratch_library
):
    existing_cwe, new_cwe = scratch_library
    lead = make_user(Role.LEAD)
    admin = make_user(Role.ADMIN)
    login(lead)
    target = make_target(ready=True)
    finding = _finding(db, target, title="Widget flaw", cwe=existing_cwe)
    model_mode(_ADVICE)
    p = _propose(client, "remediation", finding.id)
    promote = f"/api/ai/proposals/{p['id']}/promote"

    # Approving writes the finding only: the shared entry is untouched.
    assert client.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    assert _guide(db, existing_cwe).permanent_fix == "Rebuild the widget with the safe API."
    label, _, note = db.get(Finding, finding.id).fix_note.partition("\n")
    assert label.startswith("[AI-proposed remediation, approved by ") and label.endswith("]")
    assert note == "Model-written permanent fix."

    # A Lead can approve proposals but does not manage the shared library.
    assert client.post(promote, json={"replace": True}).status_code == 403

    login(admin)
    # Replacing existing guidance has to be asked for.
    r = client.post(promote, json={})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "guide_exists"
    assert "House guidance for widget flaws" in r.json()["detail"]["message"]
    assert _guide(db, existing_cwe).permanent_fix == "Rebuild the widget with the safe API."

    r = client.post(promote, json={"replace": True})
    assert r.status_code == 200, r.text
    assert r.json()["apply_ref"] == f"finding:{finding.id}; resolution:{existing_cwe}/generic"
    guide = _guide(db, existing_cwe)
    assert guide.title == "House guidance for widget flaws"  # the entry, updated in place
    # Read by every project from here on, and it says a model wrote it.
    assert guide.summary.startswith(f"[AI-proposed guidance, promoted by {admin.name} on ")
    assert (guide.permanent_fix, guide.code_example) == (
        "Model-written permanent fix.",
        "widget.fixed()",
    )
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "resolution.promote")).one()
    assert entry.actor_id == admin.id and entry.actor_email == ""
    assert entry.details["replaced"] is True and entry.details["ai_proposal"] == p["id"]
    # What was replaced is in the audit record, so it is not lost.
    assert entry.details["previous"]["permanent_fix"] == "Rebuild the widget with the safe API."
    assert client.get("/api/audit/verify").json()["ok"] is True

    # A CWE with no entry yet: promotion creates one, no "replace" needed.
    fresh = _finding(db, target, title="Another widget flaw", cwe=new_cwe)
    p2 = _propose(client, "remediation", fresh.id)
    assert client.post(f"/api/ai/proposals/{p2['id']}/promote", json={}).status_code == 409
    assert _guide(db, new_cwe) is None  # not before it is approved
    assert client.post(f"/api/ai/proposals/{p2['id']}/approve").status_code == 200
    assert _guide(db, new_cwe) is None  # and not by approving it
    r = client.post(f"/api/ai/proposals/{p2['id']}/promote", json={})
    assert r.status_code == 200, r.text
    assert _guide(db, new_cwe).permanent_fix == "Model-written permanent fix."


def test_promotion_refuses_what_is_not_general_guidance(client, make_user, login, make_target, db):
    login(make_user(Role.ADMIN))
    target = make_target(ready=True)
    # Advice for one missing header is not guidance for all of CWE-1021.
    header = _finding(
        db,
        target,
        title="Missing security header: content-security-policy",
        cwe="CWE-1021",
        param="content-security-policy",
    )
    before = _guide(db, "CWE-1021").permanent_fix
    p = _propose(client, "remediation", header.id)
    assert client.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    r = client.post(f"/api/ai/proposals/{p['id']}/promote", json={"replace": True})
    assert r.status_code == 409 and "written for one finding" in r.json()["detail"]
    assert _guide(db, "CWE-1021").permanent_fix == before

    # Only remediation proposals carry guidance.
    rating = _propose(client, "triage", _finding(db, target).id)
    assert client.post(f"/api/ai/proposals/{rating['id']}/approve").status_code == 200
    r = client.post(f"/api/ai/proposals/{rating['id']}/promote", json={"replace": True})
    assert r.status_code == 409 and "only a remediation proposal" in r.json()["detail"]
    assert client.post(f"/api/ai/proposals/{uuid.uuid4()}/promote", json={}).status_code == 404


# ── Credential shapes the November 2026 review found left in the clear ───────


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("user=admin&pass=S3cretPass!", "S3cretPass!"),
        ('{"pass":"S3cretPass!","name":"x"}', "S3cretPass!"),
        ("curl -u admin:S3cretPass! https://h.test/x", "S3cretPass!"),
        ("curl --user 'admin:S3cret Pass' https://h.test/x", "S3cret Pass"),
        ("GET /maps?key=abcd1234efgh5678&q=1", "abcd1234efgh5678"),
        ("GET /x?auth=tok_live_998877&y=2", "tok_live_998877"),
        ("GET /x?a=1&sig=ZmFrZXNpZ25hdHVyZQ&b=2", "ZmFrZXNpZ25hdHVyZQ"),
        ("Ocp-Apim-Subscription-Key: 0123456789abcdef0123456789abcdef", "0123456789abcdef"),
        ("X-Vault-Token: hvs.CAESIJlU9EXAMPLE", "hvs.CAESIJlU9EXAMPLE"),
        ("key sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234567890 leaked", "AbCdEfGhIjKlMnOp"),
        ("glpat-AbCdEfGhIjKlMnOpQrSt", "AbCdEfGhIjKlMnOpQrSt"),
        ("remember_me=abcdef1234567890; Path=/", "abcdef1234567890"),
        # A placeholder elsewhere in the match does not switch the rule off.
        ("Cookie: auth=SESSIONVALUE123; note=[REDACTED:x]", "SESSIONVALUE123"),
        ('"password": "hunter2-and [REDACTED:x]"', "hunter2-and"),
    ],
)
def test_more_credential_shapes_are_masked(text: str, secret: str) -> None:
    for skip in (shared_redaction.MODEL_SKIP, shared_redaction.EVIDENCE_SKIP):
        out = shared_redaction.redact(text, skip=skip)
        assert secret not in out.text, out.text
        assert "[REDACTED:" in out.text and out.total >= 1


def test_the_new_rules_leave_ordinary_evidence_alone() -> None:
    plain = [
        '{"passenger_count": 3, "author": "Jane", "keyboard": "us", "signal": "ok"}',
        "The monkey has a bypass; compass points north. key findings: none",
        "Content-Type: text/html\nCache-Control: no-store\nX-Request-Id: 12345",
        '{"key": "color", "value": "red"}',
        "Allow: GET, PUT; Keep-Alive: timeout=5",
        "GET /.env -> HTTP 200 (text/plain); 21 characters, SHA-256 0123456789abcdef…",
    ]
    for text in plain:
        out = shared_redaction.redact(text, skip=shared_redaction.EVIDENCE_SKIP)
        assert out.text == text and out.total == 0, out.text


def test_what_is_already_masked_is_neither_masked_again_nor_counted_again() -> None:
    once = shared_redaction.redact(
        "Cookie: sid=abcdef123456\napikey=ZZZZ1111YYYY2222\npass=hunter22"
    )
    twice = shared_redaction.redact(once.text)
    assert twice.text == once.text and twice.total == 0
    assert "]]" not in once.text
