"""Design documents: split into sections, read into items, reviewed by a person.

What a reader writes is held to the document: an item whose sentence is not
in the section it was handed is dropped. A document goes to a model outside
the installation only where the project says so."""

from __future__ import annotations

import io
import types
import uuid

import pytest

from app.ai import routing, service
from app.ai.providers.base import AiMode, Generation, Provider, ProviderError, ProviderInfo
from app.db import get_sessionmaker
from app.design import documents, linking, reader, sections
from app.design import items as design_items
from app.enums import CatalogFunctionStatus, SpecFormat, TargetAuthKind
from app.models import (
    AuditLog,
    CatalogFunction,
    DesignDocument,
    DesignItem,
    DesignSection,
    SpecDocument,
    TargetIdentity,
)
from app.rbac import Role

FILLER = "The service is run by Kestrel Parcels for its customers and its desk. " * 10

DOC = f"""# Kestrel Parcels — functional design

{FILLER}

## 2. Roles

{FILLER}
Customers register themselves. Desk staff are created by an administrator.
Only desk staff open the daily report at GET /desk/report.

## 3. Parcels

{FILLER}
A customer sees only their own parcels. The declared value is 0 or more.
An account's tier is set by the desk. A coupon is used once.
The system calls the customer's webhook when a parcel is delivered.
"""

ROLES_ANSWER = {
    "items": [
        {
            "kind": "role",
            "statement": "Desk staff is a role.",
            "quote": "Desk staff are created by an administrator.",
            "role": "Desk staff",
            "method": "",
            "path": "",
            "function": "",
            "field": "",
            "rule": "",
            "value": "",
        },
        {
            "kind": "permission",
            "statement": "Only desk staff may open the daily report.",
            "quote": "Only desk staff open the daily report at GET /desk/report.",
            "role": "Desk staff",
            "method": "GET",
            "path": "/desk/report",
            "function": "daily report",
            "field": "",
            "rule": "only",
            "value": "",
        },
        {
            # Not in the section: made up.
            "kind": "permission",
            "statement": "Administrators may delete any account.",
            "quote": "Administrators may delete any account at any time.",
            "role": "Administrator",
            "method": "",
            "path": "",
            "function": "",
            "field": "",
            "rule": "allow",
            "value": "",
        },
    ]
}
PARCELS_ANSWER = {
    "items": [
        {
            "kind": "ownership",
            "statement": "A customer may see only the parcels they own.",
            # As a model may copy it from a PDF: other white space, other case.
            "quote": "a customer sees only  their own\nparcels.",
            "role": "Customers",
            "function": "parcels",
            "rule": "own",
        },
        {
            "kind": "input_rule",
            "statement": "The declared value is never below zero.",
            "quote": "The declared value is 0 or more.",
            "field": "declared_value",
            "rule": "min",
            "value": "0",
            "path": "https://elsewhere.example/steal",  # no path of the target's: left out
            "method": "TRACE",
        },
        {
            "kind": "input_rule",
            "statement": "Only the desk sets an account's tier.",
            "quote": "An account's tier is set by the desk.",
            "field": "tier",
            "rule": "set_only_by",
            "value": "Desk staff",
        },
        {"kind": "wish", "statement": "x", "quote": "A coupon is used once."},
        "not an item",
    ]
}


class Reader(Provider):
    """A model that reads sections from a script, by what the section holds."""

    takes = ("schema", "fixed")

    def __init__(self, answers: dict[str, object]) -> None:
        self.info = ProviderInfo(mode=AiMode.SELF_HOSTED, model="reader-model", offline=True)
        self.answers = answers
        self.calls: list[types.SimpleNamespace] = []

    def generate(self, system, user, *, max_tokens, timeout_s, schema=None, fixed=0):
        self.calls.append(
            types.SimpleNamespace(system=system, user=user, schema=schema, fixed=fixed)
        )
        for marker, answer in self.answers.items():
            if marker in user:
                if isinstance(answer, Exception):
                    raise answer
                return Generation(
                    data=answer,
                    raw_text="",
                    model="reader-model",
                    mode=AiMode.SELF_HOSTED,
                    usage={"input_tokens": 900, "output_tokens": 200},
                )
        return Generation(
            data={"items": []}, raw_text="", model="reader-model", mode=AiMode.SELF_HOSTED, usage={}
        )


def _cfg(**more) -> types.SimpleNamespace:
    base = dict(
        ai_enabled=True,
        ai_mode="self_hosted",
        air_gapped=False,
        ai_base_url="http://10.0.0.5:8000/v1",
        ai_api_key=None,
        ai_model="big",
        ai_run_model=None,
        ai_reading_model="reader-model",
        ai_bulk_model=None,
        ai_reading_base_url=None,
        ai_reading_api_key=None,
        ai_roles={},
        ai_prices={"reader-model": {"input": 1, "output": 5}},
        ai_timeout_s=60,
        ai_planning_timeout_s=150,
        ai_total_timeout_s=240,
        ai_level="full",
        ai_redact_pii=True,
        ai_monthly_token_cap=0,
        ai_monthly_cost_cap=0.0,
        ai_proposals_per_user_per_hour=0,
    )
    base.update(more)
    return types.SimpleNamespace(**base)


@pytest.fixture
def model(monkeypatch):
    def _use(answers=None, **more) -> Reader:
        provider = Reader(
            answers
            if answers is not None
            else {"Desk staff are created": ROLES_ANSWER, "declared value": PARCELS_ANSWER}
        )
        cfg = _cfg(**more)
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(reader, "model_provider", lambda _settings: provider)
        return provider

    return _use


def _upload(c, target, text=DOC, name="kestrel.md", **form):
    return c.post(
        f"/api/targets/{target.id}/design",
        files={"file": (name, io.BytesIO(text.encode()), "text/markdown")},
        data={k: str(v) for k, v in form.items()},
    )


def _items(c, target, **params):
    return c.get(f"/api/targets/{target.id}/design/items", params=params).json()


# ── sections ─────────────────────────────────────────────────────────────────


def test_a_document_is_split_by_its_headings() -> None:
    fmt, split = sections.read(DOC.encode(), "kestrel.md", "text/markdown")
    assert fmt == sections.MARKDOWN
    assert [s.title for s in split.sections] == [
        "Kestrel Parcels — functional design",
        "2. Roles",
        "3. Parcels",
    ]
    assert "Only desk staff" in split.sections[1].text and split.note == ""
    # The same text is the same section, whatever its line breaks.
    again = sections.split(DOC.replace("\n\n", "\n\n\n"), sections.MARKDOWN)
    assert [s.sha256 for s in again.sections] == [s.sha256 for s in split.sections]


def test_plain_text_headings_long_sections_and_short_ones() -> None:
    body = "The system keeps parcels and their owners. " * 20
    text = f"OVERVIEW\n{body}\n3.2 Roles and permissions\n{body}\nA short tail.\n"
    split = sections.split(text, sections.TEXT)
    assert [s.title for s in split.sections] == ["OVERVIEW", "3.2 Roles and permissions"]
    assert "A short tail." in split.sections[1].text
    # A sentence that begins with a number is no heading.
    assert sections._heading("3 parcels are kept for each customer.", sections.TEXT) == ""
    # One that is longer than a reader takes at once is cut where a paragraph ends.
    long = "# Rules\n\n" + ("A rule of the system, stated in a sentence.\n\n" * 700)
    cut = sections.split(long, sections.MARKDOWN).sections
    assert len(cut) > 1 and all(len(s.text) <= sections.MAX_SECTION for s in cut)
    assert cut[1].title == "Rules (part 2)"
    # Nothing to read: no section.
    assert sections.split("   \n\n", sections.TEXT).sections == []


def test_a_pdf_keeps_the_page_a_section_begins_on() -> None:
    page = sections._PAGE
    marked = (
        f"{page}1\nOVERVIEW\n{FILLER}\n{page}2\nROLES AND PERMISSIONS\n{FILLER}\n{page}3\n{FILLER}"
    )
    split = sections.split(marked, sections.PDF, pages=3)
    assert [(s.title, s.page) for s in split.sections] == [
        ("OVERVIEW", 1),
        ("ROLES AND PERMISSIONS", 2),
    ]
    assert page not in "".join(s.text for s in split.sections)


def test_a_file_that_is_not_what_it_says_is_refused() -> None:
    with pytest.raises(sections.DesignParseError):
        sections.read(b"%PDF-1.7 not really", "design.pdf", "application/pdf")
    with pytest.raises(sections.DesignParseError):
        sections.read(b"PK\x03\x04 not a document", "design.docx", "")
    with pytest.raises(sections.DesignParseError):
        sections.read(b"\xff\xfe\x00binary", "design.txt", "text/plain")


# ── items ────────────────────────────────────────────────────────────────────


def test_an_item_is_kept_only_where_its_sentence_is_in_the_section() -> None:
    section = "Customers register themselves. Desk staff are created by an administrator.\n" + (
        "Only desk staff open the daily report at GET /desk/report."
    )
    cleaned = design_items.clean(ROLES_ANSWER, section)
    assert [i.kind for i in cleaned.items] == ["role", "permission"]
    assert (cleaned.dropped, cleaned.not_grounded) == (1, 1)
    permission = cleaned.items[1]
    assert permission.attributes == {
        "role": "Desk staff",
        "method": "GET",
        "path": "/desk/report",
        "function": "daily report",
        "rule": "only",
    }
    # A few words ground nothing, whatever they are.
    assert design_items.grounded("only", section) is False
    assert design_items.grounded("Only desk staff open the daily report", section) is True


def test_what_is_not_a_part_of_an_item_is_left_out() -> None:
    section = DOC.split("## 3. Parcels")[1]
    cleaned = design_items.clean(PARCELS_ANSWER, section)
    assert [i.kind for i in cleaned.items] == ["ownership", "input_rule", "input_rule"]
    assert cleaned.dropped == 2  # no kind there is, and no item at all
    value = cleaned.items[1]
    # An address is a path of the target's, a method one HTTP has; nothing else.
    assert value.attributes == {"field": "declared_value", "rule": "min", "value": "0"}
    # A rule of another kind is no rule of this one.
    assert design_items.clean_attributes("ownership", {"rule": "min"}) == {}
    # The same item twice is one.
    twice = {"items": [PARCELS_ANSWER["items"][1]] * 2}
    assert len(design_items.clean(twice, section).items) == 1
    assert design_items.clean("nothing", section).items == []


def test_the_built_in_reader_lists_sentences_that_hold_a_rule_word() -> None:
    found = reader.built_in(DOC)
    by_kind = {i.kind for i in found}
    assert {"permission", "ownership", "limit", "integration"} <= by_kind
    assert all(design_items.grounded(i.quote, DOC) for i in found)
    report = next(i for i in found if "daily report" in i.quote)
    assert (report.attributes["method"], report.attributes["path"]) == ("GET", "/desk/report")
    assert not any("run by Kestrel" in i.quote for i in found)  # states no rule


# ── who reads ────────────────────────────────────────────────────────────────


def test_a_document_leaves_the_installation_only_where_the_project_says_so(
    monkeypatch, make_target, db
) -> None:
    target = make_target(ready=True)
    hosted = _cfg(ai_mode="anthropic", ai_api_key="k", ai_model="claude-opus-5-5")
    monkeypatch.setattr(service, "get_settings", lambda: hosted)
    who = reader.who_reads(db, target.project_id)
    assert (who.by, who.leaves) == (reader.BUILT_IN, True)
    assert "outside the installation" in who.note

    target.project.allow_design_to_model = True
    db.commit()
    assert reader.who_reads(db, target.project_id).by == reader.MODEL

    # A reading seat inside the network reads it without the switch, beside
    # a hosted model for the rest.
    target.project.allow_design_to_model = False
    db.commit()
    inside = _cfg(
        ai_mode="anthropic",
        ai_api_key="k",
        ai_model="claude-opus-5-5",
        ai_reading_base_url="http://10.0.0.9:8000/v1",
    )
    monkeypatch.setattr(service, "get_settings", lambda: inside)
    who = reader.who_reads(db, target.project_id)
    assert (who.by, who.leaves) == (reader.MODEL, False)


def test_the_level_the_cap_and_no_model_hand_the_reading_to_the_built_in_reader(
    monkeypatch, make_target, db
) -> None:
    target = make_target(ready=True)
    monkeypatch.setattr(service, "get_settings", lambda: _cfg(ai_mode="heuristic"))
    assert reader.who_reads(db, target.project_id) == reader.Who(reader.BUILT_IN)
    monkeypatch.setattr(service, "get_settings", lambda: _cfg(ai_level="none"))
    assert "No AI" in reader.who_reads(db, target.project_id).note
    monkeypatch.setattr(service, "get_settings", lambda: _cfg())
    assert reader.who_reads(db, target.project_id).by == reader.MODEL


# ── reading a document ───────────────────────────────────────────────────────


def test_a_document_is_read_into_items_a_person_reviews(
    model, make_user, login, make_target, db
) -> None:
    provider = model()
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    out = _upload(c, target)
    assert out.status_code == 201, out.text
    doc_id = out.json()["id"]
    assert out.json()["sections"] == 3
    reader.wait_idle()

    doc = c.get(f"/api/design/{doc_id}").json()
    assert (doc["read_state"], doc["reader"], doc["sections_read"]) == ("read", "model", 3)
    assert (doc["sections_by_model"], doc["dropped"]) == (3, 3)
    assert len(provider.calls) == 3

    listed = _items(c, target)
    kinds = [i["kind"] for i in listed]
    assert kinds.count("permission") == 1 and kinds.count("input_rule") == 2
    assert all(i["status"] == "pending" and i["source"] in ("model", "built-in") for i in listed)
    assert [i["number"] for i in listed] == list(range(1, len(listed) + 1))
    permission = next(i for i in listed if i["kind"] == "permission")
    assert permission["quote"] == "Only desk staff open the daily report at GET /desk/report."
    assert permission["section_title"] == "2. Roles"
    # The made-up rule is nowhere.
    assert not any("delete any account" in i["statement"] for i in listed)
    # "Customers" is named by a rule and introduced by none: a role of its own.
    roles = {i["attributes"]["role"] for i in listed if i["kind"] == "role"}
    assert roles == {"Desk staff", "Customers"}

    # What the model was shown: the rules first and kept, the section fenced.
    call = provider.calls[0]
    assert call.schema == design_items.ANSWER_SCHEMA and call.fixed > 0
    nonce = call.system.split("<<<DATA:")[1].split(">>>")[0]
    assert "COPIED WORD FOR WORD" in call.system[: call.fixed]
    assert nonce not in call.system[: call.fixed]
    assert f"<<<DATA:{nonce} label=section>>>" in call.user and "kestrel.md" in call.user

    # What it took is the reading seat's, and in the month's count.
    section = db.query(DesignSection).filter(DesignSection.title == "2. Roles").one()
    assert (section.by, section.seat, section.model) == ("model", "reading", "reader-model")
    assert (section.kept, section.dropped) == (2, 1)
    month = service.month_spend(db, service.settings_for(db))
    assert month["by_role"]["reads_design"] == 2200
    assert month["cost_by_seat"]["reading"] == pytest.approx((1800 * 1 + 400 * 5) / 1_000_000)
    assert db.query(AuditLog).filter(AuditLog.action == "design.upload").count() == 1


def test_a_section_the_model_does_not_answer_is_read_by_the_built_in_reader(
    model, make_user, login, make_target, db
) -> None:
    model({"Desk staff are created": ProviderError("down"), "declared value": PARCELS_ANSWER})
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    doc_id = _upload(c, target).json()["id"]
    reader.wait_idle()
    doc = c.get(f"/api/design/{doc_id}").json()
    assert (doc["read_state"], doc["sections_fell_back"]) == ("read", 1)
    roles = db.query(DesignSection).filter(DesignSection.title == "2. Roles").one()
    assert roles.by == "built-in" and "did not answer" in roles.fell_back
    assert any(
        i["source"] == "built-in" and "daily report" in i["quote"] for i in _items(c, target)
    )


def test_without_a_model_the_built_in_reader_reads_and_says_nothing_of_why(
    monkeypatch, make_user, login, make_target, db
) -> None:
    monkeypatch.setattr(service, "get_settings", lambda: _cfg(ai_mode="heuristic"))
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    doc_id = _upload(c, target).json()["id"]
    reader.wait_idle()
    doc = c.get(f"/api/design/{doc_id}").json()
    assert (doc["read_state"], doc["reader"], doc["reader_note"]) == ("read", "built-in", "")
    assert doc["items"] > 3 and doc["sections_by_model"] == 0
    overview = c.get(f"/api/targets/{target.id}/design").json()
    assert overview["reader"] == "built-in" and overview["documents"][0]["id"] == doc_id
    assert overview["counts"]["permission"]["pending"] >= 1


def test_a_hosted_model_is_not_handed_a_document_the_project_keeps_in(
    model, make_user, login, make_target, db, permit
) -> None:
    provider = model(ai_mode="anthropic", ai_api_key="k", ai_model="claude-opus-5-5")
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    permit(target.project, "design_to_model")  # the record allows it; the switch is still off
    doc_id = _upload(c, target).json()["id"]
    reader.wait_idle()
    doc = c.get(f"/api/design/{doc_id}").json()
    assert doc["reader"] == "built-in" and "outside the installation" in doc["reader_note"]
    assert provider.calls == []

    # The project's switch, and the document is read again by the model.
    assert (
        c.patch(
            f"/api/projects/{target.project_id}", json={"allow_design_to_model": True}
        ).status_code
        == 200
    )
    again = c.post(f"/api/design/{doc_id}/read")
    assert again.status_code == 200, again.text
    reader.wait_idle()
    assert c.get(f"/api/design/{doc_id}").json()["reader"] == "model"
    assert len(provider.calls) == 3


def test_a_document_with_no_text_or_no_room_is_refused(make_user, login, make_target) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    assert _upload(c, target, text="   \n").status_code == 422
    bad = c.post(
        f"/api/targets/{target.id}/design",
        files={"file": ("d.pdf", io.BytesIO(b"%PDF-1.7 no"), "application/pdf")},
    )
    assert bad.status_code == 422 and "PDF" in bad.json()["detail"]
    viewer = login(make_user(Role.DEVELOPER, email="viewer@example.test"))
    assert _upload(viewer, target).status_code == 403


# ── review ───────────────────────────────────────────────────────────────────


def test_a_person_approves_edits_adds_and_names_the_account_of_a_role(
    model, make_user, login, make_target, db
) -> None:
    model()
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    db.add(
        TargetIdentity(
            project_id=target.project_id,
            target_id=target.id,
            label="desk",
            rank=80,
            auth_kind=TargetAuthKind.NONE,
        )
    )
    db.commit()
    _upload(c, target)
    reader.wait_idle()

    listed = _items(c, target)
    desk = next(
        i for i in listed if i["kind"] == "role" and i["attributes"]["role"] == "Desk staff"
    )
    # The account of the same name is suggested, not yet confirmed.
    assert desk["links"]["account"] == "desk" and "account_confirmed" not in desk["links"]
    assert linking.role_accounts(db, target.id) == {}

    # Approve every permission at once, then the role with its account.
    out = c.post(
        f"/api/targets/{target.id}/design/items/decide",
        json={"status": "approved", "kind": "permission"},
    )
    assert out.json() == {"changed": 1}
    confirmed = c.patch(
        f"/api/design/items/{desk['id']}", json={"account": "desk", "status": "approved"}
    ).json()
    assert confirmed["links"]["account_confirmed"] is True and confirmed["status"] == "approved"
    db.expire_all()
    assert linking.role_accounts(db, target.id) == {"desk staff": "desk"}
    assert (
        c.patch(f"/api/design/items/{desk['id']}", json={"account": "nobody-there"}).status_code
        == 422
    )

    # An edit keeps the sentence and is checked like any item.
    value = next(i for i in listed if i["attributes"].get("field") == "declared_value")
    edited = c.patch(
        f"/api/design/items/{value['id']}",
        json={"attributes": {"field": "declared_value", "rule": "min", "value": "1"}},
    ).json()
    assert edited["attributes"]["value"] == "1" and edited["quote"] == value["quote"]
    assert c.patch(f"/api/design/items/{value['id']}", json={"kind": "wish"}).status_code == 422

    # A rule a person writes counts the same, with no sentence behind it.
    own = c.post(
        f"/api/targets/{target.id}/design/items",
        json={
            "kind": "limit",
            "statement": "A password may be tried five times.",
            "attributes": {"rule": "at_most", "value": "5"},
        },
    )
    assert own.status_code == 201, own.text
    assert (own.json()["source"], own.json()["status"]) == ("person", "approved")
    assert own.json()["number"] == max(i["number"] for i in listed) + 1

    # Reading again replaces what nobody decided on, and keeps the rest.
    doc_id = listed[0]["document_id"]
    assert c.post(f"/api/design/{doc_id}/read").status_code == 200
    reader.wait_idle()
    after = _items(c, target)
    kept = {i["id"] for i in after}
    assert {desk["id"], value["id"], own.json()["id"]} <= kept
    assert sum(1 for i in after if i["kind"] == "permission") == 2  # the approved one, and anew


def test_an_item_is_matched_to_the_catalog_by_address_path_or_name(
    make_user, make_target, db
) -> None:
    target = make_target(ready=True)
    user = make_user(Role.LEAD)
    spec = SpecDocument(
        project_id=target.project_id,
        target_id=target.id,
        filename="api.yaml",
        source_format=SpecFormat.OPENAPI,
        data=b"",
        uploaded_by=user.id,
    )
    db.add(spec)
    db.flush()
    functions = {}
    for method, path, name in (
        ("GET", "/desk/report", "Daily report"),
        ("GET", "/parcels/{id}", "Read one parcel"),
        ("PUT", "/parcels/{id}", "Change a parcel"),
        ("GET", "/health", "Health"),
    ):
        fn = CatalogFunction(
            spec_document_id=spec.id,
            project_id=target.project_id,
            target_id=target.id,
            name=name,
            method=method,
            path=path,
            status=CatalogFunctionStatus.APPROVED,
        )
        db.add(fn)
        functions[(method, path)] = fn
    db.commit()
    known = list(functions.values())

    by_address = linking.match_functions({"method": "GET", "path": "/desk/report"}, known)
    assert by_address == ([str(functions[("GET", "/desk/report")].id)], "address")
    # Another spelling of the same path, and no method: every method of it.
    ids, how = linking.match_functions({"path": "/parcels/:parcelId/"}, known)
    assert how == "path" and len(ids) == 2
    ids, how = linking.match_functions({"function": "the daily report of the desk"}, known)
    assert (ids, how) == ([str(functions[("GET", "/desk/report")].id)], "name")
    assert linking.match_functions({"function": "invoices"}, known) == ([], "")

    assert linking.role_key("the Customers") == linking.role_key("customer accounts") == "customer"
    assert linking.path_key("/a/{x}/b") == linking.path_key("/a/<id>/b/") == "/a/{}/b"
    accounts = [{"label": "nobody"}, {"label": "desk", "name": "desk1"}, {"label": "cust-a"}]
    assert linking.suggest_account("Desk staff", accounts) == "desk"
    assert linking.suggest_account("Anonymous visitors", accounts) == "nobody"
    assert linking.suggest_account("Courier", accounts) == ""


def test_a_newer_version_reads_only_what_changed_and_marks_what_is_gone(
    model, make_user, login, make_target, db
) -> None:
    provider = model()
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    first = _upload(c, target).json()["id"]
    reader.wait_idle()
    c.post(f"/api/targets/{target.id}/design/items/decide", json={"status": "approved"})
    before = {i["statement"]: i for i in _items(c, target)}
    calls = len(provider.calls)

    # The roles section is as it was; the parcels section lost the coupon
    # and the declared value's rule.
    changed = DOC.replace("The declared value is 0 or more.\n", "").replace(
        "A coupon is used once.", "A coupon is used twice at most."
    )
    second = _upload(c, target, text=changed, replaces_id=first)
    assert second.status_code == 201, second.text
    reader.wait_idle()
    doc = c.get(f"/api/design/{second.json()['id']}").json()
    assert (doc["sections"], doc["sections_carried"]) == (3, 2)
    assert len(provider.calls) == calls + 1  # one section was read again

    after = {i["statement"]: i for i in _items(c, target)}
    permission = after["Only desk staff may open the daily report."]
    assert permission["document_id"] == doc["id"] and permission["status"] == "approved"
    # Its sentence is still in the new text, in a section that changed.
    assert after["A customer may see only the parcels they own."]["stale"] is False
    gone = after["The declared value is never below zero."]
    assert gone["stale"] is True and gone["document_id"] == first and gone["status"] == "approved"
    # Only the newest version is listed.
    listed = c.get(f"/api/targets/{target.id}/design").json()["documents"]
    assert [d["id"] for d in listed] == [doc["id"]]
    assert set(before) <= set(after)


def test_a_document_of_another_organization_is_not_found(
    model, make_user, login, make_target, db
) -> None:
    from app.models import Organization

    model()
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    doc_id = _upload(c, target).json()["id"]
    reader.wait_idle()
    other = Organization(name="Elsewhere")
    db.add(other)
    db.commit()
    outsider = login(
        make_user(Role.TESTER, email="outsider@example.test", organization_id=other.id)
    )
    assert outsider.get(f"/api/design/{doc_id}").status_code == 404
    assert outsider.get(f"/api/targets/{target.id}/design").status_code == 404
    assert outsider.post(f"/api/design/{doc_id}/read").status_code == 404
    assert db.get(DesignDocument, uuid.UUID(doc_id)) is not None
    assert db.query(DesignItem).count() > 0
    assert documents.current(db, target.id)[0].id == uuid.UUID(doc_id)
    assert get_sessionmaker() is not None and routing.DESIGN_READER == "design_reader"
