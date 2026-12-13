"""Read-only checks of synthetic answer text and saved conversation messages."""

import uuid
from datetime import UTC, datetime

import pytest

from app.ai.ask import citations, service
from app.models import AiConversation, AiMessage
from app.routers.ask import _message

FIRST = "109c71aa-835c-4d08-b044-85d0dcb3e4ef"
SECOND = "bedee876-2a9b-4e1c-b9cf-51d714270047"


@pytest.mark.parametrize(
    "bad",
    [
        f"[report:{FIRST}]",
        f"[target:{FIRST}]",
        f"[finding {FIRST}]",
        f"[finding:{FIRST}",
        f"[finding:{FIRST} extra]",
        "[finding:unknown]",
        "[report:not-an-id]",
        "[finding:]",
        "[finding:109c71aa]",
        f"[finding:\n{SECOND}]",
        f"target {FIRST}",
        f"record {SECOND}",
    ],
)
def test_bad_reference_removes_its_whole_claim_only(bad):
    result = citations.check(
        f"First line. Incorrect {bad}.\n- Kept [finding:{FIRST.upper()}].",
        {("finding", FIRST)},
    )
    assert result.text.startswith(f"First line.\n- Kept [finding:{FIRST.upper()}].")
    assert "Incorrect" not in result.text and result.left_out == 1
    assert result.cited == [("finding", FIRST)]


@pytest.mark.parametrize("summary", ["Three open findings.", "No open findings.", "124 findings."])
def test_totals_are_flagged_without_assuming_the_saved_links_are_exhaustive(summary):
    text = f"{summary} Example [finding:{FIRST}]."
    message = _saved(text, records=[{"kind": "finding", "id": FIRST}], left_out=0)
    message.note = "Limited answer."
    shown = _message(message)
    assert shown.text == text and shown.left_out == 0
    assert shown.note.startswith("Limited answer. Verify totals")
    assert message.note == "Limited answer."
    assert _message(message) == shown


def test_questions_and_identifiers_are_not_count_claims():
    assert not citations.mentions_total(f"Were there 10 findings? See [finding:{FIRST}].")
    assert not citations.mentions_total("Summary without a count.")


def test_ordinary_brackets_redactions_and_known_bare_ids_remain_readable():
    text = f"[Note: context] Contact [REDACTED:email]. See finding {FIRST}."
    result = citations.check(text, {("finding", FIRST)})
    assert result.text == text and result.left_out == 0
    assert result.cited == [("finding", FIRST)]


def _saved(text, **fields):
    return AiMessage(
        id=uuid.uuid4(),
        created_at=datetime.now(UTC),
        role="assistant",
        status="answered",
        text=text,
        note="",
        records_read=2,
        withheld=0,
        mode="",
        model="",
        left_installation=False,
        tool_calls=0,
        **fields,
    )


def test_saved_answer_rechecks_only_its_own_links_and_preserves_the_original():
    text = (
        f"Keep [target:{SECOND}]. Drop [finding:{FIRST}] and [report:{SECOND}].\n\n"
        "One claim was left out of this answer: it named a record that was not read "
        "for it, so it could not be checked."
    )
    message = _saved(
        text,
        records=[
            {"kind": "finding", "id": FIRST, "cited": True},
            {"kind": "target", "id": SECOND, "cited": False},
            {"kind": "target", "id": "invalid"},
        ],
        left_out=1,
    )
    shown = _message(message)
    assert shown.text == f"Keep [target:{SECOND}].\n\n{citations.note(2)}"
    assert shown.left_out == 2 and _message(message) == shown
    assert [(str(r.id), r.cited) for r in shown.records] == [(SECOND, True), (FIRST, False)]
    assert message.text == text and message.left_out == 1
    assert message.records[0]["cited"] and len(message.records) == 3


def test_rechecking_a_current_notice_never_duplicates_it_or_edits_user_text():
    checked = citations.check("This is unsupported [finding:missing].", set())
    message = _saved(checked.text, records=[], left_out=checked.left_out)
    assert _message(message).text == citations.note(1)
    message.role, message.status, message.text = "user", "", "What about [finding:missing]?"
    assert _message(message).text == message.text


@pytest.mark.parametrize("count", [59, 60, 61])
def test_every_citation_survives_storage_and_only_spare_links_are_limited(
    db, make_user, make_project, count
):
    owner = make_user()
    project = make_project()
    thread = AiConversation(project_id=project.id, user_id=owner.id, title="Summary")
    db.add(thread)
    db.flush()
    read = [("finding", str(uuid.UUID(int=n))) for n in range(1, 66)]
    known = {record: f"Entry {n:02}" for n, record in enumerate(read)}
    text = ", ".join(f"[finding:{key}]" for _, key in read[:count]) + "."
    checked = citations.check(text, set(known))
    records = service._answer_records(checked.cited, read, known, {})
    saved = _saved(
        checked.text,
        conversation_id=thread.id,
        position=1,
        records=records,
        left_out=checked.left_out,
    )
    saved.records_read = len(read)
    db.add(saved)
    message_id = saved.id
    db.commit()
    db.expunge_all()

    loaded = db.get(AiMessage, message_id)
    assert len(loaded.records) == max(60, count)
    shown = _message(loaded)
    assert shown.text == text and shown.left_out == 0
    assert [(r.kind, str(r.id)) for r in shown.records if r.cited] == read[:count]
    assert len(shown.records) == max(60, count)
    assert shown.records_read == len(read)


def test_repeated_inline_citations_get_one_saved_link_in_first_mention_order():
    first, second = ("finding", FIRST), ("target", SECOND)
    text = (
        f"See [finding:{FIRST}], [finding:{FIRST.upper()}] and [target:{SECOND}]. "
        f"Again [finding:{FIRST}]."
    )
    checked = citations.check(text, {first, second})
    assert checked.cited == [first, second]
    records = service._answer_records(checked.cited, [second, first], {first: "A", second: "B"}, {})
    shown = _message(_saved(checked.text, records=records, left_out=0))
    assert shown.text == text
    assert [str(r.id) for r in shown.records] == [FIRST, SECOND]


def test_older_clipped_list_keeps_its_verifiable_links_but_no_unsupported_claim():
    ids = [str(uuid.UUID(int=n)) for n in range(1, 62)]
    text = ", ".join(f"[finding:{key}]" for key in ids) + "."
    text += f" Unsupported conclusion [finding:{ids[0]}] and [finding:{ids[-1]}]."
    records = [dict(kind="finding", id=key, cited=True) for key in ids[:60]]
    saved = _saved(text, records=records, left_out=0)
    saved.records_read = 61
    shown = _message(saved)
    assert [str(r.id) for r in shown.records if r.cited] == ids[:60]
    assert all(key in shown.text for key in ids[:60])
    assert ids[-1] not in shown.text and "Unsupported" not in shown.text
    assert shown.left_out == 2 and shown.text.endswith(citations.note(2))
    assert saved.text == text and saved.left_out == 0


def test_sparse_history_never_confers_trust_on_unknown_or_mistyped_records():
    text = f"Kept [finding:{FIRST}]. Wrong [target:{FIRST}]. Missing [finding:{SECOND}]."
    saved = _saved(text, records=[{"kind": "finding", "id": FIRST}], left_out=0)
    shown = _message(saved)
    assert shown.text == f"Kept [finding:{FIRST}].\n\n{citations.note(2)}"
    assert len(shown.records) == 1 and shown.records[0].cited


@pytest.mark.parametrize(
    "text",
    [
        "Review [Project notes] before publication.",
        "Meeting at [12:30] today.",
        "See [target status] and [UTC:07].",
    ],
)
def test_bracketed_prose_and_times_are_not_citations(text):
    assert citations.check(text, set()).text == text
    assert _message(_saved(text, records=[], left_out=0)).text == text


def test_a_wrapped_reference_is_checked_and_shown_as_one_inline_link():
    text = f"Read [finding:\n  {FIRST}\r\n] today."
    checked = citations.check(text, {("finding", FIRST)})
    assert checked.text == f"Read [finding:{FIRST}] today."
    assert checked.left_out == 0 and checked.cited == [("finding", FIRST)]
    assert (
        _message(_saved(text, records=[{"kind": "finding", "id": FIRST}], left_out=0)).text
        == checked.text
    )
