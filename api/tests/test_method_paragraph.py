"""The report's method paragraph says only what its data shows.

It once ended, whatever had happened: "The AI assistant proposed checks and
ratings; a human reviewer approved each scan and confirmed each finding. The
AI never sent traffic, and all requests were scope-enforced at an egress
proxy." With no model that is false, and so it is where nobody confirmed a
finding. Each sentence after the opening is now written from a count.
"""

from __future__ import annotations

from app.reporting.i18n import method_text


def test_nothing_is_said_of_a_model_or_of_confirming_where_neither_happened() -> None:
    for lang in ("en", "id"):
        for coverage in ({}, {"destructive": True}):
            said = method_text({"coverage": coverage}, lang)
            assert "AI" not in said and "model" not in said.lower()
            assert "confirmed each finding" not in said
            assert "mengonfirmasi setiap temuan" not in said
            assert "egress" not in said


def test_the_findings_sentence_follows_the_counts() -> None:
    none = method_text({"coverage": {"findings_reported": 7, "findings_person": 0}}, "en")
    assert "The 7 findings reported are as the engine established them" in none
    assert "has not yet confirmed" in none
    some = method_text({"coverage": {"findings_reported": 7, "findings_person": 3}}, "en")
    assert "Of the 7 findings reported, a person confirmed or acted on 3" in some
    every = method_text({"coverage": {"findings_reported": 7, "findings_person": 7}}, "en")
    assert "each of the 7 findings reported" in every
    # A report with no finding says nothing of confirming one.
    assert "finding" not in method_text({"coverage": {"findings_reported": 0}}, "en")


def test_engines_a_schedule_and_a_model_are_named_only_where_they_were() -> None:
    plain = method_text({"coverage": {}}, "en")
    assert "held to the project's scope" in plain
    assert "proxy" not in plain and "schedule" not in plain
    said = method_text(
        {
            "coverage": {
                "engines_used": ["Nuclei", "ZAP"],
                "scheduled_scans": 4,
                "model_proposals": 2,
            }
        },
        "en",
    )
    assert "(Nuclei, ZAP) sent theirs through a proxy" in said
    assert "4 of the scans ran on a schedule" in said
    assert "A model drafted 2 proposals" in said
    assert "The engine, not a model, sent every request" in said
    assert "Nuclei, ZAP" in method_text({"coverage": {"engines_used": ["Nuclei", "ZAP"]}}, "id")
