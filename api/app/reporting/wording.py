"""The claim words in what people and models wrote for a report.

The product's own text is held clear of the two claim words by a test
(app/claims.py, tests/test_claim_words.py). What a person types, or accepts
from a model, is not text the product ships with: it is read here when a
report is to be released, and a report whose text has one is not released
until a person has edited it (docs/adr/0004).

What is read: the prose of the findings the report prints (its body, those
not observed again, and its leads), in the fields a person can change, what a
person wrote of a retest by hand, and the texts written for the project's
reports and for the cover in the report's language. What is not read:

- material captured from the target (evidence, proof, attachments): it is
  quoted, and a target's own words claim nothing for this report;
- an engine's title and description of its own finding: the built-in checks'
  are under the test, a third-party engine's are that engine's and a person
  cannot change them (a person's title can replace the title);
- names: of people, organizations and targets, and a tester's
  qualifications and a signatory's title, where the word is part of the name
  of a credential a person holds.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import claims, report_identity
from app.models import Finding, FindingRetest, ProjectReportText, Report
from app.reporting import delta

# The prose a person adds to any finding, and what each is called in a
# sentence about it.
_ADDED: tuple[tuple[str, str], ...] = (
    ("title_override", "title"),
    ("steps_to_reproduce", "steps to reproduce"),
    ("impact", "impact"),
    ("tester_remediation", "remediation"),
    ("fix_note", "fix note"),
    ("triage_note", "triage note"),
)
# The prose of a finding a person entered or imported.
_PERSONS: tuple[tuple[str, str], ...] = (("title", "title"), ("description", "description"))

_SECTIONS = {
    "executive_summary": "executive summary",
    "conclusion": "conclusion",
    "limitations": "limitations",
}


@dataclass(frozen=True)
class Place:
    """One claim word and where it stands, in words a releaser can act on."""

    word: str
    where: str
    excerpt: str


def _listed(report: Report) -> list[uuid.UUID]:
    """Every finding the report prints: of its body, not observed again, and
    its leads (a finding a person wrote with nothing behind it is a lead, and
    its words are printed as a body finding's are)."""
    ids: list[uuid.UUID] = []
    for key in delta.printed_of(report.snapshot):
        try:
            ids.append(uuid.UUID(key))
        except ValueError:
            continue
    return ids


def in_finding(finding: Finding) -> list[Place]:
    fields = (*_PERSONS, *_ADDED) if finding.is_manual else _ADDED
    name = finding.shown_title
    places: list[Place] = []
    for attr, label in fields:
        for hit in claims.find(getattr(finding, attr, "") or ""):
            places.append(Place(hit.word, f'the {label} of the finding "{name}"', hit.excerpt))
    for ref in finding.tester_references or []:
        if isinstance(ref, dict):
            for hit in claims.find(str(ref.get("title") or "")):
                places.append(Place(hit.word, f'a reference of the finding "{name}"', hit.excerpt))
    return places


def in_report(db: Session, report: Report) -> list[Place]:
    """Every claim word in the text people wrote for ``report``, as that text
    stands now."""
    lang = report.lang.value
    places: list[Place] = []
    rows = db.scalars(
        select(ProjectReportText).where(
            ProjectReportText.project_id == report.project_id, ProjectReportText.lang == lang
        )
    ).all()
    for row in sorted(rows, key=lambda r: r.section):
        label = _SECTIONS.get(row.section, row.section)
        places += [
            Place(hit.word, f"the {label} written for this project's reports", hit.excerpt)
            for hit in claims.find(row.text)
        ]
    cover = report_identity.settings_dict(db)["cover_text"].get(lang, "")
    places += [
        Place(hit.word, "the cover text (Admin, Report identity)", hit.excerpt)
        for hit in claims.find(str(cover or ""))
    ]
    listed = _listed(report)
    if listed:
        findings = db.scalars(
            select(Finding)
            .where(Finding.project_id == report.project_id, Finding.id.in_(listed))
            .order_by(Finding.created_at, Finding.id)
        ).all()
        for finding in findings:
            places += in_finding(finding)
        # What a person wrote of a retest by hand is printed under the
        # finding. The engine's own reasons are the product's text.
        notes = db.execute(
            select(FindingRetest.finding_id, FindingRetest.note)
            .where(FindingRetest.finding_id.in_(listed), FindingRetest.kind == "person")
            .order_by(FindingRetest.created_at, FindingRetest.id)
        ).all()
        titles = {finding.id: finding.shown_title for finding in findings}
        for finding_id, note in notes:
            if finding_id in titles:
                places += [
                    Place(
                        hit.word,
                        f'the note of a retest of the finding "{titles[finding_id]}"',
                        hit.excerpt,
                    )
                    for hit in claims.find(note or "")
                ]
    return places


def refusal(db: Session, report: Report) -> str | None:
    """Why ``report`` is not released for its wording, or ``None``."""
    places = in_report(db, report)
    if not places:
        return None
    first = places[0]
    more = len(places) - 1
    rest = "" if not more else f" (and {more} more place{'s' if more > 1 else ''})"
    return (
        f'This report is not released yet: "{first.word}" stands in {first.where}{rest}. '
        "A report shows which controls a weakness bears on and the evidence for it; whether "
        "a standard is met is the auditor's finding. Reword the text, generate the report "
        "again, and release that version."
    )
