"""The Word report says what the PDF says (app/reporting/docx_report.py):
the appendices the PDF had and the Word report lacked — findings not
observed again, the rating definitions, the table of controls with the
duties to test, a bank's annex — and the CVSS 3 rating of a finding."""

from __future__ import annotations

import copy

from app.reporting import docx_report
from app.reporting import html as html_r
from app.reporting.i18n import t
from tests.test_compliance import mapped  # noqa: F401 (a fixture)
from tests.test_report_firm import _docx_text, _text


def _both(data: dict, lang: str = "en") -> tuple[str, str]:
    """The PDF's page and the Word report, as a reader sees them, in lower
    case: a heading is set in capitals in one and not in the other."""
    page = _text(html_r.render_html(data, "technical", lang)).lower()
    word = " ".join(_docx_text(docx_report.render_docx(data, "technical", lang)).split()).lower()
    return page, word


def _in_both(data: dict, said: list[str], lang: str = "en") -> None:
    page, word = _both(data, lang)
    for text in said:
        text = " ".join(text.split()).lower()
        assert text in page, f"PDF: {text}"
        assert text in word, f"Word: {text}"


def test_the_word_report_has_the_table_of_controls_and_the_rating_definitions(
    mapped,  # noqa: F811
) -> None:
    for lang in ("en", "id"):
        _in_both(
            mapped,
            [
                t(lang, "sec.compliance"),
                t(lang, "compliance.text"),
                "PCI DSS v4.0.1",
                "6.2.4",
                "A.8.28",
                t(lang, "compliance.requirement"),
                t(lang, "sec.definitions"),
                t(lang, "def.sev_title"),
                *(t(lang, f"def.{sev}") for sev in ("critical", "high", "medium", "low", "info")),
                t(lang, "def.prio_title"),
                *(t(lang, f"due.{p}") for p in ("p1", "p2", "p3", "p4")),
                *(t(lang, f"urgency.{p}") for p in ("p1", "p2", "p3", "p4")),
                t(lang, "def.cvss"),
            ],
            lang,
        )
    # Each control's row names the findings that bear on it, by reference.
    _page, word = _both(mapped)
    summary = mapped["compliance_summary"][0]
    assert ", ".join(summary["refs"]).lower() in word


def test_the_word_report_lists_what_was_not_observed_again(mapped) -> None:  # noqa: F811
    data = copy.deepcopy(mapped)
    moved = data["findings"].pop()
    data["not_observed"] = [moved]
    _in_both(data, [t("en", "sec.not_observed"), t("en", "not_observed.text"), moved["title"]])
    # With nothing of the kind, neither document has the section.
    page, word = _both(mapped)
    assert t("en", "not_observed.text").lower() not in page
    assert t("en", "not_observed.text").lower() not in word


def test_the_word_report_has_the_duties_to_test_and_a_bank_s_annex(mapped) -> None:  # noqa: F811
    data = copy.deepcopy(mapped)
    first = data["findings"][0]
    data["testing_duties"] = [
        {
            "framework": "ojk_bank",
            "framework_short": "OJK",
            "control": "POJK 11/2022 Ps. 24",
            "title": "A periodic security test of the bank's systems",
        }
    ]
    data["regulations"] = [
        {
            "framework": "ojk_bank",
            "instruments": [{"title": "POJK 11/POJK.03/2022", "url": "https://ojk.go.id/x"}],
        }
    ]
    data["ojk_annex"] = {
        "method": "black",
        "assets": [{"name": "Internet banking", "address": "https://ib.example.test"}],
        "findings": [
            {
                "ref": first["ref"],
                "title": first["title"],
                "severity": first["severity"],
                "status": "in_progress",
                "assignee": "Tom Lindqvist",
                "fix_note": "Parameterised the query",
            }
        ],
    }
    _in_both(
        data,
        [
            t("en", "compliance.duty"),
            t("en", "compliance.duty_text"),
            "OJK POJK 11/2022 Ps. 24",
            "A periodic security test of the bank's systems",
            t("en", "compliance.read_in"),
            "POJK 11/POJK.03/2022",
            "https://ojk.go.id/x",
            t("en", "sec.ojk_annex"),
            "Format 3.2.14",
            t("en", "ojk.text"),
            t("en", "ojk.scope"),
            "Internet banking",
            "https://ib.example.test",
            t("en", "ojk.environment_unknown"),
            t("en", "ojk.method_black"),
            t("en", "ojk.findings"),
            "Tom Lindqvist",
            "Parameterised the query",
            t("en", "ojk.impact"),
            t("en", "ojk.support_text"),
        ],
    )
    # A project not held to the bank's rules has no annex in either.
    page, word = _both(mapped)
    assert "format 3.2.14" not in page and "format 3.2.14" not in word


def test_both_documents_give_the_cvss_3_rating_with_its_vector(mapped) -> None:  # noqa: F811
    data = copy.deepcopy(mapped)
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    data["findings"][0].update(cvss3_score=9.1, cvss3_vector=vector, cvss3_by_person=True)
    page, word = _both(data)
    assert vector.lower() in page and "cvss 3.1" in page and "9.1" in page
    assert f"9.1 · {vector}".lower() in word and "cvss 3.1" in word
    # An engine's rating is named by the version its vector declares, in a
    # dataset that says it and in one from before it did.
    v30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    data["findings"][0].update(cvss3_by_person=False, cvss3_vector=v30, cvss3_version="3.0")
    page, word = _both(data)
    assert "cvss 3.0" in page and "cvss 3.0" in word and "cvss 3.x" not in page + word
    del data["findings"][0]["cvss3_version"]
    page, word = _both(data)
    assert "cvss 3.0" in page and "cvss 3.0" in word
    # A version 2 vector an import gave is not printed as a 3.x rating: it is
    # named 2.0 and the source's, with its vector beside the score.
    v2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
    data["findings"][0].update(cvss3_score=7.5, cvss3_vector=v2, cvss3_version="2.0")
    page, word = _both(data)
    assert "cvss 2.0 · source" in page and "cvss 2.0 · source" in word
    assert f"cvss 2.0 · source 7.5 · {v2}".lower() in word and v2.lower() in page
    # A finding with no such rating says nothing of one.
    for f in data["findings"]:
        f.update(cvss3_score=0.0, cvss3_vector="")
    page, word = _both(data)
    assert "cvss 3." not in word and "cvss:3" not in page
