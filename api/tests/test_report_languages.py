"""A report says the same in each of its languages: every string has a text
in every language with the same blanks to fill, every string the code asks
for is in the tables, a standard's name carries the same numbers in each
language, and a report rendered in any language asks for nothing the tables
lack. A gap is logged, not passed over."""

import logging
import re
import string
from pathlib import Path

import pytest

from app import compliance
from app.enums import ReportLang
from app.reporting import delta as delta_mod
from app.reporting import html as html_r
from app.reporting import i18n
from tests.test_report_html import KINDS, data  # noqa: F401  (a fixture)

LANGS = [lang.value for lang in ReportLang]
APP = Path(__file__).resolve().parents[1] / "app"
# t(lang, "a.key") with the key written out. A key that ends in a full stop
# or an underscore is the head of a family ("engine." + name).
_ASKED = re.compile(r'\bt\(\s*[\w.\[\]"\']+,\s*"([^"{}]+)"')


def _blanks(text: str) -> list[str]:
    return sorted({name for _, name, _, _ in string.Formatter().parse(text) if name})


def test_every_string_has_a_text_in_every_language():
    assert len(i18n._STRINGS) > 1000
    for key, entry in i18n._STRINGS.items():
        assert set(entry) == set(LANGS), key
        for lang in LANGS:
            assert entry[lang].strip(), f"{key} has no {lang} text"


def test_the_languages_of_a_string_fill_the_same_blanks():
    for key, entry in i18n._STRINGS.items():
        first = _blanks(entry[LANGS[0]])
        for lang in LANGS[1:]:
            assert _blanks(entry[lang]) == first, key


def test_every_string_the_code_asks_for_by_name_is_in_the_tables():
    asked: set[str] = set()
    for path in APP.rglob("*.py"):
        asked.update(_ASKED.findall(path.read_text(encoding="utf-8")))
    assert len(asked) > 300
    for key in sorted(asked):
        if key.endswith((".", "_")):
            assert any(k.startswith(key) for k in i18n._STRINGS), f"no string begins {key}"
        else:
            assert key in i18n._STRINGS, key


_NUMBERS = re.compile(r"\d[\w./:-]*")


def test_a_standards_name_carries_the_same_numbers_in_each_language():
    """The name is how a reader finds the document: an edition or a rule's
    number present in one language and absent in the other is a different
    citation."""
    frameworks = compliance.all_frameworks()
    assert len(frameworks) >= 10
    for key, fw in frameworks.items():
        assert fw.label_id, f"{key} has no name for the Indonesian report"
        assert set(_NUMBERS.findall(fw.label)) == set(_NUMBERS.findall(fw.label_id)), key


def test_every_control_has_a_title_in_each_language():
    english = compliance.all_controls()
    indonesian = compliance.titles_id()
    for framework, controls in english.items():
        assert set(indonesian.get(framework, {})) == set(controls), framework
        for control, title in controls.items():
            assert title.strip() and indonesian[framework][control].strip(), control


@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize("kind", KINDS)
def test_a_rendered_report_asks_for_no_string_the_tables_lack(data, kind, lang):  # noqa: F811
    i18n.forget_missed()
    delta = delta_mod.compute_delta(data, {}) if kind == "delta" else None
    html_r.render_html(data, kind, lang, delta)
    assert i18n.missed() == frozenset()


class _Heard(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.said: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.said.append(record.getMessage())


def test_a_missing_string_is_logged_once_and_counted(monkeypatch):
    # The test database's migrations run in this process, and alembic's
    # logging set-up switches off the loggers that existed before it; the
    # product runs its migrations in a process of their own (api/Dockerfile).
    monkeypatch.setattr(i18n.log, "disabled", False)
    i18n.forget_missed()
    heard = _Heard()
    i18n.log.addHandler(heard)
    try:
        assert i18n.t("id", "no.such.string") == "no.such.string"
        assert i18n.t("id", "no.such.string") == "no.such.string"
    finally:
        i18n.log.removeHandler(heard)
    assert i18n.missed() == frozenset({("no.such.string", "id")})
    assert len([m for m in heard.said if "no.such.string" in m]) == 1
    i18n.forget_missed()
    assert i18n.missed() == frozenset()


def test_a_string_without_the_language_asked_for_falls_back_and_says_so(monkeypatch):
    monkeypatch.setitem(i18n._STRINGS, "only.english", {"en": "Only {n}", "id": ""})
    i18n.forget_missed()
    assert i18n.t("id", "only.english", n=3) == "Only 3"
    assert i18n.missed() == frozenset({("only.english", "id")})
    i18n.forget_missed()
