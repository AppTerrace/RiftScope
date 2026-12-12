"""Every role's prompt has a version, and the file that says so is held
against the code (app/ai/prompt_versions.py). Matrix row C6; roadmap package
P1-9."""

from __future__ import annotations

import re

import pytest

from app.ai import director, prompt_versions, routing


@pytest.fixture(autouse=True)
def _fresh():
    prompt_versions.stamp.cache_clear()
    yield
    prompt_versions.stamp.cache_clear()


def test_the_file_and_the_code_agree() -> None:
    """Fails where a prompt was changed and its version was not raised: the
    message says which, and the digest to write."""
    assert prompt_versions.differences() == []


def test_every_role_that_asks_a_model_has_a_version_and_a_stamp() -> None:
    held = prompt_versions.recorded()
    assert set(held) == {role.key for role in routing.ROLES}
    for role in prompt_versions.roles():
        stamp = prompt_versions.stamp(role)
        assert re.fullmatch(r"[^@]{1,20}@[0-9a-f]{12}", stamp), (role, stamp)
        assert stamp == f"{held[role]['version']}@{held[role]['sha256'][:12]}"
    assert prompt_versions.stamps()["director"] == prompt_versions.stamp("director")


def test_two_roles_with_one_prompt_have_one_digest_and_different_prompts_do_not() -> None:
    assert prompt_versions.digest(routing.COMPOSER) == prompt_versions.digest(
        routing.COMPOSER_AGAIN
    )
    assert prompt_versions.digest("triage") == prompt_versions.digest(routing.TRIAGE_URGENT)
    assert prompt_versions.digest("triage") != prompt_versions.digest("remediation")


def test_a_changed_prompt_is_seen_and_stamps_a_digest_of_its_own(monkeypatch) -> None:
    before = prompt_versions.stamp(routing.DIRECTOR)
    monkeypatch.setattr(director, "PREAMBLE", director.PREAMBLE + "\nOne more rule.")
    prompt_versions.stamp.cache_clear()
    after = prompt_versions.stamp(routing.DIRECTOR)
    # The version is the file's still; the digest is the text's.
    assert after != before and after.split("@")[0] == before.split("@")[0]
    [said] = prompt_versions.differences()
    assert said.startswith("director: its prompt changed and its version did not")
    assert prompt_versions.digest(routing.DIRECTOR) in said


def test_a_name_that_is_no_role_has_no_stamp() -> None:
    assert prompt_versions.stamp("no-such-role") == ""
