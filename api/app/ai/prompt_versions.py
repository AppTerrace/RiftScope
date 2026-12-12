"""Which version of a role's prompt asked a model.

Every role that asks a model (app/ai/routing.py ``ROLES``) has a prompt whose
instructions are fixed text in code: the rules, the task, the shape of the
answer. ``prompt_versions.yaml`` beside this file gives each of them a
version and the SHA-256 of that text. A stored record of a call (a proposal,
a director's decision, a composer's step) carries the stamp
``<version>@<first twelve characters of the digest>``, so that two answers
can be told apart by the prompt that asked, and a comparison between two
prompt versions (docs/ai-evaluation.md) has something to name.

The digest in a stamp is computed from the text as it is, never copied from
the file: a prompt that was changed without its version being raised still
stamps a digest of its own. And a test (tests/test_prompt_versions.py) holds
the file against the code, so such a change does not pass the gate. To
change a prompt: change the text, raise its version in the file, and write
the digest this prints:

    cd api && uv run python -m app.ai.prompt_versions

What is hashed is the instructions only. The data of a call (a finding, a
target's answer, the one-time delimiter) is not part of a version; the
digest of a whole prompt as it was sent is stored beside it
(``prompt_sha256``).
"""

from __future__ import annotations

import functools
import hashlib
import sys
from pathlib import Path
from typing import Any

import yaml

FILE = Path(__file__).with_name("prompt_versions.yaml")
API_VERSION = "defs.riftscope/v1"
KIND = "PromptVersions"
DIGEST_SHOWN = 12


class PromptVersionsError(ValueError):
    """The file of prompt versions says something that cannot be taken."""


def _parts(role: str) -> list[str]:
    """The fixed instruction texts of ``role``, in the order a model reads
    them. Imported where it is asked: every module named here asks for a
    stamp itself."""
    from app.ai import composer, director, prompts, routing
    from app.ai.agents import REGISTRY
    from app.ai.ask import prompt as ask_prompt
    from app.ai.types import AgentKind
    from app.design import reader

    if role in (routing.DIRECTOR,):
        return [director.PREAMBLE, director.SCHEMA]
    if role in (routing.COMPOSER, routing.COMPOSER_AGAIN):
        return [composer.PREAMBLE]
    if role == routing.DESIGN_READER:
        return [reader.RULES]
    if role == routing.ASK:
        return [ask_prompt.SYSTEM]
    kind = AgentKind.TRIAGE if role == routing.TRIAGE_URGENT else AgentKind(role)
    agent = REGISTRY[kind]
    texts = [prompts.BOUNDARY_RULES, prompts.DELIMITER, agent.task_instructions]
    # An agent with a second set of instructions (the app review's, for the
    # other platform) is one prompt in two forms: both are its version.
    for name in sorted(vars(type(agent))):
        if name.endswith("_instructions") and name != "task_instructions":
            other = getattr(agent, name)
            if isinstance(other, str):
                texts.append(other)
    texts.append(agent.schema_hint)
    return texts


def roles() -> list[str]:
    """Every role that has a prompt: the role table's."""
    from app.ai import routing

    return [role.key for role in routing.ROLES]


def digest(role: str) -> str:
    """The SHA-256 of ``role``'s instructions as they are in code."""
    h = hashlib.sha256()
    for text in _parts(role):
        raw = text.encode("utf-8")
        h.update(len(raw).to_bytes(8, "big"))
        h.update(raw)
    return h.hexdigest()


@functools.lru_cache(maxsize=1)
def recorded() -> dict[str, dict[str, str]]:
    """The file: ``{role: {"version": …, "sha256": …}}``. Raises
    PromptVersionsError."""
    try:
        with FILE.open(encoding="utf-8") as fh:
            doc: Any = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as e:
        raise PromptVersionsError(f"{FILE.name}: cannot be read ({type(e).__name__})") from e
    if not isinstance(doc, dict) or doc.get("apiVersion") != API_VERSION or doc.get("kind") != KIND:
        raise PromptVersionsError(f"{FILE.name}: apiVersion {API_VERSION} and kind {KIND}")
    rows = doc.get("prompts")
    if not isinstance(rows, dict):
        raise PromptVersionsError(f"{FILE.name}: prompts is a mapping of roles")
    out: dict[str, dict[str, str]] = {}
    for role, row in rows.items():
        version = row.get("version") if isinstance(row, dict) else None
        sha = row.get("sha256") if isinstance(row, dict) else None
        if not isinstance(version, str) or not version.strip() or len(version) > 20:
            raise PromptVersionsError(f"{FILE.name}: {role}: version is a short text")
        if not isinstance(sha, str) or len(sha) != 64:
            raise PromptVersionsError(f"{FILE.name}: {role}: sha256 is 64 hex characters")
        out[str(role)] = {"version": version.strip(), "sha256": sha}
    return out


def version_of(role: str) -> str:
    """The recorded version of ``role``'s prompt ("" for a role the file
    does not know: its stamp then says the digest alone)."""
    try:
        return recorded().get(role, {}).get("version", "")
    except PromptVersionsError:
        return ""


@functools.lru_cache(maxsize=64)
def stamp(role: str) -> str:
    """What a call's record carries: ``<version>@<digest's first
    characters>``. Never raises: a record is not lost to a role with no
    prompt of its own (then "")."""
    try:
        return f"{version_of(role)}@{digest(role)[:DIGEST_SHOWN]}"
    except (KeyError, ValueError):
        return ""


def stamps() -> dict[str, str]:
    """The stamp of every role, for a run's record."""
    return {role: stamp(role) for role in roles()}


def differences() -> list[str]:
    """What the file and the code disagree on, in words ([] = nothing)."""
    held = recorded()
    out = []
    for role in roles():
        row = held.get(role)
        if row is None:
            out.append(f"{role}: has a prompt and no version in {FILE.name}")
        elif row["sha256"] != digest(role):
            out.append(
                f"{role}: its prompt changed and its version did not: raise the version "
                f"in {FILE.name} and write the digest {digest(role)}"
            )
    for role in sorted(set(held) - set(roles())):
        out.append(f"{role}: is in {FILE.name} and is no role")
    return out


def main() -> int:
    held = recorded() if FILE.exists() else {}
    print(f"apiVersion: {API_VERSION}\nkind: {KIND}\nprompts:")
    for role in roles():
        version = held.get(role, {}).get("version", "1")
        print(f'  {role}: {{version: "{version}", sha256: {digest(role)}}}')
    problems = differences() if FILE.exists() else []
    for line in problems:
        print(f"# {line}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
