"""The written side of secure development (matrix rows PO.1, PO.2, PO.4,
PW.1, PW.2, PW.4, RV.2, RV.3; roadmap package P1-11): the requirements, the
threat model, the review register, the root-cause template, SECURITY.md and
CODEOWNERS.

A document cannot be tested for being true. What these tests hold is that it
stays attached to the repository: every file it names exists, every matrix
row it cites exists, the gate it describes is the gate that runs, the clauses
it quotes are the standard's words, and a field that waits for the owner is
still marked, not quietly filled or dropped."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs" / "security"
REQUIREMENTS = DOCS / "secure-development.md"
THREATS = DOCS / "threat-model.md"
REVIEWS = DOCS / "design-reviews.md"
ROOT_CAUSE = DOCS / "root-cause-note.md"
SECURITY = ROOT / "SECURITY.md"
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
MATRIX = ROOT / "docs" / "standards-gap-matrix.md"
WRITTEN = (REQUIREMENTS, THREATS, REVIEWS, ROOT_CAUSE, SECURITY)
OWNER = "[OWNER TO FILL"

# NIST SP 800-218, SSDF v1.1, Table 1: the tasks these documents quote, as the
# standard words them (its typographic apostrophe written as a plain one).
SSDF = {
    "PO.1.1": "Identify and document all security requirements for the organization's software "
    "development infrastructures and processes, and maintain the requirements over time.",
    "PO.1.2": "Identify and document all security requirements for organization-developed "
    "software to meet, and maintain the requirements over time.",
    "PO.1.3": "Communicate requirements to all third parties who will provide commercial "
    "software components to the organization for reuse by the organization's own software.",
    "PO.2.1": "Create new roles and alter responsibilities for existing roles as needed to "
    "encompass all parts of the SDLC. Periodically review and maintain the defined roles and "
    "responsibilities, updating them as needed.",
    "PO.2.2": "Provide role-based training for all personnel with responsibilities that "
    "contribute to secure development.",
    "PO.3.1": "Specify which tools or tool types must or should be included in each toolchain "
    "to mitigate identified risks, as well as how the toolchain components are to be "
    "integrated with each other.",
    "PO.4.1": "Define criteria for software security checks and track throughout the SDLC.",
    "PO.4.2": "Implement processes, mechanisms, etc. to gather and safeguard the necessary "
    "information in support of the criteria.",
    "PO.5.1": "Separate and protect each environment involved in software development.",
    "PO.5.2": "Secure and harden development endpoints (i.e., endpoints for software designers, "
    "developers, testers, builders, etc.) to perform development-related tasks using a "
    "risk-based approach.",
    "PS.2.1": "Make software integrity verification information available to software acquirers.",
    "PS.3.1": "Securely archive the necessary files and supporting data (e.g., integrity "
    "verification information, provenance data) to be retained for each software release.",
    "PW.1.1": "Use forms of risk modeling – such as threat modeling, attack modeling, or attack "
    "surface mapping – to help assess the security risk for the software.",
    "PW.1.2": "Track and maintain the software's security requirements, risks, and design "
    "decisions.",
    "PW.2.1": "Have 1) a qualified person (or people) who were not involved with the design "
    "and/or 2) automated processes instantiated in the toolchain review the software design to "
    "confirm and enforce that it meets all of the security requirements and satisfactorily "
    "addresses the identified risk information.",
    "PW.4.1": "Acquire and maintain well-secured software components (e.g., software "
    "libraries, modules, middleware, frameworks) from commercial, open-source, and other "
    "third-party developers for use by the organization's software.",
    "PW.4.4": "Verify that acquired commercial, open-source, and all other third-party "
    "software components comply with the requirements, as defined by the organization, "
    "throughout their life cycles.",
    "PW.5.1": "Follow all secure coding practices that are appropriate to the development "
    "languages and environment to meet the organization's requirements.",
    "PW.6.2": "Determine which compiler, interpreter, and build tool features should be used "
    "and how each should be configured, then implement and use the approved configurations.",
    "PW.7.1": "Determine whether code review (a person looks directly at the code to find "
    "issues) and/or code analysis (tools are used to find issues in code, either in a fully "
    "automated way or in conjunction with a person) should be used, as defined by the "
    "organization.",
    "PW.8.2": "Scope the testing, design the tests, perform the testing, and document the "
    "results, including recording and triaging all discovered issues and recommended "
    "remediations in the development team's workflow or issue tracking system.",
    "PW.9.1": "Define a secure baseline by determining how to configure each setting that has "
    "an effect on security or a security-related setting so that the default settings are "
    "secure and do not weaken the security functions provided by the platform, network "
    "infrastructure, or services.",
    "RV.1.3": "Have a policy that addresses vulnerability disclosure and remediation, and "
    "implement the roles, responsibilities, and processes needed to support that policy.",
    "RV.3.1": "Analyze identified vulnerabilities to determine their root causes.",
    "RV.3.2": "Analyze the root causes over time to identify patterns, such as a particular "
    "secure coding practice not being followed consistently.",
    "RV.3.3": "Review the software for similar vulnerabilities to eradicate a class of "
    "vulnerabilities, and proactively fix them rather than waiting for external reports.",
    "RV.3.4": "Review the SDLC process, and update it if appropriate to prevent (or reduce the "
    "likelihood of) the root cause recurring in updates to the software or in new software "
    "that is created.",
}


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _flat(path: Path) -> str:
    return re.sub(r"\s+", " ", _text(path))


def _matrix_rows() -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in _text(MATRIX).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if line.startswith("| ") and len(cells) == 8 and cells[0] != "ID":
            rows[cells[0]] = cells[3]
    return rows


def _table_rows(path: Path, prefix: str) -> list[list[str]]:
    return [
        [c.strip() for c in line.strip().strip("|").split(" | ")]
        for line in _text(path).splitlines()
        if re.match(rf"\| {prefix}\d+ \|", line)
    ]


# ---------------------------------------------------------------- attached to the repository


@pytest.mark.parametrize("path", WRITTEN + (CODEOWNERS,), ids=lambda p: p.name)
def test_the_document_exists_and_says_something(path: Path) -> None:
    assert path.is_file() and len(_text(path)) > 1500


@pytest.mark.parametrize("path", WRITTEN, ids=lambda p: p.name)
def test_every_file_a_document_names_exists(path: Path) -> None:
    named = set(re.findall(r"`([A-Za-z0-9_.\-/]+)`", _text(path)))
    checked = 0
    for name in sorted(named):
        # A path of this repository: it has a folder, or is one of the files
        # at its root. Commands, settings and package names are not paths.
        local = (path.parent / name).resolve()
        if "/" not in name and not (ROOT / name).exists() and not local.exists():
            continue
        if name.startswith(("ghcr.io/", "pkg:", "docs/security/root-causes/<")):
            continue
        checked += 1
        assert (ROOT / name.rstrip("/")).exists() or local.exists(), f"{path.name} names {name}"
    assert checked >= 1, path.name


def test_every_clause_quoted_is_the_standard_s_wording() -> None:
    quoted_somewhere: set[str] = set()
    for path in WRITTEN:
        flat = _flat(path)
        for task in re.findall(r"\b((?:PO|PS|PW|RV)\.\d\.\d): \"", flat):
            assert task in SSDF, f"{path.name} quotes {task}, which this test does not hold"
            assert f'{task}: "{SSDF[task]}"' in flat, f"{path.name}: {task} is not as published"
            quoted_somewhere.add(task)
    # The practices of the package are each answered with a quoted task.
    for practice in ("PO.1", "PO.2", "PO.3", "PO.4", "PO.5", "PS.2", "PS.3"):
        assert any(t.startswith(practice + ".") for t in quoted_somewhere), practice
    for practice in (
        "PW.1",
        "PW.2",
        "PW.4",
        "PW.5",
        "PW.6",
        "PW.7",
        "PW.8",
        "PW.9",
        "RV.1",
        "RV.3",
    ):
        assert any(t.startswith(practice + ".") for t in quoted_somewhere), practice


def test_no_document_says_the_product_satisfies_a_standard() -> None:
    for path in (REQUIREMENTS, THREATS):
        assert "makes no statement that the product satisfies" in _flat(path), path.name


# ---------------------------------------------------------------- the requirements


def test_every_requirement_has_an_id_of_its_own_and_says_what_holds_it() -> None:
    rows = _table_rows(REQUIREMENTS, "(?:SD|CP|EN|CD|RL)-")
    ids = [row[0] for row in rows]
    assert len(ids) == len(set(ids)) and len(ids) >= 35
    for prefix in ("SD", "CP", "EN", "CD", "RL"):
        numbers = [int(i.split("-")[1]) for i in ids if i.startswith(prefix + "-")]
        assert numbers == list(range(1, len(numbers) + 1)), prefix
    for row in rows:
        assert len(row) == 3 and len(row[1]) > 20, row[0]
        assert re.search(
            r"Check|Person|Not held|Matrix row|Dependabot|OWNER TO FILL|release job", row[2]
        ), row


def test_what_is_not_held_is_said_so() -> None:
    text = _flat(REQUIREMENTS)
    held = {row[0]: row[2] for row in _table_rows(REQUIREMENTS, "(?:SD|CP|EN|CD|RL)-")}
    # No branch protection, no second reader, no signed tag: none is dressed up.
    assert held["SD-2"].startswith("**Not held.**") and "PS.1" in held["SD-2"]
    assert held["RL-8"].startswith("**Not held**")
    assert "**Fuzzing is not done.**" in text
    assert "is **not held**: there is no record of who was trained" in text
    assert "`RS_ENV` is `development`" in text and "a warning and not a refusal" in text


def test_the_gate_the_document_describes_is_the_gate_that_runs() -> None:
    section = _text(REQUIREMENTS).split("## 5. ")[1].split("## 6. ")[0]
    gate = _text(ROOT / "tools" / "gate.sh")
    ci = _text(ROOT / ".github" / "workflows" / "ci.yml")
    for command, in_gate in (
        ("ruff check .", "ruff check ."),
        ("ruff format --check .", "ruff format --check ."),
        ("mypy app", "mypy app"),
        ("alembic upgrade head", "alembic upgrade head"),
        ("alembic downgrade base", "alembic downgrade base"),
        ("tools/secret_scan.py", "../tools/secret_scan.py"),
        ("tools/static_checks.py", "../tools/static_checks.py"),
        ("pytest", "pytest"),
        ("pnpm lint", "pnpm lint"),
        ("tsc -b", "tsc -b"),
        ("pnpm test", "pnpm test"),
        ("pnpm build", "pnpm build"),
        ("pip-audit", "pip-audit"),
        ("pnpm audit --prod", "pnpm audit --prod"),
        ("deploy/image-scan.sh", "deploy/image-scan.sh"),
    ):
        assert command in section, f"section 5 does not name: {command}"
        assert in_gate in gate, f"tools/gate.sh does not run: {in_gate}"
        assert in_gate in ci, f"ci.yml does not run: {in_gate}"
    # One check is a step of the gate script alone: in CI the suite runs the
    # same command's function (tests/test_ai_evals_gate.py).
    assert "python -m app.ai.evals gate" in section
    assert "python -m app.ai.evals gate" in gate
    # Every step of the gate is a check the document names.
    known = (
        "ruff",
        "mypy",
        "migrations",
        "secret scan",
        "static checks",
        "pytest",
        "web",
        "audit",
        "image",
        "AI evaluation",
    )
    steps = re.findall(r'^\s*step "([^"]+)"', gate, re.M)
    assert len(steps) >= 10
    for step in steps:
        assert any(word in step for word in known), (
            f"the gate runs a step the document lacks: {step}"
        )
    # The rule sets the document names are the ones configured.
    pyproject = _text(ROOT / "api" / "pyproject.toml")
    assert 'select = ["E", "F", "I", "B", "UP", "S", "SIM"]' in pyproject
    assert "E, F, I, B, UP, S, SIM" in section
    tsconfig = _text(ROOT / "web" / "tsconfig.app.json")
    for option in ("strict", "noUnusedLocals", "noUnusedParameters", "noFallthroughCasesInSwitch"):
        assert f'"{option}": true' in tsconfig and option in _text(REQUIREMENTS)


# ---------------------------------------------------------------- the threat model


def test_every_threat_names_a_control_rows_that_exist_and_what_is_left() -> None:
    rows = _table_rows(THREATS, "TM-")
    assert [row[0] for row in rows] == [f"TM-{n}" for n in range(1, len(rows) + 1)]
    assert len(rows) >= 20
    matrix = _matrix_rows()
    for row in rows:
        assert len(row) == 5, row[0]
        assert re.search(r"\((?:[STRIDE], )*[STRIDE](?: against the client)?\)", row[1]), row[0]
        assert len(row[2]) > 30 and row[4], row[0]
        cited = [ref.replace(" (partial)", "") for ref in row[3].split(", ")]
        assert cited, row[0]
        for ref in cited:
            assert ref in matrix, f"{row[0]} cites the matrix row {ref}, which does not exist"


def test_the_boundaries_and_assets_cover_what_the_product_is() -> None:
    text = _text(THREATS)
    assert len(_table_rows(THREATS, "S")) >= 10
    assert len(re.findall(r"^\| T\d ", text, re.M)) >= 7
    for word in ("scope proxy", "model", "Update Server", "GitHub Actions", "PostgreSQL", "TARGET"):
        assert word in text.split("## 4. Boundaries")[1].split("## 5.")[0], word
    for n in range(1, 10):
        assert re.search(rf"^{n}\. ", text, re.M), f"boundary {n} is not described"


def test_every_remaining_risk_comes_from_a_threat_and_waits_for_the_owner() -> None:
    rows = _table_rows(THREATS, "R")
    threats = {row[0] for row in _table_rows(THREATS, "TM-")}
    assert len(rows) >= 8
    for row in rows:
        assert len(row) == 5
        came_from = row[2].split(", ")
        assert came_from == ["All"] or set(came_from) <= threats, row[0]
        # The response is the owner's: accepted, scheduled or refused, by name.
        assert row[4].startswith("**[OWNER TO FILL") or re.search(r"\d{4}", row[4]), row[0]


# ---------------------------------------------------------------- reviews, root causes


def test_the_review_register_lists_reviews_that_exist_and_claims_no_sign_off() -> None:
    text = _text(REVIEWS)
    rows = [
        [c.strip() for c in line.strip().strip("|").split(" | ")]
        for line in text.split("## Register")[1].split("## When")[0].splitlines()
        if line.startswith("| ") and "---" not in line and not line.startswith("| Date")
    ]
    assert len(rows) >= 5
    for row in rows:
        assert len(row) == 7
        written = re.findall(r"`([^`]+)`", row[3])
        assert written and all((ROOT / name).is_file() for name in written), row[0]
        assert row[6].startswith("**[OWNER TO FILL") or re.search(r"\d{4}", row[6])
    assert "none has been signed off" in _flat(REVIEWS)
    for heading in ("## Findings", "## What was decided", "## Sign-off"):
        assert heading in text


def test_the_root_cause_template_asks_the_four_questions_of_rv3() -> None:
    text = _text(ROOT_CAUSE)
    for heading in (
        "## 3. The root cause (RV.3.1)",
        "## 4. The same fault elsewhere (RV.3.3)",
        "## 5. What changes so that it does not come back (RV.3.4)",
        "## Reading the notes together (RV.3.2)",
    ):
        assert heading in text
    assert text.count("[ ]") >= 5
    assert (DOCS / "root-causes" / "README.md").is_file()
    # The suppressions a note may point at are the files that exist.
    for name in ("static-suppressions", "secret-scan-allow", "image-scan-exceptions"):
        assert name in text and list(ROOT.glob(f"*/{name}.*")), name


# ---------------------------------------------------------------- the owner's fields


def test_security_md_gives_times_and_keeps_the_owner_s_fields_marked() -> None:
    text = _flat(SECURITY)
    for field in ("the security contact's address", "N]** working days", "the support period"):
        assert re.search(r"\[OWNER TO FILL[^\]]*" + re.escape(field), text), field
    assert "not ready to be published while one of the first three stands" in text
    # No address was invented.
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text)
    # The times are there, and are called what they are.
    assert "Critical: 7 days. High: 30 days. Medium and low: 90 days" in text
    assert text.count("*(working rule)*") >= 5
    assert "they are not a promise to customers until confirmed" in text
    # What it says the checks enforce is what they enforce.
    assert "at most 90 days ahead (`deploy/image-scan-exceptions.yaml`)" in text
    integrity = _text(ROOT / "api" / "tests" / "test_release_integrity.py")
    assert "timedelta(days=90)" in integrity or "90" in integrity
    assert (ROOT / ".github" / "workflows" / "audit.yml").is_file()
    assert "deploy/verify-release.sh" in text and "deploy/verify-images.sh" in text


def test_codeowners_names_real_paths_and_no_made_up_account() -> None:
    lines = _text(CODEOWNERS).splitlines()
    rules = [line[2:] for line in lines if re.match(r"# [/*]", line)]
    active = [line for line in lines if line.strip() and not line.startswith("#")]
    assert len(rules) >= 25
    for rule in rules:
        path, *owners = rule.split()
        assert owners and all(re.fullmatch(r"<[a-z-]+>", o) for o in owners), rule
        if path != "*":
            assert (ROOT / path.strip("/")).exists(), f"CODEOWNERS names {path}"
    # Until the owner fills it in no rule is switched on; once one is, it
    # names an account or a team and no placeholder.
    if "OWNER TO FILL" in _text(CODEOWNERS):
        assert active == []
    for line in active:
        assert "<" not in line and re.search(r"\s@[\w-]+(/[\w-]+)?", line), line
    for path in ("/.github/", "/tools/static-suppressions.txt", "/deploy/", "/api/alembic/"):
        assert any(rule.split()[0] == path for rule in rules), path


def test_every_field_that_waits_for_the_owner_is_listed_in_one_place() -> None:
    marked = {path.name: _text(path).count(OWNER) for path in WRITTEN}
    assert all(count >= 1 for count in marked.values()), marked
    section = _text(REQUIREMENTS).split("## 10. ")[1]
    for where in (
        "`.github/CODEOWNERS`",
        "`SECURITY.md`",
        "`design-reviews.md`",
        "`threat-model.md`",
        "PS.1, CI-0",
    ):
        assert where in section, where
    for topic in ("support period", "remediation times", "release key", "Retention", "Training"):
        assert topic in section, topic
