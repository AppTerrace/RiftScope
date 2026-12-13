"""Exercise the offline review CLI with synthetic, independently saved labels."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[2] / "tools" / "review_accuracy.py"


def _run(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed interpreter and repository script
        [sys.executable, "-I", TOOL, *args], text=True, capture_output=True, check=False
    )


def _files(tmp_path: Path, expected: object, observed: object) -> tuple[Path, Path]:
    paths = tmp_path / "expected.json", tmp_path / "observed.json"
    for path, rows in zip(paths, (expected, observed), strict=True):
        path.write_text(json.dumps(rows), encoding="utf-8")
    return paths


def test_rates_pair_by_id_and_report_coverage_separately(tmp_path: Path) -> None:
    keys = "ABCDEFGHIJKLM"
    expected = [{"case_id": key, "expected": "yes" if key in "ABCDEF" else "no"} for key in keys]
    groups = {"yes": "ABCGH", "no": "DIJKL", "inconclusive": "EFM"}
    observed = [
        {"case_id": key, "observed": label} for label, members in groups.items() for key in members
    ]
    first = _run(*_files(tmp_path, expected, observed[::-1]))
    second = _run(*_files(tmp_path, expected, observed))
    assert first.returncode == second.returncode == 0
    assert first.stdout == second.stdout
    report = json.loads(first.stdout)
    assert report["counts"] == {
        "total": 13,
        "decided": 10,
        "inconclusive": 3,
        "inconclusive_expected_yes": 2,
        "inconclusive_expected_no": 1,
        "true_positive": 3,
        "false_negative": 1,
        "false_positive": 2,
        "true_negative": 4,
    }
    assert report["rates"] == {
        "coverage": {"numerator": 10, "denominator": 13, "value": 10 / 13},
        "abstention": {"numerator": 3, "denominator": 13, "value": 3 / 13},
        "accuracy": {"numerator": 7, "denominator": 10, "value": 0.7},
        "precision": {"numerator": 3, "denominator": 5, "value": 0.6},
        "recall": {"numerator": 3, "denominator": 4, "value": 0.75},
        "false_positive_rate": {"numerator": 2, "denominator": 6, "value": 1 / 3},
        "false_negative_rate": {"numerator": 1, "denominator": 4, "value": 0.25},
    }


def test_zero_denominator_is_undefined_and_zero_score_is_observable(tmp_path: Path) -> None:
    missing = {"numerator": 0, "denominator": 0, "value": None}
    expected = [{"case_id": "opaque-id", "expected": "yes"}]
    observed = [{"case_id": "opaque-id", "observed": "inconclusive"}]
    result = _run(*_files(tmp_path, expected, observed))
    assert result.returncode == 0
    assert "opaque-id" not in result.stdout + result.stderr
    rates = json.loads(result.stdout)["rates"]
    assert rates.pop("coverage")["value"] == 0
    assert rates.pop("abstention")["value"] == 1
    assert all(rate == missing for rate in rates.values())

    observed[0]["observed"] = "no"
    rates = json.loads(_run(*_files(tmp_path, expected, observed)).stdout)["rates"]
    assert rates["precision"] == rates["false_positive_rate"] == missing
    assert rates["recall"] == {"numerator": 0, "denominator": 1, "value": 0}
    assert rates["false_negative_rate"]["value"] == 1


@pytest.mark.parametrize(
    ("side", "rows", "reason"),
    [
        ("expected", [], "nonempty array"),
        ("observed", {}, "nonempty array"),
        ("expected", [{"case_id": "A", "expected": "inconclusive"}], "requires one of"),
        ("observed", [{"case_id": "A", "observed": True}], "requires one of"),
        ("observed", [{"case_id": "A", "observed": ["yes"]}], "requires one of"),
        ("expected", [{"case_id": " ", "expected": "yes"}], "nonblank"),
        ("observed", [{"case_id": 1, "observed": "yes"}], "nonblank"),
        ("observed", [{"case_id": "A", "observed": "yes", "expected": "yes"}], "only"),
        ("observed", [{"case_id": "A"}], "only"),
        ("expected", [{"case_id": "A", "expected": "yes"}] * 2, "duplicate case_id"),
        ("observed", [{"case_id": "A", "observed": "yes"}] * 2, "duplicate case_id"),
        ("observed", [{"case_id": "a", "observed": "no"}], "1 missing, 1 extra"),
        ("expected", [{"case_id": key, "expected": "yes"} for key in "AB"], "1 missing, 0 extra"),
        ("observed", [{"case_id": key, "observed": "yes"} for key in "AB"], "0 missing, 1 extra"),
    ],
)
def test_invalid_inputs_are_never_partially_scored(
    tmp_path: Path, side: str, rows: object, reason: str
) -> None:
    expected = rows if side == "expected" else [{"case_id": "A", "expected": "yes"}]
    observed = rows if side == "observed" else [{"case_id": "A", "observed": "yes"}]
    result = _run(*_files(tmp_path, expected, observed))
    assert result.returncode == 2
    assert not result.stdout
    assert reason in result.stderr


def test_malformed_json_and_missing_files_are_errors(tmp_path: Path) -> None:
    path = tmp_path / "private-file.json"
    for content in (None, b"\xff", b'[{"expected":"yes","expected":"no","case_id":"A"}]'):
        if content is not None:
            path.write_bytes(content)
        result = _run(path, path)
        assert result.returncode == 2
        assert not result.stdout
        assert "expected" in result.stderr
        assert path.name not in result.stderr


def test_self_check_is_deterministic_and_cannot_ignore_input_files() -> None:
    result = _run("--self-check")
    assert result.returncode == 0
    assert result.stdout == _run("--self-check").stdout
    report = json.loads(result.stdout)
    assert report["counts"]["total"] == 13
    assert report["counts"]["inconclusive"] == 3
    assert report["rates"]["accuracy"]["value"] == 7 / 10
    assert report["rates"]["precision"]["value"] == 3 / 5
    assert report["rates"]["recall"]["value"] == 3 / 4
    assert report["rates"]["false_positive_rate"]["value"] == 2 / 6
    assert report["rates"]["false_negative_rate"]["value"] == 1 / 4
    assert _run("--self-check", "expected.json", "observed.json").returncode == 2
    assert _run("expected.json").returncode == 2
