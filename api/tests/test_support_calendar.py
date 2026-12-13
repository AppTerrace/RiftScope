"""Run the offline support check against small deployment fixtures."""

import runpy
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
calendar = runpy.run_path(str(ROOT / "tools/support_calendar.py"))
check = calendar["check"]


@pytest.fixture
def deployment(tmp_path):
    for path, runtimes in calendar["DOCKERFILES"].items():
        dockerfile = tmp_path / path
        dockerfile.parent.mkdir(parents=True, exist_ok=True)
        content = "FROM --platform=linux/amd64 docker.io/library/node:22.5-alpine AS build\n"
        if "python" in runtimes:
            content += "FROM python:3.13.1-slim@sha256:" + "0" * 64 + "\n"
        dockerfile.write_text(content)
    for path in calendar["COMPOSE"]:
        (tmp_path / path).write_text('services: {db: {image: "postgres:16-alpine"}}\n')
    (tmp_path / calendar["EXCEPTIONS"]).write_text("vulnerabilities: []\n")
    return tmp_path


@pytest.mark.parametrize(
    ("day", "level", "exit_code"),
    [
        ("2027-01-29", "OK", 0),
        ("2027-01-30", "REVIEW", 0),
        ("2027-04-30", "OVERDUE", 1),
        ("2027-05-01", "OVERDUE", 1),
    ],
)
def test_support_window_boundaries(deployment, capsys, day, level, exit_code):
    assert check(deployment, date.fromisoformat(day)) == exit_code
    output = capsys.readouterr().out
    assert f"{level} 2027-04-30" in output
    assert "node 22" in output and "postgres 16" in output and "python 3.13" in output


@pytest.mark.parametrize(
    ("path", "change"),
    [
        ("deploy/Dockerfile.web", "FROM node:latest"),
        ("api/Dockerfile", "FROM node:26\nFROM python:3.99-slim"),
        ("web/Dockerfile", "FROM ${IMAGE}"),
        ("deploy/docker-compose.coolify.yml", 'services: {db: {image: "postgres:99"}}'),
    ],
)
def test_one_unreviewed_pin_fails_even_if_other_stacks_are_current(
    deployment, capsys, path, change
):
    (deployment / path).write_text(change)
    assert check(deployment, date(2026, 12, 13)) == 1
    output = capsys.readouterr().out
    assert "UNKNOWN" in output and path in output


def test_exception_review_and_expiry(deployment, capsys):
    exceptions = deployment / calendar["EXCEPTIONS"]
    exceptions.write_text(
        "vulnerabilities:\n"
        "  - {id: A, expired_at: 2027-01-31}\n"
        '  - {id: B, expired_at: "2027-01-31"}\n'
    )
    assert check(deployment, date(2026, 12, 13)) == 0
    output = capsys.readouterr().out
    assert "REVIEW 2027-01-31" in output and "2 image exceptions" in output
    assert check(deployment, date(2027, 1, 31)) == 1
    assert "OVERDUE 2027-01-31" in capsys.readouterr().out
    exceptions.write_text("vulnerabilities: [{id: C}]")
    assert check(deployment, date(2026, 12, 13)) == 1
    assert "C needs a valid expired_at" in capsys.readouterr().out
