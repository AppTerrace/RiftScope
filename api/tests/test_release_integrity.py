"""What a release is built from, and what it must pass before it is published
(docs/adr/0020-release-integrity.md).

A tag says which release an image is; a digest says which bytes. These tests
read the Dockerfiles, the compose files and the workflows, and fail when one
of them names an image by tag alone, when the two API images stop taking
Debian's packages from the same dated snapshot, or when the release job could
publish an image that was not checked for its key and scanned. They build
nothing: `tools/gate.sh ... --images` does, where there is Docker.
"""

from __future__ import annotations

import datetime as dt
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DIGEST = re.compile(r"^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")

DOCKERFILES = (
    "api/Dockerfile",
    "web/Dockerfile",
    "deploy/Dockerfile.api",
    "deploy/Dockerfile.web",
    "tools/benchmark/standin/Dockerfile",
)
COMPOSE_FILES = (
    "compose.yaml",
    "docker-compose.override.yml",
    "deploy/docker-compose.coolify.yml",
    "deploy/docker-compose.offline.yml",
    "deploy/docker-compose.tls.yml",
)
# Named by tag on purpose. The offline stack runs images that were loaded from
# a file: the two it builds, and the database, which deploy/save-images.sh
# pulls by digest and saves under this tag. A loaded image has no registry
# digest to be asked for.
BY_TAG = {
    "deploy/docker-compose.offline.yml": {
        "postgres:16",
        "riftscope/api:offline",
        "riftscope/web:offline",
    }
}


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def _dockerfile_images(path: str) -> list[str]:
    """Every image a Dockerfile pulls: what it starts from and what it copies
    from. A name given to an earlier stage is not an image, and `${NAME}`
    stands for the default of the ARG it names."""
    args: dict[str, str] = {}
    stages: set[str] = set()
    images: list[str] = []
    for line in _read(path).splitlines():
        words = line.split()
        if not words:
            continue
        if words[0] == "ARG" and "=" in words[1]:
            name, value = words[1].split("=", 1)
            args[name] = value
        elif words[0] == "FROM":
            images.append(words[1])
            if len(words) >= 4 and words[2].upper() == "AS":
                stages.add(words[3])
        elif words[0] == "COPY":
            images += [w.removeprefix("--from=") for w in words[1:] if w.startswith("--from=")]
    resolved = [re.sub(r"\$\{(\w+)\}", lambda m: args[m.group(1)], image) for image in images]
    return [image for image in resolved if image not in stages]


def _compose_images(path: str) -> list[str]:
    """Every `image:` of a compose file, commented-out services included: a
    line someone will uncomment is a line someone will run. `${NAME:-value}`
    stands for its value."""
    images = []
    for line in _read(path).splitlines():
        found = re.match(r"\s*(?:#\s*)?image:\s*(\S+)\s*$", line)
        if found:
            images.append(re.sub(r"^\$\{\w+:-(.+)\}$", r"\1", found.group(1)))
    return images


def test_the_lists_above_name_every_dockerfile_and_compose_file() -> None:
    git = shutil.which("git")
    if not git:
        pytest.skip("no git here")
    tracked = subprocess.run(  # noqa: S603 - git, on this repository
        [git, "ls-files"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    if tracked.returncode != 0:
        pytest.skip("not a git checkout")
    names = tracked.stdout.splitlines()
    dockerfiles = {n for n in names if Path(n).name.startswith("Dockerfile")}
    compose = {n for n in names if re.search(r"(^|/)(docker-)?compose[^/]*\.ya?ml$", n)}
    assert dockerfiles == set(DOCKERFILES)
    assert compose == set(COMPOSE_FILES)


@pytest.mark.parametrize("path", DOCKERFILES)
def test_every_image_a_dockerfile_pulls_is_named_by_tag_and_digest(path: str) -> None:
    images = _dockerfile_images(path)
    assert images, f"{path} pulls no image?"
    for image in images:
        assert DIGEST.match(image), f"{path}: {image} is not named by tag and digest"


@pytest.mark.parametrize("path", COMPOSE_FILES)
def test_every_image_a_compose_file_runs_is_named_by_tag_and_digest(path: str) -> None:
    by_tag = BY_TAG.get(path, set())
    seen = set()
    for image in _compose_images(path):
        if image in by_tag:
            seen.add(image)
            continue
        assert DIGEST.match(image), f"{path}: {image} is not named by tag and digest"
    assert seen == by_tag, f"{path}: the exceptions listed for it are out of date"


def test_the_saved_database_image_is_the_one_the_connected_stack_runs() -> None:
    """The offline stack names postgres:16 by tag; what stands behind the tag
    is the digest deploy/save-images.sh pulls, and it is the same image the
    Coolify stack names."""
    saved = re.search(r"DB_IMAGE=\$\{RS_DB_IMAGE:-(\S+)\}", _read("deploy/save-images.sh"))
    assert saved and DIGEST.match(saved.group(1))
    assert saved.group(1).startswith("postgres:16@")
    assert saved.group(1) in _compose_images("deploy/docker-compose.coolify.yml")


def _arg(dockerfile: str, name: str) -> str:
    found = re.search(rf"^ARG {name}=(\S+)$", _read(dockerfile), re.MULTILINE)
    assert found, f"{dockerfile} has no ARG {name}"
    return found.group(1)


def test_both_api_images_take_debian_from_one_dated_snapshot() -> None:
    for path in ("api/Dockerfile", "deploy/Dockerfile.api"):
        text = _read(path)
        assert re.fullmatch(r"\d{8}T\d{6}Z", _arg(path, "DEBIAN_SNAPSHOT"))
        assert "snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}" in text
        assert "snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}" in text
        # The build stops if the archive of the day is still named.
        assert 'if grep -q "deb.debian.org" "$sources"; then exit 1; fi' in text
        # Chromium at one named version, and never the archive's newest.
        assert '"chromium=${CHROMIUM_VERSION}"' in text
        assert not re.search(r"\bchromium\s+fonts-liberation", text)
        # What the base image came with is brought to the snapshot's level.
        assert "apt-get update && apt-get -y upgrade" in text
        # The snapshot is set before the first package is installed.
        assert text.index("ARG DEBIAN_SNAPSHOT=") < text.index("apt-get update")
    for name in ("DEBIAN_SNAPSHOT", "CHROMIUM_VERSION"):
        assert _arg("api/Dockerfile", name) == _arg("deploy/Dockerfile.api", name), name


def test_npm_and_pip_stay_out_of_the_api_images() -> None:
    """Neither is used when the image runs, and each carries libraries inside
    itself that the scan would have to answer for."""
    for path in ("api/Dockerfile", "deploy/Dockerfile.api"):
        text = _read(path)
        # npm works in a stage of its own; only what it installed is copied.
        assert re.search(r"^FROM \S+ AS playwright$", text, re.MULTILINE), path
        assert "COPY --from=playwright /app/node_modules ./node_modules" in text
        final = text[text.rindex("\nFROM ") :]
        assert "npm" not in "\n".join(
            line for line in final.splitlines() if not line.lstrip().startswith("#")
        ), path
        assert "/usr/local/lib/node_modules" not in text
        assert "python -m pip uninstall -y" in final


def test_both_api_images_carry_the_same_engines_and_the_same_driver() -> None:
    for name in (
        "NUCLEI_VERSION",
        "NUCLEI_SHA256",
        "JADX_VERSION",
        "JADX_SHA256",
        "APKTOOL_VERSION",
        "APKTOOL_SHA256",
        "ZAP_VERSION",
        "ZAP_SHA256",
    ):
        assert _arg("api/Dockerfile", name) == _arg("deploy/Dockerfile.api", name), name
    # Playwright's driver: one version in both images, and the one CI tests with.
    versions = set()
    for path in (
        "api/Dockerfile",
        "deploy/Dockerfile.api",
        ".github/workflows/ci.yml",
        ".github/workflows/benchmark.yml",
    ):
        found = set(re.findall(r"playwright@(\d+\.\d+\.\d+)", _read(path)))
        assert len(found) == 1, f"{path} names {sorted(found) or 'no'} Playwright version"
        versions |= found
    assert len(versions) == 1, versions


def test_the_web_images_take_alpines_fixes_at_build() -> None:
    for path in ("web/Dockerfile", "deploy/Dockerfile.web"):
        text = _read(path)
        final = text[text.rindex("\nFROM ") :]
        assert final.splitlines()[1].startswith("FROM nginx:"), path
        assert "RUN apk upgrade --no-cache" in final, path


def test_no_image_is_given_the_signing_tools_or_the_development_key() -> None:
    root = _read(".dockerignore").splitlines()
    # The context of deploy/Dockerfile.api is the repository root.
    for line in ("api/tools", "deploy/dev-keys", "api/tests", "**/.env", "deploy/offline.env"):
        assert line in root, f".dockerignore does not keep {line} out"
    # The context of api/Dockerfile is api/.
    assert "tools" in _read("api/.dockerignore").splitlines()
    # Nothing un-ignores what was ignored.
    assert not [line for line in root if line.startswith("!")]
    # And neither Dockerfile reaches for them by name.
    for path in ("api/Dockerfile", "deploy/Dockerfile.api"):
        copies = [line for line in _read(path).splitlines() if line.startswith(("COPY", "ADD"))]
        assert not [line for line in copies if "tools" in line or "dev-keys" in line]


def _release_steps() -> list[dict[str, Any]]:
    jobs = yaml.safe_load(_read(".github/workflows/release.yml"))["jobs"]
    return list(jobs["images"]["steps"])


def _index(steps: list[dict[str, Any]], needle: str) -> int:
    hits = [i for i, step in enumerate(steps) if needle in str(step.get("run", ""))]
    assert hits, f"release.yml has no step that runs: {needle}"
    return hits[0]


def test_a_release_is_built_closed_and_checked_before_anything_is_pushed() -> None:
    steps = _release_steps()
    runs = [str(step.get("run", "")) for step in steps]

    # The key comes from a variable, and an empty one stops the job.
    key = _index(steps, "api/vendor-keys/vendor.pem")
    assert steps[key]["env"] == {"VENDOR_PUBLIC_KEYS": "${{ vars.RS_VENDOR_PUBLIC_KEYS }}"}
    assert 'if [ -z "$VENDOR_PUBLIC_KEYS" ]' in runs[key] and "exit 1" in runs[key]

    # Every build of the API image is a closed one, with every engine.
    api_builds = [
        command
        for run in runs
        for command in re.split(r"\n(?=\s*docker buildx build)", run)
        if "-f deploy/Dockerfile.api" in command
    ]
    assert len(api_builds) == 2  # one to look at, one to publish
    for command in api_builds:
        assert "--build-arg RS_RELEASE=1" in command
        assert "--build-arg RS_REQUIRE_ENGINES=1" in command

    first_push = min(i for i, run in enumerate(runs) if "--push" in run)
    check = _index(steps, "-m app.offline.trust release-check")
    scan = _index(steps, "deploy/image-scan.sh riftscope/api:offline riftscope/web:offline")
    assert key < check < first_push
    assert scan < first_push
    # Neither check may fail quietly.
    for step in steps:
        assert "continue-on-error" not in step
    assert "|| true" not in "\n".join(runs)


def test_a_release_saves_the_image_file_and_says_when_it_is_unsigned() -> None:
    steps = _release_steps()
    save = _index(steps, "deploy/save-images.sh")
    run = str(steps[save]["run"])
    assert steps[save]["env"] == {"SIGNING_KEY": "${{ secrets.RS_RELEASE_SIGNING_KEY }}"}
    # With the key: a set that cannot come out unsigned. Without: its name says so.
    assert 'deploy/save-images.sh --require-signature "$set"' in run
    assert "IMAGE_SET=$set-UNSIGNED" in run
    # The key is written where only this step reads it, and removed.
    assert "umask 077" in run and 'rm -f "$key"' in run
    upload = [s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert upload and upload[0]["with"]["if-no-files-found"] == "error"
    assert steps.index(upload[0]) > save


def test_the_dockerfile_checks_a_release_where_the_code_is_complete() -> None:
    text = _read("deploy/Dockerfile.api")
    assert "ARG RS_RELEASE=0" in text
    check = text.index("-m app.offline.trust release-check")
    # After the code is copied in, so that what is checked is what ships.
    assert text.index("COPY api/ ./") < check


def test_the_scanner_is_named_by_digest_and_fails_on_what_can_be_fixed() -> None:
    text = _read("deploy/image-scan.sh")
    image = re.search(r"TRIVY_IMAGE=\$\{RS_TRIVY_IMAGE:-(\S+)\}", text)
    assert image and DIGEST.match(image.group(1))
    assert "--severity HIGH,CRITICAL --ignore-unfixed" in text
    assert "--ignorefile /exceptions.yaml --exit-code 1" in text


def test_every_exception_to_the_image_scan_has_a_reason_and_an_end() -> None:
    listed = yaml.safe_load(_read("deploy/image-scan-exceptions.yaml"))
    assert set(listed) == {"vulnerabilities"}
    today = dt.datetime.now(dt.UTC).date()
    for entry in listed["vulnerabilities"]:
        assert re.match(r"^(CVE|GHSA)-", entry["id"]), entry
        assert len(entry["statement"].split()) >= 8, f"{entry['id']}: say why, in a sentence"
        # Only where it was looked at: the same vulnerability in another file
        # of the image is a new finding.
        assert entry["paths"], f"{entry['id']}: name the file it is excused in"
        ends = entry["expired_at"]
        assert isinstance(ends, dt.date), f"{entry['id']}: expired_at is a date"
        # An entry that has ended is removed, or decided anew: it is not left
        # to read as if it still excused something.
        assert today <= ends <= today + dt.timedelta(days=90), entry["id"]


def test_dependabot_is_shown_every_dockerfile_and_compose_file() -> None:
    config = yaml.safe_load(_read(".github/dependabot.yml"))
    by_ecosystem = {u["package-ecosystem"]: u for u in config["updates"]}
    docker = set(by_ecosystem["docker"]["directories"])
    for path in DOCKERFILES:
        if path.startswith("tools/"):
            continue  # the benchmark's stand-in target is not shipped
        assert "/" + str(Path(path).parent) in docker, path
    compose = set(by_ecosystem["docker-compose"]["directories"])
    assert compose == {"/", "/deploy"}
