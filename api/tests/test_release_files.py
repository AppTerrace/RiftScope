"""What a release says about itself (matrix rows E8, E10, PS.2, PS.3;
docs/adr/0023): CycloneDX 1.7 files made from the lock files and from the
images, one signed set of them with the images' digests, and the release
workflow's steps that make, sign and archive that set.

tools/sbom.py and the two scripts are run for real, with OpenSSL and
sha256sum as they are on this machine. ``docker`` is a stand-in that plays
the image scanner; what this does not exercise is Docker, the scanner and the
workflow itself (GitHub starts no job, matrix row CI-0). The keys are made
here, for the test."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
SIGN = ROOT / "deploy" / "sign-release.sh"
VERIFY = ROOT / "deploy" / "verify-release.sh"
SCAN = ROOT / "deploy" / "image-scan.sh"
SCHEMAS = Path(__file__).parent / "fixtures" / "cyclonedx-1.7"
_spec = importlib.util.spec_from_file_location("sbom", ROOT / "tools" / "sbom.py")
assert _spec and _spec.loader
sbom = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sbom)

# sha256 of the four files as CycloneDX publishes them, read on 12 December
# 2026 from https://raw.githubusercontent.com/CycloneDX/specification/master/schema/
# (the 1.7 schema and the three it refers to). Kept as published, under
# their license (Apache-2.0).
SCHEMA_DIGESTS = {
    "bom-1.7.schema.json": "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
    "cryptography-defs.schema.json": (
        "0f551d632ed351ffdadfec6f3f4c0583d80f5d21fe9e7abeea310578f0fd3eb5"
    ),
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
}

needs_openssl = pytest.mark.skipif(
    shutil.which("openssl") is None or shutil.which("sha256sum") is None,
    reason="needs openssl and sha256sum",
)

# What the image scanner writes for one image, cut down: a CycloneDX document
# of the version before 1.7, as a scanner may still write.
SCANNER_DOCUMENT = {
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "version": 1,
    "metadata": {"component": {"type": "container", "name": "riftscope/api:offline"}},
    "components": [
        {
            "type": "library",
            "bom-ref": "pkg:deb/debian/openssl@3.5.4-1",
            "name": "openssl",
            "version": "3.5.4-1",
            "purl": "pkg:deb/debian/openssl@3.5.4-1",
        }
    ],
}

# `docker run ... image --format cyclonedx --quiet <image>`, done here.
STAND_IN = r"""#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
with open(os.environ["STAND_IN_LOG"], "a") as log:
    log.write(" ".join(args) + "\n")
if args[:1] == ["run"] and "--format" in args and "cyclonedx" in args:
    if args[-1] == os.environ.get("STAND_IN_FAILS", ""):
        sys.exit(0)  # a scanner that printed nothing
    doc = json.loads(os.environ["STAND_IN_DOCUMENT"])
    doc["metadata"]["component"]["name"] = args[-1]
    print(json.dumps(doc))
    sys.exit(0)
sys.exit(f"stand-in: not understood: {args}")
"""


def _run(*command: str | Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 - this repository's own scripts, no input
        [str(c) for c in command],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env={**os.environ, **(env or {})},
    )


def _pair(tmp_path: Path, name: str) -> tuple[Path, Path]:
    key = Ed25519PrivateKey.generate()
    private = tmp_path / f"{name}-private.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public = tmp_path / f"{name}-public.pem"
    public.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return private, public


def _prepared(tmp_path: Path) -> Path:
    """A directory as the release job leaves it before signing."""
    out = tmp_path / "riftscope-9.9.9-release"
    out.mkdir()
    (out / "RELEASE").write_text(
        "riftscope 9.9.9\n"
        f"commit {'ab' * 20}\n"
        f"image ghcr.io/example/riftscope-api:9.9.9 sha256:{'1' * 64}\n"
        f"image ghcr.io/example/riftscope-web:9.9.9 sha256:{'2' * 64}\n",
        encoding="utf-8",
    )
    (out / "riftscope-api.cdx.json").write_text(json.dumps(sbom.api_document("9.9.9")))
    (out / "riftscope-web.cdx.json").write_text(json.dumps(sbom.web_document("9.9.9")))
    return out


@pytest.fixture
def signed(tmp_path: Path) -> tuple[Path, Path, Path]:
    private, public = _pair(tmp_path, "vendor")
    out = _prepared(tmp_path)
    r = _run(SIGN, "--require-signature", out, env={"RS_RELEASE_SIGNING_KEY": str(private)})
    assert r.returncode == 0, r.stdout + r.stderr
    return out, private, public


def _workflow_steps() -> list[dict[str, Any]]:
    doc = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    return doc["jobs"]["images"]["steps"]


def _index(steps: list[dict[str, Any]], needle: str) -> int:
    hits = [i for i, step in enumerate(steps) if needle in str(step.get("run", ""))]
    assert hits, f"release.yml has no step that runs: {needle}"
    return hits[0]


# ---------------------------------------------------------------- the CycloneDX files


def test_the_schema_files_are_the_ones_cyclonedx_publishes() -> None:
    assert sorted(SCHEMA_DIGESTS) == sorted(p.name for p in SCHEMAS.iterdir())
    assert set(SCHEMA_DIGESTS) == set(sbom.SCHEMA_FILES)
    for name, digest in SCHEMA_DIGESTS.items():
        assert hashlib.sha256((SCHEMAS / name).read_bytes()).hexdigest() == digest, name
    main = json.loads((SCHEMAS / "bom-1.7.schema.json").read_text(encoding="utf-8"))
    assert main["$id"] == sbom.SCHEMA_URL
    assert main["properties"]["specVersion"]["examples"] == ["1.7"] or "1.7" in json.dumps(
        main["properties"]["specVersion"]
    )


@pytest.mark.parametrize("what", ["api", "web"])
def test_a_list_made_from_a_lock_file_is_cyclonedx_1_7_by_the_schema(what: str) -> None:
    doc = sbom.api_document("9.9.9") if what == "api" else sbom.web_document("9.9.9")
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.7"
    assert sbom.structure_problems(doc) == []
    assert sbom.schema_problems(doc, SCHEMAS) == []
    assert doc["metadata"]["component"] == {
        "type": "application",
        "bom-ref": f"pkg:generic/riftscope-{what}@9.9.9",
        "name": f"riftscope-{what}",
        "version": "9.9.9",
    }
    components = doc["components"]
    assert len(components) > 40
    refs = [c["bom-ref"] for c in components]
    assert len(set(refs)) == len(refs)
    for component in components:
        assert component["purl"] == component["bom-ref"]
        assert component["purl"].startswith("pkg:pypi/" if what == "api" else "pkg:npm/")
        assert component["name"] and component["version"]
    # Nearly every package has the checksum of the archive it comes from.
    assert sum(1 for c in components if c.get("hashes")) >= len(components) - 5
    # Everything is reached from the product, and every edge ends at a listed component.
    known = set(refs) | {doc["metadata"]["component"]["bom-ref"]}
    by_ref = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert set(by_ref) == known
    reached, todo = set(), [doc["metadata"]["component"]["bom-ref"]]
    while todo:
        ref = todo.pop()
        if ref not in reached:
            reached.add(ref)
            assert set(by_ref[ref]) <= known
            todo += by_ref[ref]
    assert reached == known


def test_the_schema_is_really_applied() -> None:
    doc = sbom.api_document("9.9.9")
    doc["components"][0]["hashes"] = [{"alg": "SHA-999", "content": "zz"}]
    problems = sbom.schema_problems(doc, SCHEMAS)
    assert problems and "hashes" in problems[0]
    doc = sbom.api_document("9.9.9")
    doc["components"][0]["type"] = "a made-up type"
    assert sbom.schema_problems(doc, SCHEMAS)


def test_the_api_list_is_what_the_image_installs_and_the_audit_reads() -> None:
    """`uv export --no-dev` is the list the dependency audit is given
    (ci.yml) and what `uv sync --no-dev` installs in the image."""
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("needs uv")
    exported = subprocess.run(  # noqa: S603 - a fixed command, no input
        [uv, "export", "--no-dev", "--no-hashes", "--no-emit-project", "--frozen"],
        cwd=ROOT / "api",
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert exported.returncode == 0, exported.stderr
    wanted = {
        (sbom._pypi_name(m.group(1)), m.group(2))
        for m in re.finditer(r"^([A-Za-z0-9_.-]+)==([^\s;]+)", exported.stdout, re.M)
    }
    listed = {(sbom._pypi_name(c["name"]), c["version"]) for c in sbom.api_document()["components"]}
    assert listed == wanted
    # The development tools are not in the image, and not in the list.
    assert not {"pytest", "ruff", "mypy"} & {name for name, _ in listed}


def test_the_web_list_is_the_dependencies_and_not_the_build_tools() -> None:
    lock = yaml.safe_load((ROOT / "web" / "pnpm-lock.yaml").read_text(encoding="utf-8"))
    importer = lock["importers"]["."]
    doc = sbom.web_document()
    names = {f"{c['group']}/{c['name']}" if "group" in c else c["name"] for c in doc["components"]}
    assert set(importer["dependencies"]) <= names
    assert "react" in names
    for tool in ("vite", "eslint", "typescript", "vitest"):
        if tool in importer.get("devDependencies", {}):
            assert tool not in names
    scoped = next(c for c in doc["components"] if "group" in c)
    assert scoped["purl"].startswith("pkg:npm/%40")
    with_hash = next(c for c in doc["components"] if c.get("hashes"))
    assert with_hash["hashes"][0]["alg"] == "SHA-512"
    assert re.fullmatch(r"[0-9a-f]{128}", with_hash["hashes"][0]["content"])


def test_the_same_lock_file_gives_the_same_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1797000000")
    first = json.dumps(sbom.api_document("9.9.9"), indent=2)
    assert first == json.dumps(sbom.api_document("9.9.9"), indent=2)
    assert '"timestamp": "2026-12-1' in first
    assert sbom.api_document("9.9.8")["serialNumber"] != json.loads(first)["serialNumber"]


def test_check_takes_1_7_and_restamps_an_earlier_list_only_if_it_passes(tmp_path: Path) -> None:
    good = tmp_path / "good.cdx.json"
    good.write_text(json.dumps(sbom.web_document("9.9.9")))
    assert sbom.main(["check", "--schema", str(SCHEMAS), str(good)]) == 0

    earlier = tmp_path / "image.cdx.json"
    earlier.write_text(json.dumps(SCANNER_DOCUMENT))
    # Without --restamp an earlier version is not what a release carries.
    assert sbom.main(["check", "--schema", str(SCHEMAS), str(earlier)]) == 1
    assert json.loads(earlier.read_text())["specVersion"] == "1.6"
    assert sbom.main(["check", "--restamp", "--schema", str(SCHEMAS), str(earlier)]) == 0
    stamped = json.loads(earlier.read_text())
    assert stamped["specVersion"] == "1.7" and stamped["$schema"] == sbom.SCHEMA_URL
    assert stamped["components"] == SCANNER_DOCUMENT["components"]

    # An earlier list that is not valid as 1.7 is refused and left alone.
    broken = tmp_path / "broken.cdx.json"
    text = json.dumps({**SCANNER_DOCUMENT, "components": [{"type": "nonsense", "name": "x"}]})
    broken.write_text(text)
    assert sbom.main(["check", "--restamp", "--schema", str(SCHEMAS), str(broken)]) == 1
    assert broken.read_text() == text

    for name, content in (
        ("spdx.json", json.dumps({"spdxVersion": "SPDX-2.3"})),
        ("empty.json", json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1})),
        ("text.json", "not json"),
    ):
        path = tmp_path / name
        path.write_text(content)
        assert sbom.main(["check", "--schema", str(SCHEMAS), str(path)]) == 1, name


def test_the_scanner_writes_one_list_per_image_or_stops(tmp_path: Path) -> None:
    stand_in = tmp_path / "docker"
    stand_in.write_text(STAND_IN)
    stand_in.chmod(stand_in.stat().st_mode | stat.S_IXUSR)
    env = {
        "RS_DOCKER": str(stand_in),
        "STAND_IN_LOG": str(tmp_path / "docker.log"),
        "STAND_IN_DOCUMENT": json.dumps(SCANNER_DOCUMENT),
        "DOCKER_HOST": "unix:///var/run/docker.sock",
    }
    out = tmp_path / "files"
    r = _run(SCAN, "--sbom", out, "riftscope/api:offline", "riftscope/web:offline", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in out.iterdir()) == [
        "image-riftscope-api.cdx.json",
        "image-riftscope-web.cdx.json",
    ]
    api = json.loads((out / "image-riftscope-api.cdx.json").read_text())
    assert api["metadata"]["component"]["name"] == "riftscope/api:offline"
    log = (tmp_path / "docker.log").read_text()
    # The scanner is the one the vulnerability scan uses, named by digest,
    # and this mode looks nothing up.
    assert log.count("aquasec/trivy:") == 2 and "@sha256:" in log
    assert "--format cyclonedx" in log and "--severity" not in log

    again = tmp_path / "again"
    r = _run(
        SCAN,
        "--sbom",
        again,
        "riftscope/api:offline",
        env={**env, "STAND_IN_FAILS": "riftscope/api:offline"},
    )
    assert r.returncode == 1 and "no CycloneDX document" in r.stderr
    assert list(again.iterdir()) == []
    assert _run(SCAN, "--sbom", env=env).returncode == 2


# ---------------------------------------------------------------- the signed set


@needs_openssl
def test_a_signed_set_verifies_and_says_which_images_it_is(signed) -> None:
    out, _private, public = signed
    sums = (out / "SHA256SUMS").read_text().splitlines()
    assert [line.split("  ")[1] for line in sums] == [
        "RELEASE",
        "riftscope-api.cdx.json",
        "riftscope-web.cdx.json",
    ]
    assert len((out / "SHA256SUMS.sig").read_bytes()) == 64
    r = _run(VERIFY, out, public)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Release: RiftScope 9.9.9" in r.stdout
    assert f"Image: ghcr.io/example/riftscope-api@sha256:{'1' * 64}" in r.stdout
    assert f"Image: ghcr.io/example/riftscope-web@sha256:{'2' * 64}" in r.stdout
    key_id = hashlib.sha256(
        _run("openssl", "pkey", "-pubin", "-in", public, "-outform", "PEM").stdout.encode()
    ).hexdigest()[:16]
    assert f"signed by the key {key_id}" in r.stdout


@needs_openssl
def test_a_changed_added_or_missing_file_is_not_verified(signed, tmp_path: Path) -> None:
    out, _private, public = signed

    def refused(change) -> str:
        copy = tmp_path / "copy"
        if copy.exists():
            shutil.rmtree(copy)
        shutil.copytree(out, copy)
        change(copy)
        r = _run(VERIFY, copy, public)
        assert r.returncode == 1 and "NOT VERIFIED" in r.stderr, r.stdout + r.stderr
        assert "Verified" not in r.stdout
        return r.stderr

    def another_digest(copy: Path) -> None:
        release = copy / "RELEASE"
        release.write_text(release.read_text().replace("1" * 64, "3" * 64))

    assert "RELEASE" in refused(another_digest)
    assert "does not match" in refused(
        lambda c: (c / "riftscope-web.cdx.json").write_text("{}", encoding="utf-8")
    )
    assert "does not name" in refused(lambda c: (c / "extra.cdx.json").write_text("{}"))
    assert "does not name" in refused(lambda c: (c / ".hidden").write_text("x"))
    assert "missing" in refused(lambda c: (c / "riftscope-api.cdx.json").unlink())
    assert "no SHA256SUMS.sig" in refused(lambda c: (c / "SHA256SUMS.sig").unlink())

    def new_sums(copy: Path) -> None:
        # Whoever changes a file can write new checksums, and cannot sign them.
        another_digest(copy)
        lines = [
            f"{hashlib.sha256((copy / name).read_bytes()).hexdigest()}  {name}"
            for name in ("RELEASE", "riftscope-api.cdx.json", "riftscope-web.cdx.json")
        ]
        (copy / "SHA256SUMS").write_text("\n".join(lines) + "\n")

    assert "not signed by this key" in refused(new_sums)


@needs_openssl
def test_another_key_and_a_private_key_are_refused(signed, tmp_path: Path) -> None:
    out, private, _public = signed
    _other_private, other_public = _pair(tmp_path, "other")
    r = _run(VERIFY, out, other_public)
    assert r.returncode == 1 and "not signed by this key" in r.stderr
    r = _run(VERIFY, out, private)
    assert r.returncode == 1 and "private key" in r.stderr


@needs_openssl
def test_without_a_key_the_set_is_unsigned_and_can_be_signed_later(tmp_path: Path) -> None:
    private, public = _pair(tmp_path, "vendor")
    out = _prepared(tmp_path)
    env = {"RS_RELEASE_SIGNING_KEY": ""}
    r = _run(SIGN, "--require-signature", out, env=env)
    assert r.returncode == 3 and not (out / "SHA256SUMS").exists()
    r = _run(SIGN, out, env=env)
    assert r.returncode == 0 and "NOT SIGNED" in r.stdout
    assert (out / "SHA256SUMS").exists() and not (out / "SHA256SUMS.sig").exists()
    assert _run(VERIFY, out, public).returncode == 1

    # Where the key is kept: a changed set is not signed, a whole one is.
    api = out / "riftscope-api.cdx.json"
    kept = api.read_text()
    api.write_text(kept + " ")
    r = _run(SIGN, "--sign-only", out, env={"RS_RELEASE_SIGNING_KEY": str(private)})
    assert r.returncode == 1 and not (out / "SHA256SUMS.sig").exists()
    api.write_text(kept)
    r = _run(SIGN, "--sign-only", out, env={"RS_RELEASE_SIGNING_KEY": str(private)})
    assert r.returncode == 0, r.stderr
    assert _run(VERIFY, out, public).returncode == 0


@needs_openssl
@pytest.mark.parametrize(
    "release",
    [
        "riftscope 9.9.9\ncommit abc\nimage ghcr.io/x/api:9.9.9 sha256:" + "1" * 64 + "\n",
        "riftscope 9.9.9\ncommit " + "ab" * 20 + "\nimage ghcr.io/x/api:9.9.9 sha256:1234\n",
        "riftscope 9.9.9\ncommit " + "ab" * 20 + "\n",
        "commit " + "ab" * 20 + "\nimage ghcr.io/x/api:9.9.9 sha256:" + "1" * 64 + "\n",
        "riftscope 9.9.9\ncommit " + "ab" * 20 + "\nimage ghcr.io/x/api:9.9.9 null\n",
    ],
)
def test_a_release_file_that_does_not_name_the_release_is_not_signed(
    tmp_path: Path, release: str
) -> None:
    private, _public = _pair(tmp_path, "vendor")
    out = _prepared(tmp_path)
    (out / "RELEASE").write_text(release)
    r = _run(SIGN, "--require-signature", out, env={"RS_RELEASE_SIGNING_KEY": str(private)})
    assert r.returncode == 1 and "RELEASE" in r.stderr
    assert not (out / "SHA256SUMS").exists()


@needs_openssl
def test_a_set_without_a_list_or_with_a_folder_in_it_is_not_signed(tmp_path: Path) -> None:
    private, _public = _pair(tmp_path, "vendor")
    env = {"RS_RELEASE_SIGNING_KEY": str(private)}
    out = _prepared(tmp_path)
    for path in out.glob("*.cdx.json"):
        path.unlink()
    assert _run(SIGN, out, env=env).returncode == 1
    (out / "riftscope-api.cdx.json").write_text("{}")
    (out / "more").mkdir()
    r = _run(SIGN, out, env=env)
    assert r.returncode == 1 and "plain file" in r.stderr
    assert _run(SIGN, tmp_path / "nothing-here", env=env).returncode == 2


# ---------------------------------------------------------------- the release workflow


def test_the_lists_are_made_and_checked_before_anything_is_pushed() -> None:
    steps = _workflow_steps()
    runs = [str(step.get("run", "")) for step in steps]
    made = _index(steps, "tools/sbom.py api")
    run = runs[made]
    first_push = min(i for i, text in enumerate(runs) if "--push" in text)
    scan = _index(steps, "deploy/image-scan.sh riftscope/api:offline riftscope/web:offline")
    assert scan < made < first_push
    assert '../tools/sbom.py web --version "$VERSION"' in run
    assert 'deploy/image-scan.sh --sbom "$files" riftscope/api:offline riftscope/web:offline' in run
    # Every file, against the schema; the order is make, then check.
    check = "../tools/sbom.py check --restamp --schema tests/fixtures/cyclonedx-1.7"
    assert check in run and '"../$files"/*.cdx.json' in run
    assert run.index("--sbom") < run.index(check)
    assert (ROOT / "api" / "tests" / "fixtures" / "cyclonedx-1.7").is_dir()


def test_the_set_names_each_image_by_the_digest_it_was_pushed_under() -> None:
    steps = _workflow_steps()
    runs = [str(step.get("run", "")) for step in steps]
    pushes = [text for text in runs if "--push" in text]
    assert len(pushes) == 2
    for what, text in zip(("api", "web"), pushes, strict=True):
        assert f'--metadata-file "$RUNNER_TEMP/pushed-{what}.json"' in text
        assert "--sbom=true --provenance=mode=max" in text
    sign = _index(steps, "deploy/sign-release.sh")
    run = runs[sign]
    assert sign > max(i for i, text in enumerate(runs) if "--push" in text)
    for what in ("api", "web"):
        assert (
            f'echo "image $IMAGE/riftscope-{what}:$VERSION '
            f'$(jq -er \'."containerimage.digest"\' "$RUNNER_TEMP/pushed-{what}.json")"' in run
        )
    assert 'echo "commit $GITHUB_SHA"' in run and 'echo "riftscope $VERSION"' in run
    # With the key: a set that cannot come out unsigned. Without: its name
    # says so and the release stays a draft.
    assert steps[sign]["env"] == {"SIGNING_KEY": "${{ secrets.RS_RELEASE_SIGNING_KEY }}"}
    assert 'deploy/sign-release.sh --require-signature "$RELEASE_FILES"' in run
    assert "RELEASE_SET=$RELEASE_FILES-UNSIGNED" in run and "RELEASE_DRAFT=--draft" in run
    assert "umask 077" in run and 'rm -f "$key"' in run


def test_the_release_is_archived_with_its_tag_and_only_that_job_may_write() -> None:
    doc = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    assert doc["permissions"] == {"contents": "read"}
    assert doc["jobs"]["images"]["permissions"] == {"contents": "write", "packages": "write"}
    steps = doc["jobs"]["images"]["steps"]
    archive = _index(steps, "gh release create")
    run = str(steps[archive]["run"])
    assert archive == len(steps) - 1, "nothing is archived before the set exists"
    assert 'gh release create "v$VERSION" --verify-tag $RELEASE_DRAFT' in run
    assert '"$RELEASE_FILES"/*' in run
    assert steps[archive]["env"] == {"GH_TOKEN": "${{ github.token }}"}
    uploads = [s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert [u["with"]["name"] for u in uploads] == [
        "${{ env.IMAGE_SET }}",
        "${{ env.RELEASE_SET }}",
    ]
    for upload in uploads:
        assert upload["with"]["if-no-files-found"] == "error"
    for step in steps:
        assert "continue-on-error" not in step


def test_the_scripts_are_executable_and_parse() -> None:
    sh = shutil.which("sh")
    assert sh
    for script in (SIGN, VERIFY, SCAN):
        assert os.access(script, os.X_OK), script
        assert _run(sh, "-n", script).returncode == 0
    assert _run(SIGN).returncode == 2 and _run(VERIFY).returncode == 2
