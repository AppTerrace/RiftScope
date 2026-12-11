"""The scan for credentials in the tracked files (tools/secret_scan.py): that
it finds one, that it never prints one, that its list allows a count and not
a file, and that this repository passes it."""

import importlib.util
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("secret_scan", ROOT / "tools" / "secret_scan.py")
secret_scan = importlib.util.module_from_spec(_spec)
sys.modules["secret_scan"] = secret_scan
_spec.loader.exec_module(secret_scan)

# Shaped like the real thing, made here, and opening nothing.
AWS = "AKIA" + "Q7RZ2LMNP4XWVTKD"
SETTING = "RS_DATA_KEY=" + "9f3c1a7e5b2d8046" * 2


@pytest.fixture
def repo(tmp_path):
    """A git repository of a few files, as the scan reads one."""

    def _git(*args: str) -> None:
        subprocess.run(  # noqa: S603
            ["git", "-C", str(tmp_path), *args],  # noqa: S607
            check=True,
            capture_output=True,
        )

    _git("init", "-q")

    def _write(name: str, content: str) -> None:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(content)
        _git("add", name)

    return tmp_path, _write


def test_this_repository_holds_no_credential_beyond_the_listed_samples() -> None:
    assert secret_scan.scan() == []


def test_a_credential_in_a_tracked_file_is_found_and_never_printed(repo) -> None:
    root, write = repo
    write("src/settings.py", f'AWS_KEY = "{AWS}"\n')
    write(".env", f"# production\n{SETTING}\n")
    pem = (
        Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )
    write("deploy/key.pem", pem)
    write("notes.txt", "nothing here\n")
    (root / "untracked.txt").write_text(f"{AWS}\n")  # not the repository's

    found = secret_scan.scan(root, Counter())
    assert len(found) == 3
    said = "\n".join(found)
    assert "src/settings.py:1: aws_access_key" in said
    assert f".env:2: {secret_scan.SETTING}" in said
    assert "deploy/key.pem:1: private_key" in said
    assert AWS not in said and SETTING.split("=")[1] not in said
    assert pem.splitlines()[1] not in said


def test_what_is_not_a_credential_is_not_reported(repo) -> None:
    root, write = repo
    write(
        ".env.example",
        "RS_SECRET_KEY=change-me-openssl-rand-hex-32\n"
        "RS_DB_PASSWORD=\n"
        "RS_DATA_KEY=${RS_DATA_KEY:?set RS_DATA_KEY in .env}\n"
        "RS_MOBSF_API_KEY=ci-mobsf-$(openssl rand -hex 16)\n"
        "RS_VENDOR_PUBLIC_KEY=./deploy/keys/vendor-public.pem\n"
        "RS_OAST_KEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n",
    )
    write("compose.yaml", "RS_CALLBACK_DB_PASSWORD: ${RS_CALLBACK_DB_PASSWORD:-}@db:5432/x\n")
    assert secret_scan.scan(root, Counter()) == []


def test_the_list_allows_a_count_in_a_file_not_the_file(repo) -> None:
    root, write = repo
    write("tests/samples.py", f'ONE = "{AWS}"\n')
    allow = Counter({("tests/samples.py", "aws_access_key"): 1})
    assert secret_scan.scan(root, allow) == []
    # A second one in the listed file, and another kind in it, are found.
    write("tests/samples.py", f'ONE = "{AWS}"\nTWO = "AKIA{"M4NB7VC2XZ9LKJHG"}"\n{SETTING}\n')
    found = "\n".join(secret_scan.scan(root, allow))
    assert "2 of kind aws_access_key, and the list allows 1" in found
    assert f"tests/samples.py:3: {secret_scan.SETTING}" in found
    # Room on the list that nothing uses is taken back.
    write("tests/samples.py", "ONE = None\n")
    assert "lower the count" in "\n".join(secret_scan.scan(root, allow))


def test_the_list_is_read_strictly(tmp_path) -> None:
    listed = tmp_path / "allow.txt"
    listed.write_text("# why\na/b.py  aws_access_key  2   # samples\n\n")
    assert secret_scan.allowed(listed) == Counter({("a/b.py", "aws_access_key"): 2})
    listed.write_text("a/b.py aws_access_key\n")
    with pytest.raises(SystemExit):
        secret_scan.allowed(listed)


def test_the_command_ends_by_what_it_found(capsys) -> None:
    assert secret_scan.main([]) == 0
    assert "nothing beyond" in capsys.readouterr().out
    assert secret_scan.main(["--everything"]) == 2


def test_the_gate_and_the_ci_job_run_the_scan() -> None:
    command = "uv run python ../tools/secret_scan.py"
    assert command in (ROOT / "tools" / "gate.sh").read_text()
    assert command in (ROOT / ".github" / "workflows" / "ci.yml").read_text()
