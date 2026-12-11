"""TLS inside the shipped stack (deploy/docker-compose.tls.yml): the web
server's listener and its Strict-Transport-Security header, run here with a
local nginx on this machine's loopback address, and the application's
connection to the database over TLS, against the test database.

The database's and the web server's own images are run by
tools/tls-smoke.py, where there is a container runtime."""

import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
import yaml
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError

from app.config import get_settings
from app.main import HSTS

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
needs_nginx = pytest.mark.skipif(shutil.which("nginx") is None, reason="no nginx on this machine")
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="no openssl here")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def certs(tmp_path_factory) -> Path:
    """An authority, the database's certificate and one for the web server,
    as deploy/make-certs.sh makes them."""
    if shutil.which("openssl") is None:
        pytest.skip("no openssl here")
    where = tmp_path_factory.mktemp("tls")
    for args in (["internal", str(where)], ["web", "localhost", str(where)]):
        subprocess.run(  # noqa: S603
            ["sh", str(DEPLOY / "make-certs.sh"), *args],  # noqa: S607
            check=True,
            capture_output=True,
        )
    return where


class _Api(BaseHTTPRequestHandler):
    """What stands in for the API behind the web server: it answers, and
    sends a Strict-Transport-Security of its own, as the API does."""

    def do_GET(self) -> None:
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Strict-Transport-Security", "max-age=1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def web(tmp_path, certs):
    """The shipped web server configuration, started by a local nginx as the
    image's entrypoint would start it. Call with ``tls=False`` for the stack
    as it ships, behind a proxy."""
    started: list[subprocess.Popen] = []
    stub = ThreadingHTTPServer(("127.0.0.1", 0), _Api)
    threading.Thread(target=stub.serve_forever, daemon=True).start()

    def _start(tls: bool = True, env: dict[str, str] | None = None):
        http, https = _free_port(), _free_port()
        prefix = tmp_path / f"nginx-{http}"
        (prefix / "html" / "assets").mkdir(parents=True)
        (prefix / "html" / "index.html").write_text("<!doctype html><title>RiftScope</title>")
        (prefix / "work").mkdir()
        site = (DEPLOY / "nginx.conf").read_text()
        for shipped, here in (
            ("/etc/nginx/riftscope/", f"{prefix}/riftscope/"),
            ("http://api:8000", f"http://127.0.0.1:{stub.server_port}"),
            ("/usr/share/nginx/html", f"{prefix}/html"),
        ):
            assert shipped in site
            site = site.replace(shipped, here)
        (prefix / "site.conf").write_text(site)
        (prefix / "nginx.conf").write_text(
            f"daemon off;\nuser root;\npid {prefix}/nginx.pid;\nworker_processes 1;\n"
            f"error_log {prefix}/error.log;\nevents {{ worker_connections 64; }}\n"
            f"http {{\n  access_log off;\n"
            + "".join(
                f"  {kind}_temp_path {prefix}/work/{kind};\n"
                for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
            )
            + f"  include {prefix}/site.conf;\n}}\n"
        )
        listen = subprocess.run(  # noqa: S603
            ["sh", str(DEPLOY / "web-listen.sh")],  # noqa: S607
            env={
                "PATH": os.environ["PATH"],
                "RS_NGINX_DIR": f"{prefix}/riftscope",
                "RS_TLS_DIR": str(certs if tls else prefix / "no-certificate"),
                "RS_HTTP_LISTEN": str(http),
                "RS_HTTPS_LISTEN": str(https),
                **(env or {}),
            },
            capture_output=True,
            text=True,
        )
        assert listen.returncode == 0, listen.stderr
        proc = subprocess.Popen(  # noqa: S603
            ["nginx", "-c", f"{prefix}/nginx.conf", "-p", str(prefix)],  # noqa: S607
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        started.append(proc)
        deadline = time.time() + 10
        while time.time() < deadline:
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", http)) == 0:
                    break
            if proc.poll() is not None:
                raise AssertionError(proc.stdout.read() if proc.stdout else "nginx stopped")
            time.sleep(0.05)
        return http, https, listen.stdout

    yield _start
    for proc in started:
        proc.terminate()
        proc.wait(timeout=10)
    stub.shutdown()


@needs_nginx
def test_with_a_certificate_the_web_server_ends_tls_and_says_so_on_every_answer(web, certs) -> None:
    http, https, said = web()
    assert f"TLS on port {https}" in said
    trusted = ssl.create_default_context(cafile=str(certs / "internal" / "ca.crt"))
    with httpx.Client(verify=trusted, base_url=f"https://localhost:{https}") as client:
        for path, status in (
            ("/", 200),  # the shell
            ("/a/deep/link", 200),  # the shell again
            ("/assets/gone.js", 404),
            ("/api/anything", 200),  # the API behind it
        ):
            answer = client.get(path)
            assert answer.status_code == status, path
            # One header, the web server's: the API's own is not passed on.
            assert answer.headers.get_list("strict-transport-security") == [HSTS], path
            assert answer.headers["x-content-type-options"] == "nosniff"
    # A year at least, and the names under this one.
    assert "max-age=31536000" in HSTS and "includeSubDomains" in HSTS

    # Port 80 has one answer: go to TLS.
    plain = httpx.get(f"http://localhost:{http}/findings?severity=high", follow_redirects=False)
    assert plain.status_code == 308
    assert plain.headers["location"] == "https://localhost/findings?severity=high"
    assert b"RiftScope" not in plain.content


@needs_nginx
def test_tls_1_2_and_1_3_are_spoken_and_nothing_older(web, certs) -> None:
    _http, https, _said = web()
    ca = str(certs / "internal" / "ca.crt")
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        context = ssl.create_default_context(cafile=ca)
        context.minimum_version = context.maximum_version = version
        with (
            socket.create_connection(("127.0.0.1", https)) as raw,
            context.wrap_socket(raw, server_hostname="localhost") as tls,
        ):
            assert tls.version() == version.name.replace("TLSv1_", "TLSv1.")
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.load_verify_locations(ca)
    old.set_ciphers("ALL:@SECLEVEL=0")
    old.minimum_version = ssl.TLSVersion.TLSv1  # noqa: S502  (to see it refused)
    old.maximum_version = ssl.TLSVersion.TLSv1_1  # noqa: S502
    with (
        pytest.raises((ssl.SSLError, OSError)),
        socket.create_connection(("127.0.0.1", https)) as raw,
        old.wrap_socket(raw, server_hostname="localhost"),
    ):
        pass
    # A client that does not know the installation's authority does not get in.
    with pytest.raises(httpx.ConnectError):
        httpx.get(f"https://localhost:{https}/")


@needs_nginx
def test_without_a_certificate_it_is_the_stack_as_it_ships(web) -> None:
    http, https, said = web(tls=False)
    assert "plain HTTP" in said and "proxy in front" in said
    answer = httpx.get(f"http://localhost:{http}/")
    assert answer.status_code == 200 and "strict-transport-security" not in answer.headers
    api = httpx.get(f"http://localhost:{http}/api/anything")
    assert api.status_code == 200 and "strict-transport-security" not in api.headers
    with socket.socket() as s:
        assert s.connect_ex(("127.0.0.1", https)) != 0  # nothing listens for TLS
    # Behind a proxy that ended TLS and says so, the header goes out.
    for path in ("/", "/api/anything"):
        behind = httpx.get(f"http://localhost:{http}{path}", headers={"X-Forwarded-Proto": "https"})
        assert behind.headers.get_list("strict-transport-security") == [HSTS], path


def test_tls_required_and_no_certificate_is_an_error_not_plain_http(tmp_path) -> None:
    done = subprocess.run(  # noqa: S603
        ["sh", str(DEPLOY / "web-listen.sh")],  # noqa: S607
        env={
            "PATH": os.environ["PATH"],
            "RS_NGINX_DIR": str(tmp_path / "conf"),
            "RS_TLS_DIR": str(tmp_path / "none"),
            "RS_TLS": "required",
        },
        capture_output=True,
        text=True,
    )
    assert done.returncode == 1 and "no certificate" in done.stderr
    assert not (tmp_path / "conf" / "listen.conf").exists()


def test_the_two_copies_of_the_web_servers_files_say_the_same() -> None:
    """compose.yaml builds the web image from web/, the offline and Coolify
    stacks from deploy/: each has its copy, which names the other."""
    for name in ("nginx.conf", "web-listen.sh"):
        ours = (DEPLOY / name).read_text().splitlines()
        theirs = (ROOT / "web" / name).read_text().splitlines()
        differ = [(a, b) for a, b in zip(ours, theirs, strict=True) if a != b]
        assert len(differ) == 1 and "change both" in differ[0][0], name
    for dockerfile in (DEPLOY / "Dockerfile.web", ROOT / "web" / "Dockerfile"):
        assert "/docker-entrypoint.d/40-riftscope-listen.sh" in dockerfile.read_text()


def test_the_overlay_asks_for_tls_everywhere_it_says() -> None:
    overlay = yaml.safe_load((DEPLOY / "docker-compose.tls.yml").read_text())["services"]
    for service in ("api", "worker", "callback"):
        url = overlay[service]["environment"]["RS_DATABASE_URL"]
        assert "sslmode=verify-full" in url and "sslrootcert=/etc/riftscope/tls/ca.crt" in url
        assert any("ca.crt:/etc/riftscope/tls/ca.crt:ro" in v for v in overlay[service]["volumes"])
    command = overlay["db"]["command"]
    assert "ssl=on" in command and "ssl_min_protocol_version=TLSv1.2" in command
    assert "hba_file=/etc/riftscope/pg_hba.conf" in command
    assert overlay["web"]["environment"]["RS_TLS"] == "required"
    # Over the network the database takes TLS and nothing else.
    rules = [
        line.split()
        for line in (DEPLOY / "pg_hba.tls.conf").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert [r[0] for r in rules] == ["local", "hostssl"]
    assert rules[1][-1] == "scram-sha-256"
    # Every process that has a database address in compose.yaml has one here.
    base = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    with_database = {n for n, s in base.items() if "RS_DATABASE_URL" in s.get("environment", {})}
    assert with_database == {"api", "worker", "callback"}


@pytest.mark.skipif(shutil.which("docker") is None, reason="no docker command here")
def test_compose_accepts_the_stack_with_the_overlay(tmp_path) -> None:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "RS_DB_PASSWORD": "x" * 24,
        "RS_SECRET_KEY": "s" * 64,
        "RS_DATA_KEY": "d" * 64,
        "RS_WORKER_DB_PASSWORD": "w" * 24,
        "RS_MOBSF_API_KEY": "m" * 64,
    }
    done = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "docker",
            "compose",
            "-f",
            str(ROOT / "compose.yaml"),
            "-f",
            str(DEPLOY / "docker-compose.tls.yml"),
            "--profile",
            "callback",
            "config",
            "--format",
            "json",
        ],
        env=env,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if done.returncode != 0 and "compose" in done.stderr and "not a docker command" in done.stderr:
        pytest.skip("docker has no compose plugin here")
    assert done.returncode == 0, done.stderr
    import json

    merged = json.loads(done.stdout)["services"]
    assert "sslmode=verify-full" in merged["worker"]["environment"]["RS_DATABASE_URL"]
    assert {str(p["target"]) for p in merged["web"]["ports"]} == {"443", "80"}
    # (compose prints a literal $ doubled.)
    assert merged["db"]["entrypoint"][0] == "sh" and '@"' in merged["db"]["entrypoint"][2]


@needs_openssl
def test_the_application_reaches_the_database_over_tls_and_checks_who_answers(db, certs) -> None:
    """The address the overlay gives the application, against the test
    database: with sslmode in it the connection is TLS, and with
    verify-full a server whose certificate the named authority did not sign
    is refused."""
    if db.execute(text("SHOW ssl")).scalar() != "on":
        pytest.skip("the test database does not offer TLS")
    url = make_url(get_settings().database_url)
    over_tls = create_engine(url.update_query_dict({"sslmode": "require"}))
    try:
        with over_tls.connect() as conn:
            used, version = conn.execute(
                text("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            ).one()
        assert used is True and version in ("TLSv1.2", "TLSv1.3")
    finally:
        over_tls.dispose()
    # The test database's certificate was not signed by this authority.
    checked = create_engine(
        url.update_query_dict(
            {"sslmode": "verify-full", "sslrootcert": str(certs / "internal" / "ca.crt")}
        )
    )
    try:
        with pytest.raises(OperationalError, match="certificate verify failed"), checked.connect():
            pass
    finally:
        checked.dispose()


def test_the_api_sends_the_header_itself_where_its_address_is_https(client, monkeypatch) -> None:
    assert "strict-transport-security" not in client.get("/api/health").headers
    monkeypatch.setattr(get_settings(), "cookie_secure", True)
    assert client.get("/api/health").headers["strict-transport-security"] == HSTS
