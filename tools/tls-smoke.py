#!/usr/bin/env python3
"""Run the two images deploy/docker-compose.tls.yml changes, as it starts
them, and check that TLS is what they speak.

    python3 tools/tls-smoke.py

Needs a container runtime (docker), openssl and psql on this machine. It
starts two containers on this machine's own network, on ports of their own,
and removes them when it ends. It reaches nothing but this machine and the
registry the two images come from.

What it checks:

- the database (the image and command of compose.yaml plus the overlay):
  a connection that checks its certificate against the installation's
  authority gets in, and is TLS 1.2 or later; a connection without TLS is
  refused; a connection that expects another authority, or another name,
  is refused;
- the web server (the base image of deploy/Dockerfile.web, with the
  configuration and the start-up script that image is built with): TLS on
  one port with Strict-Transport-Security on every answer, a redirect on the
  other; no certificate and RS_TLS=required: it does not start.

The API's image is not built here (it is large); the application's side of
the database connection is checked by api/tests/test_tls_stack.py.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
HSTS = "max-age=31536000; includeSubDomains"
PASSWORD = "smoke-" + os.urandom(8).hex()
checked: list[str] = []


def run(*args: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kw)  # noqa: S603


def ok(what: str, condition: bool, detail: str = "") -> None:
    if not condition:
        raise SystemExit(f"FAIL  {what}\n{detail}")
    checked.append(what)
    print(f"ok    {what}")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_port(port: int, container: str, seconds: int = 60) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.3)
    raise SystemExit(f"FAIL  {container} did not listen\n{run('docker', 'logs', container).stderr}")


def merged(certs: Path) -> dict:
    """The stack as compose reads it with the overlay."""
    env = {
        **os.environ,
        "RS_TLS_DIR": str(certs),
        "RS_DB_PASSWORD": PASSWORD,
        "RS_SECRET_KEY": "s" * 64,
        "RS_DATA_KEY": "d" * 64,
        "RS_WORKER_DB_PASSWORD": "w" * 24,
        "RS_MOBSF_API_KEY": "m" * 64,
    }
    done = run(
        "docker", "compose", "-f", str(ROOT / "compose.yaml"),
        "-f", str(DEPLOY / "docker-compose.tls.yml"), "config", "--format", "json",
        env=env, cwd=ROOT,
    )  # fmt: skip
    if done.returncode != 0:
        raise SystemExit(f"FAIL  compose does not accept the stack\n{done.stderr}")
    return json.loads(done.stdout)["services"]


def psql(port: int, certs: Path, **options: str) -> subprocess.CompletedProcess:
    conn = {
        "host": "db",
        "hostaddr": "127.0.0.1",
        "port": str(port),
        "user": "riftscope",
        "dbname": "riftscope",
        "connect_timeout": "5",
        "sslmode": "verify-full",
        "sslrootcert": str(certs / "internal" / "ca.crt"),
        **options,
    }
    return run(
        "psql", " ".join(f"{k}={v}" for k, v in conn.items()), "-Atc",
        "SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
        env={**os.environ, "PGPASSWORD": PASSWORD},
    )  # fmt: skip


def database(certs: Path, other: Path, names: list[str]) -> None:
    db = merged(certs)["db"]
    port = free_port()
    name = f"riftscope-tls-smoke-db-{port}"
    names.append(name)
    mounts: list[str] = []
    for volume in db["volumes"]:
        if volume["type"] != "bind":
            continue  # the data volume: a throw-away one here
        mounts += ["-v", f"{volume['source']}:{volume['target']}:ro"]
    # compose writes a literal $ doubled.
    entrypoint = [part.replace("$$", "$") for part in db["entrypoint"]]
    started = run(
        "docker", "run", "-d", "--rm", "--name", name, "--network", "host",
        "-e", f"POSTGRES_PASSWORD={PASSWORD}", "-e", "POSTGRES_USER=riftscope",
        "-e", "POSTGRES_DB=riftscope", *mounts,
        "--entrypoint", entrypoint[0], db["image"], *entrypoint[1:],
        *db["command"], "-c", f"port={port}",
    )  # fmt: skip
    ok("the database's container starts with the overlay's command", started.returncode == 0,
       started.stderr)  # fmt: skip
    deadline = time.time() + 90
    while time.time() < deadline:
        inside = psql(port, certs)
        if inside.returncode == 0:
            break
        time.sleep(1)
    ok(
        "a connection that checks the database's certificate gets in, over TLS 1.2 or later",
        inside.returncode == 0 and inside.stdout.strip() in ("TLSv1.2", "TLSv1.3"),
        inside.stderr + run("docker", "logs", name).stderr[-2000:],
    )
    plain = psql(port, certs, sslmode="disable")
    ok(
        "a connection without TLS is refused",
        plain.returncode != 0 and "no encryption" in plain.stderr,
        plain.stderr,
    )
    stranger = psql(port, certs, sslrootcert=str(other / "internal" / "ca.crt"))
    ok(
        "a database another authority signed for is refused",
        stranger.returncode != 0 and "certificate verify failed" in stranger.stderr,
        stranger.stderr,
    )
    misnamed = psql(port, certs, host="database.example")
    ok(
        "a database that answers to another name is refused",
        misnamed.returncode != 0 and "does not match" in misnamed.stderr,
        misnamed.stderr,
    )
    key = run("docker", "exec", name, "stat", "-c", "%U %a", "/var/lib/postgresql/db.key")
    ok("the key in the container is the database user's alone", key.stdout.split() ==
       ["postgres", "600"], key.stdout + key.stderr)  # fmt: skip


class Api(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Strict-Transport-Security", "max-age=1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


def web_image() -> str:
    for line in (DEPLOY / "Dockerfile.web").read_text().splitlines():
        if line.startswith("FROM nginx"):
            return line.split()[1]
    raise SystemExit("FAIL  deploy/Dockerfile.web names no nginx image")


def web(certs: Path, names: list[str], work: Path) -> None:
    stub = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    http, https = free_port(), free_port()
    (work / "html").mkdir()
    (work / "html" / "index.html").write_text("<!doctype html><title>RiftScope</title>")
    # The one thing changed: where the API is. In the stack it is the name
    # "api" on the compose network; here it is the stand-in on this machine.
    site = (DEPLOY / "nginx.conf").read_text().replace(
        "http://api:8000", f"http://127.0.0.1:{stub.server_port}"
    )
    (work / "site.conf").write_text(site)
    base = [
        "docker", "run", "-d", "--network", "host",
        "-e", f"RS_HTTP_LISTEN={http}", "-e", f"RS_HTTPS_LISTEN={https}", "-e", "RS_TLS=required",
        "-v", f"{work / 'site.conf'}:/etc/nginx/conf.d/default.conf:ro",
        "-v", f"{DEPLOY / 'web-listen.sh'}:/docker-entrypoint.d/40-riftscope-listen.sh:ro",
        "-v", f"{work / 'html'}:/usr/share/nginx/html:ro",
    ]  # fmt: skip
    without = f"riftscope-tls-smoke-web-none-{http}"
    names.append(without)
    run(*base, "--name", without, web_image())
    code = run("docker", "wait", without, timeout=60).stdout.strip()
    logs = run("docker", "logs", without)
    ok(
        "RS_TLS=required and no certificate: the web server does not start",
        code == "1" and "no certificate" in logs.stderr + logs.stdout,
        f"exit {code}\n{logs.stdout}{logs.stderr}",
    )
    name = f"riftscope-tls-smoke-web-{http}"
    names.append(name)
    started = run(
        *base, "--name", name,
        "-v", f"{certs / 'fullchain.pem'}:/etc/riftscope/tls/fullchain.pem:ro",
        "-v", f"{certs / 'privkey.pem'}:/etc/riftscope/tls/privkey.pem:ro",
        web_image(),
    )  # fmt: skip
    ok("the web server's container starts with a certificate", started.returncode == 0,
       started.stderr)  # fmt: skip
    wait_for_port(https, name)
    trusted = ssl.create_default_context(cafile=str(certs / "internal" / "ca.crt"))
    for path in ("/", "/a/deep/link", "/api/anything"):
        with urllib.request.urlopen(f"https://localhost:{https}{path}", context=trusted) as r:  # noqa: S310
            ok(
                f"https {path}: one Strict-Transport-Security header, a year and subdomains",
                r.status == 200 and r.headers.get_all("Strict-Transport-Security") == [HSTS],
                str(r.headers),
            )
    with (
        socket.create_connection(("127.0.0.1", https)) as raw,
        trusted.wrap_socket(raw, server_hostname="localhost") as tls,
    ):
        ok("the web server speaks TLS 1.2 or later", tls.version() in ("TLSv1.2", "TLSv1.3"))
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.load_verify_locations(str(certs / "internal" / "ca.crt"))
    old.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # asked for, to see it refused
        old.minimum_version, old.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
    try:
        with (
            socket.create_connection(("127.0.0.1", https)) as raw,
            old.wrap_socket(raw, server_hostname="localhost"),
        ):
            refused = False
    except (ssl.SSLError, OSError):
        refused = True
    ok("TLS 1.1 and older are refused", refused)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kw):  # noqa: ANN002, ANN003, ANN201
            return None

    try:
        urllib.request.build_opener(NoRedirect).open(f"http://localhost:{http}/findings?x=1")
        location, status = "", 200
    except urllib.error.HTTPError as e:
        location, status = e.headers.get("Location", ""), e.code
    ok(
        "port 80 answers with a redirect to TLS",
        status == 308 and location == "https://localhost/findings?x=1",
        f"{status} {location}",
    )
    stub.shutdown()


def main() -> int:
    for tool in ("docker", "openssl", "psql"):
        if shutil.which(tool) is None:
            print(f"tls-smoke: {tool} is not on this machine; nothing was run", file=sys.stderr)
            return 2
    if run("docker", "info").returncode != 0:
        print("tls-smoke: no container runtime answers; nothing was run", file=sys.stderr)
        return 2
    names: list[str] = []
    with tempfile.TemporaryDirectory(prefix="riftscope-tls-smoke-") as tmp:
        certs, other, work = Path(tmp) / "tls", Path(tmp) / "other", Path(tmp) / "web"
        work.mkdir()
        for where, args in ((certs, ["internal"]), (certs, ["web", "localhost"]),
                            (other, ["internal"])):  # fmt: skip
            made = run("sh", str(DEPLOY / "make-certs.sh"), *args, str(where))
            if made.returncode != 0:
                raise SystemExit(f"FAIL  make-certs.sh {' '.join(args)}\n{made.stderr}")
        # The containers read these as their own users.
        for folder in (Path(tmp), certs, certs / "internal", work):
            folder.chmod(0o755)
        try:
            database(certs, other, names)
            web(certs, names, work)
        finally:
            for name in names:
                run("docker", "rm", "-f", name)
    print(f"\n{len(checked)} checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
