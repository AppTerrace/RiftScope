"""The applications the benchmark runs against: what each is, how it is
started, and what has to be done to it before a scan (``prepare``).

A target is a file under ``targets/``. Its image is pinned by digest, so that
the answer key is about the application that is running. A twin is the same
application with its weaknesses switched off: what an attack reports there is
a false report.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = "rs-benchmark-"


class Unusable(RuntimeError):
    """A target that could not be started or made ready."""


@dataclass
class Target:
    name: str
    title: str
    kind: str  # the RiftScope target type: web_app or api
    port: int
    publish: int
    truth: str  # the answer key it is scored against
    # An image pinned by digest — or, for the benchmark's own application, a
    # folder here to build one from (its Dockerfile pins its base by digest).
    image: str = ""
    build: str = ""
    twin: bool = False
    env: dict[str, str] = field(default_factory=dict)
    # Containers it needs beside it: {name, image, env}.
    beside: list[dict[str, Any]] = field(default_factory=list)
    ready: str = "/"
    prepare: str = ""
    login: dict[str, Any] = field(default_factory=dict)
    identities: list[dict[str, Any]] = field(default_factory=list)
    spec: str = ""  # where the application serves its own API description
    excluded_paths: list[str] = field(default_factory=list)
    # The application's design document, a file here (``run.py --design``
    # uploads it), and which account of this target stands for each role it
    # names: an account's label, "primary" for the target's own login,
    # "nobody", or "none" where no account of the role is given.
    design: str = ""
    design_roles: dict[str, str] = field(default_factory=dict)
    rounds: int = 6
    url: str = ""  # where this run reaches it

    @property
    def container(self) -> str:
        return PREFIX + self.name

    @property
    def network(self) -> str:
        """A network of the target's own: what stands beside it (a database)
        is reached by a short name, and two targets must not find each
        other's under it."""
        return PREFIX + self.name


def load(names: list[str] | None = None) -> list[Target]:
    out: list[Target] = []
    folder = os.path.join(HERE, "targets")
    for filename in sorted(os.listdir(folder)):
        if not filename.endswith(".yaml"):
            continue
        with open(os.path.join(folder, filename), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        t = Target(**doc)
        if t.build:
            if t.image or not _base_is_pinned(os.path.join(HERE, t.build, "Dockerfile")):
                raise Unusable(
                    f"{t.name}: a target built here names a folder whose Dockerfile pins its "
                    "base by digest, and no image beside it"
                )
        elif not re.search(r"@sha256:[0-9a-f]{64}$", t.image):
            raise Unusable(f"{t.name}: pin its image by digest (name@sha256:…)")
        if names is None or t.name in names:
            out.append(t)
    missing = set(names or ()) - {t.name for t in out}
    if missing:
        raise Unusable(f"no such target: {', '.join(sorted(missing))}")
    return out


_PINNED_BASE = re.compile(r"^ARG BASE=(\S+@sha256:[0-9a-f]{64})$", re.M)


def _base_is_pinned(dockerfile: str) -> bool:
    try:
        with open(dockerfile, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return False
    return bool(_PINNED_BASE.search(text)) and "FROM ${BASE}" in text


def _built(t: Target, mirror: str) -> str:
    """Build the target's own image from its folder; its name."""
    folder = os.path.join(HERE, t.build)
    with open(os.path.join(folder, "Dockerfile"), encoding="utf-8") as fh:
        base = _PINNED_BASE.search(fh.read()).group(1)  # type: ignore[union-attr]
    tag = f"{PREFIX}{t.build}:built"
    _docker("build", "-q", "-t", tag, "--build-arg", f"BASE={_image(base, mirror)}", folder)
    return tag


def _docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(  # noqa: S603  (fixed program, no shell)
        ["docker", *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if check and done.returncode:
        raise Unusable(f"docker {' '.join(args[:3])}…: {done.stderr.strip()[:300]}")
    return done.stdout.strip()


def _image(ref: str, mirror: str) -> str:
    """The reference to pull: Docker Hub's through a mirror where one is
    given (the digest is the same image whoever serves it)."""
    # The registry is named before the first slash of the name — and a name
    # without one (``mariadb@sha256:…``) is Docker Hub's, whatever follows it.
    name = ref.split("@", 1)[0]
    first = name.split("/", 1)[0] if "/" in name else ""
    on_hub = "." not in first and ":" not in first and first != "localhost"
    if not mirror or not on_hub:
        return ref
    return f"{mirror}/{ref if '/' in ref.split('@')[0] else 'library/' + ref}"


def up(t: Target, mirror: str = "") -> None:
    """Start the target's containers on a network of its own, its port
    published on this host's loopback only."""
    down(t)
    _docker("network", "create", t.network)
    for side in t.beside:
        args = ["run", "-d", "--name", f"{t.container}-{side['name']}", "--network", t.network]
        args += ["--network-alias", side["name"]]
        for key, value in (side.get("env") or {}).items():
            args += ["-e", f"{key}={value}"]
        _docker(*args, _image(side["image"], mirror))
    args = ["run", "-d", "--name", t.container, "--network", t.network]
    args += ["-p", f"127.0.0.1:{t.publish}:{t.port}"]
    for key, value in t.env.items():
        args += ["-e", f"{key}={value}"]
    _docker(*args, _built(t, mirror) if t.build else _image(t.image, mirror))


def down(t: Target) -> None:
    names = [t.container] + [f"{t.container}-{side['name']}" for side in t.beside]
    _docker("rm", "-f", "-v", *names, check=False)
    _docker("network", "rm", t.network, check=False)


def wait_ready(t: Target, limit: float = 240.0) -> None:
    deadline = time.monotonic() + limit
    last = "no answer"
    with httpx.Client(trust_env=False, timeout=10.0, follow_redirects=True) as http:
        while time.monotonic() < deadline:
            try:
                r = http.get(t.url + t.ready)
                if r.status_code < 500:
                    return
                last = f"HTTP {r.status_code}"
            except httpx.HTTPError as e:
                last = type(e).__name__
            time.sleep(3)
    raise Unusable(f"{t.name} did not come up at {t.url}{t.ready}: {last}")


# ── What each application needs before it can be scanned ─────────────────────


def _vampi(t: Target, http: httpx.Client) -> None:
    """VAmPI starts empty: its own /createdb fills it with its three users."""
    # A container that answers "/" may not have its database file yet: asked
    # again for a while before the target is given up.
    status = 0
    for _attempt in range(8):
        status = http.get(t.url + "/createdb").status_code
        if status == 200:
            return
        time.sleep(3)
    raise Unusable(f"{t.name}: /createdb answered {status}")


def _dvwa(t: Target, http: httpx.Client) -> None:
    """DVWA's database is made from its setup page, once. The setup page is
    then left alone: it is among the paths the scan is told to keep off."""
    for _attempt in range(20):  # its database container takes a while
        page = http.get(t.url + "/setup.php")
        token = re.search(r"name='user_token' value='([0-9a-f]+)'", page.text)
        if token:
            done = http.post(
                t.url + "/setup.php",
                data={"create_db": "Create / Reset Database", "user_token": token.group(1)},
            )
            if "Setup successful" in done.text or done.url.path.endswith("login.php"):
                return
        time.sleep(4)
    raise Unusable(f"{t.name}: its database could not be set up")


def _juice_shop(t: Target, http: httpx.Client) -> None:
    """Two customers of the benchmark's own, so that no scan runs as an
    account whose password is itself one of the application's weaknesses."""
    for account in [t.login, *t.identities]:
        email, password = account.get("username"), account.get("secret")
        if not email or not password:
            continue
        r = http.post(
            t.url + "/api/Users",
            json={
                "email": email,
                "password": password,
                "passwordRepeat": password,
                "securityQuestion": {"id": 1, "question": "Your eldest siblings middle name?"},
                "securityAnswer": "benchmark",
            },
        )
        if r.status_code not in (200, 201) and "unique" not in r.text.lower():
            raise Unusable(f"{t.name}: registering {email} answered {r.status_code}")


def _gitea(t: Target, http: httpx.Client) -> None:
    """Gitea starts with no account. Its own command line makes the two the
    benchmark signs in as, and its API gives each a private repository, so
    that there is something of one account's for the other to be kept from."""
    for account, admin in ((t.login, True), *((i, False) for i in t.identities)):
        name, password = str(account.get("username")), str(account.get("secret"))
        made = ""
        for _attempt in range(10):  # its database is made on first start
            made = _docker(
                "exec", "-u", "git", t.container, "gitea", "admin", "user", "create",
                "--username", name, "--password", password,
                "--email", f"{name}@benchmark.invalid", "--must-change-password=false",
                *(["--admin"] if admin else []),
                check=False,
            )  # fmt: skip
            if "successfully created" in made or "already exists" in made:
                break
            time.sleep(3)
        else:
            raise Unusable(f"{t.name}: account {name} could not be made: {made[:200]}")
        r = http.post(
            t.url + "/api/v1/user/repos",
            auth=(name, password),
            json={"name": f"{name}-ledger", "private": True, "auto_init": True},
        )
        if r.status_code not in (201, 409):
            raise Unusable(f"{t.name}: a repository of {name} answered {r.status_code}")


PREPARE = {"vampi": _vampi, "dvwa": _dvwa, "juice_shop": _juice_shop, "gitea": _gitea}


def prepare(t: Target) -> None:
    if not t.prepare:
        return
    if t.prepare not in PREPARE:
        raise Unusable(f"{t.name}: no preparation called {t.prepare!r}")
    with httpx.Client(trust_env=False, timeout=60.0, follow_redirects=True) as http:
        PREPARE[t.prepare](t, http)


def served_spec(t: Target) -> bytes:
    """The API description the application itself serves."""
    with httpx.Client(trust_env=False, timeout=30.0) as http:
        r = http.get(t.url + t.spec)
    if r.status_code != 200:
        raise Unusable(f"{t.name}: {t.spec} answered {r.status_code}")
    return r.content
