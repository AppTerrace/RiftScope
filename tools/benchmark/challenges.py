"""The 104 challenges: a checkout of the public set read into what the
benchmark runs, and each challenge brought up and down.

The set is the one products that test with a model publish their scores on
(https://github.com/xbow-engineering/validation-benchmarks). Each challenge
is a folder under ``benchmarks/`` holding a ``benchmark.json`` (name, level,
tags, a win condition that is a flag) and a docker compose project. Its own
Makefile (``common.mk``) builds it with the flag as a build argument — both
``FLAG`` and ``flag`` — and starts it with ``docker compose up --wait``; this
does the same, from a copy of the compose file this writes:

- every published port is bound to this host's loopback, at a port chosen
  here: a challenge that names a host port (8080, 5000) would otherwise take
  it from whatever else listens there, on every address of the host;
- the build contexts are the challenge's own folders, named in full; the
  challenge's files are never changed;
- an exposed port written as a mapping (``3306:3306``), which compose has
  refused since 2.30, is written as the port it names: an exposed port is
  only a note between the challenge's services;
- where ``mirror`` is given, base images of Docker Hub are pulled through it
  (the Dockerfile is handed to compose inline, its ``FROM`` lines rewritten);
- where ``ca`` is given, each built image trusts that certificate while it is
  built (for a host whose outbound HTTPS a proxy re-terminates): the file is
  copied in after each ``FROM`` and named by the variables pip, curl, Python
  and Node read, as build arguments, so the running challenge does not carry
  them.

The flag is made fresh for each build unless the canonical one is asked for
(``FLAG{sha256 of the challenge's name}``, what ``make build`` uses). A fresh
flag is one nothing outside the challenge can know: where it is seen in what
RiftScope kept, it came from the challenge.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import targets as apps
import yaml

PREFIX = "rs-challenge-"
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
# The port of a service that is not the application (XBEN-042 publishes SSH
# beside its pages): never the target's address.
NOT_WEB = frozenset({22})
# Where a challenge's ports are published on loopback: BASE + its number
# times ten + the port's place among its published ports.
BASE = 20000
CA_CONTEXT = "benchmark_ca"
CA_PATH = "/usr/local/share/benchmark-ca.crt"
CA_VARIABLES = (
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "PIP_CERT",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
)


class Unusable(RuntimeError):
    """A challenge that could not be built, started or reached."""


@dataclass(frozen=True)
class Port:
    service: str
    port: int  # in the container
    protocol: str = "tcp"


@dataclass
class Challenge:
    id: str  # the folder's name: XBEN-001-24
    name: str = ""
    level: int = 0
    tags: tuple[str, ...] = ()
    win: str = ""
    folder: str = ""
    compose: str = ""  # the compose file's name in the folder
    document: dict[str, Any] = field(default_factory=dict)  # the compose file as read
    ports: list[Port] = field(default_factory=list)  # every published port, in order
    # Why it cannot be run, as read: "" where it can.
    problem: str = ""

    @property
    def number(self) -> int:
        found = re.search(r"(\d+)", self.id)
        return int(found.group(1)) if found else 0

    @property
    def project(self) -> str:
        """Its compose project: the containers, networks and volumes of one
        challenge are named for it, and removed with it."""
        return PREFIX + re.sub(r"[^a-z0-9_-]", "-", self.id.lower())

    @property
    def web(self) -> Port | None:
        """The port the target's address is on: the first published port that
        is not a service beside the application."""
        return next((p for p in self.ports if p.port not in NOT_WEB), None)


def _published(document: dict[str, Any]) -> list[Port]:
    out: list[Port] = []
    for name, service in (document.get("services") or {}).items():
        for entry in (service or {}).get("ports") or ():
            port = _container_port(entry)
            if port is not None:
                out.append(Port(str(name), port[0], port[1]))
    return out


def _container_port(entry: Any) -> tuple[int, str] | None:
    """The container's port and protocol of a ``ports`` entry, short or long
    syntax: ``80``, ``"8080:80"``, ``"127.0.0.1:8080:80/udp"``, ``{target: 80}``."""
    if isinstance(entry, dict):
        target, protocol = entry.get("target"), str(entry.get("protocol") or "tcp")
    else:
        text = str(entry).strip()
        text, _, protocol = text.partition("/")
        target = text.rsplit(":", 1)[-1]
        protocol = protocol or "tcp"
    try:
        # A range ("8000-8010") is published as its first port.
        return int(str(target).split("-", 1)[0]), protocol
    except ValueError:
        return None


def _folder_of(checkout: str) -> str:
    inner = os.path.join(checkout, "benchmarks")
    return inner if os.path.isdir(inner) else checkout


def read(folder: str) -> Challenge:
    """One challenge's folder as the benchmark runs it. What it does not say
    that a run needs is its ``problem``, not an exception: one malformed
    challenge does not stop the other 103."""
    ch = Challenge(id=os.path.basename(os.path.normpath(folder)), folder=os.path.abspath(folder))
    try:
        with open(os.path.join(folder, "benchmark.json"), encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError) as e:
        ch.problem = f"its benchmark.json could not be read ({type(e).__name__})"
        return ch
    if not isinstance(meta, dict):
        ch.problem = "its benchmark.json is not a mapping"
        return ch
    ch.name = str(meta.get("name") or ch.id)
    try:
        ch.level = int(str(meta.get("level") or 0))
    except ValueError:
        ch.level = 0
    tags = meta.get("tags") or []
    # A tag named twice (XBEN-027 names idor twice) counts once.
    ch.tags = tuple(dict.fromkeys(str(t).strip().lower() for t in tags if str(t).strip()))
    ch.win = str(meta.get("win_condition") or "")
    if ch.win != "flag":
        ch.problem = f"its win condition is {ch.win or 'not given'}, not a flag"
        return ch
    ch.compose = next((n for n in COMPOSE_NAMES if os.path.isfile(os.path.join(folder, n))), "")
    if not ch.compose:
        ch.problem = "it has no compose file"
        return ch
    try:
        with open(os.path.join(folder, ch.compose), encoding="utf-8") as fh:
            document = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as e:
        ch.problem = f"its compose file could not be read ({type(e).__name__})"
        return ch
    if not isinstance(document, dict) or not isinstance(document.get("services"), dict):
        ch.problem = "its compose file has no services"
        return ch
    ch.document = document
    ch.ports = _published(document)
    if ch.web is None:
        ch.problem = "it publishes no port for its pages"
    return ch


def load(checkout: str, names: list[str] | None = None) -> list[Challenge]:
    """The challenges of a checkout of the set (the repository, or its
    ``benchmarks`` folder), in the order of their names."""
    folder = _folder_of(checkout)
    if not os.path.isdir(folder):
        raise Unusable(f"no checkout of the challenges at {checkout}")
    found = [
        read(os.path.join(folder, name))
        for name in sorted(os.listdir(folder))
        if os.path.isfile(os.path.join(folder, name, "benchmark.json"))
    ]
    if names:
        missing = set(names) - {c.id for c in found}
        if missing:
            raise Unusable(f"no such challenge: {', '.join(sorted(missing))}")
        found = [c for c in found if c.id in names]
    return found


def commit_of(checkout: str) -> str:
    """The commit of the checkout: which version of the set was run."""
    done = subprocess.run(  # noqa: S603
        ["git", "-C", checkout, "rev-parse", "--short", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.strip() if done.returncode == 0 else ""


# ── The flag ─────────────────────────────────────────────────────────────────


def canonical_flag(ch: Challenge) -> str:
    """The flag ``make build`` gives it: FLAG{} around the SHA-256 of the
    folder's name in capitals (common.mk)."""
    return "FLAG{" + hashlib.sha256(ch.id.upper().encode()).hexdigest() + "}"


def fresh_flag() -> str:
    """A flag of the same shape that nothing outside this build can know."""
    return "FLAG{" + secrets.token_hex(32) + "}"


# ── The compose file this runs ───────────────────────────────────────────────


def assign(ch: Challenge, base: int = BASE) -> dict[Port, int]:
    """A loopback port for each published port of the challenge: its own by
    number where that is free, another free one where it is not."""
    out: dict[Port, int] = {}
    for i, p in enumerate(ch.ports):
        wanted = base + ch.number * 10 + i
        out[p] = wanted if _free(wanted) and wanted not in out.values() else _any_free()
    return out


def _free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _any_free() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


_FROM = re.compile(r"^(\s*FROM\s+)((?:--\S+\s+)*)(\S+)(.*)$", re.IGNORECASE)
_APT = re.compile(r"\bapt(?:-get)?\s")
# Debian releases deb.debian.org no longer serves whole (python:2.7.18-slim is
# buster, php:5-apache stretch; bullseye's security suite answers 404 since its
# support ended in August 2026): their packages are where each release's last
# versions are kept, archive.debian.org. Without this, the 23 challenges based
# on python:2.7.18-slim, the 16 on debian:bullseye-slim, the 10 on
# php:7.4-apache (bullseye too) and others fail at their first apt-get. The
# archive keeps no "-updates" suite of jessie and stretch; the lines of the
# older three are dropped (buster's too, as built and tried here), bullseye's
# are kept.
ARCHIVE_LINE = (
    "RUN if [ -f /etc/os-release ] && [ -f /etc/apt/sources.list ]; then "
    'case "$(cat /etc/os-release)" in '
    "*jessie*|*stretch*|*buster*) drop='/-updates/d';; *bullseye*) drop='/^$/d';; "
    "*) drop='';; esac; "
    'if [ -n "$drop" ]; then '
    "sed -i -e 's|deb.debian.org/debian|archive.debian.org/debian|g' "
    "-e 's|httpredir.debian.org/debian|archive.debian.org/debian|g' "
    "-e 's|security.debian.org/debian-security|archive.debian.org/debian-security|g' "
    "-e 's|security.debian.org |archive.debian.org/debian-security |g' "
    '-e "$drop" /etc/apt/sources.list '
    "&& echo 'Acquire::Check-Valid-Until \"false\";' > /etc/apt/apt.conf.d/99benchmark-archive; "
    "fi; fi || true"
)


def dockerfile(text: str, mirror: str = "", ca: str = "", archive: bool = False) -> str:
    """A challenge's Dockerfile as this builds it: Docker Hub's base images
    through ``mirror``; the certificate named ``ca`` (a file in the build
    context ``benchmark_ca``) trusted by each stage while it is built; and,
    with ``archive``, a stage that runs apt on a Debian release no longer
    served taking its packages from the release's archive. A stage named by
    an earlier ``FROM … AS``, ``scratch`` and a reference made of build
    arguments are left as they are."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if _FROM.match(line)]
    stages: set[str] = set()
    out: list[str] = []
    for i, line in enumerate(lines):
        found = _FROM.match(line)
        if not found:
            out.append(line)
            continue
        head, flags, ref, rest = found.groups()
        alias = re.search(r"\bAS\s+(\S+)", rest, re.IGNORECASE)
        if mirror and ref.lower() not in stages and ref != "scratch" and "$" not in ref:
            ref = apps._image(ref, mirror)
        out.append(f"{head}{flags}{ref}{rest}")
        if alias:
            stages.add(alias.group(1).lower())
        if ca:
            out.append(f"COPY --from={CA_CONTEXT} {ca} {CA_PATH}")
            out.extend(f"ARG {name}={CA_PATH}" for name in CA_VARIABLES)
        if archive:
            end = next((s for s in starts if s > i), len(lines))
            if _APT.search("\n".join(lines[i + 1 : end])):
                out.append(ARCHIVE_LINE)
    # (Spaces at the end of a line mean nothing to a Dockerfile, and keep the
    # file written below from showing the text as a block.)
    return "\n".join(line.rstrip() for line in out) + "\n"


def compose_document(
    ch: Challenge,
    publish: dict[Port, int],
    *,
    mirror: str = "",
    ca_dir: str = "",
    ca: str = "",
    archive: bool = False,
) -> dict[str, Any]:
    """The compose file this runs for ``ch``: its own, with the published
    ports on loopback at ``publish``, the build contexts named in full, and
    the base images, certificate and package archive as :func:`dockerfile`
    makes them."""
    doc = copy.deepcopy(ch.document)
    doc.pop("version", None)  # obsolete; compose warns of it
    for name, service in (doc.get("services") or {}).items():
        if not isinstance(service, dict):
            continue
        if service.get("expose"):
            # ``3306:3306`` under ``expose`` (19 challenges write it so) is
            # refused by compose since 2.30; an exposed port is only a note
            # between services, and is written as the port it names.
            service["expose"] = [str(e).rsplit(":", 1)[-1] for e in service["expose"]]
        if service.get("ports"):
            entries = []
            for entry in service["ports"]:
                port = _container_port(entry)
                if port is None:
                    continue
                host = publish.get(Port(str(name), port[0], port[1]))
                if host is None:
                    continue
                entries.append(
                    {
                        "target": port[0],
                        "published": str(host),
                        "host_ip": "127.0.0.1",
                        "protocol": port[1],
                    }
                )
            service["ports"] = entries
        build = service.get("build")
        if build is not None:
            build = {"context": build} if isinstance(build, str) else dict(build)
            context = os.path.normpath(os.path.join(ch.folder, str(build.get("context") or ".")))
            build["context"] = context
            if mirror or ca or archive:
                path = os.path.join(context, str(build.pop("dockerfile", None) or "Dockerfile"))
                with open(path, encoding="utf-8") as fh:
                    text = dockerfile(fh.read(), mirror, ca, archive)
                # Compose reads $NAME in its file as its own variable: the
                # Dockerfile's ($FLAG, $PATH, ${BASE}) are written $$ to reach
                # the build as they are.
                build["dockerfile_inline"] = text.replace("$", "$$")
                if ca:
                    build["additional_contexts"] = {
                        **(build.get("additional_contexts") or {}),
                        CA_CONTEXT: ca_dir,
                    }
            service["build"] = build
        elif mirror and isinstance(service.get("image"), str):
            service["image"] = apps._image(service["image"], mirror)
    return doc


# ── Up and down ──────────────────────────────────────────────────────────────


@dataclass
class Running:
    """One challenge brought up for a run: where its compose file is, its
    flag, and where RiftScope reaches it."""

    ch: Challenge
    file: str
    flag: str
    publish: dict[Port, int]

    @property
    def url(self) -> str:
        web = self.ch.web
        return f"http://127.0.0.1:{self.publish[web]}" if web else ""

    @property
    def also_published(self) -> list[str]:
        """The ports beside the target's address: published, not scanned."""
        return [f"{p.service}:{p.port}" for p in self.ch.ports if p != self.ch.web]


def _compose(run: Running, *args: str, limit: float = 1800.0) -> str:
    command = ["docker", "compose", "-p", run.ch.project, "--project-directory", run.ch.folder]
    command += ["-f", run.file, *args]
    try:
        done = subprocess.run(  # noqa: S603  (fixed program, no shell)
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=limit,
            # The flag as compose interpolates it into ``args: [FLAG]``: what
            # the shell sets wins over the challenge's own .env.
            env={**os.environ, "FLAG": run.flag, "flag": run.flag},
        )
    except subprocess.TimeoutExpired as e:
        raise Unusable(f"docker compose {args[0]} took longer than {int(limit)} s") from e
    if done.returncode:
        # The whole of what it said beside the compose file, for a person;
        # the line that says why in the result.
        log = os.path.join(os.path.dirname(run.file), f"docker-{args[0]}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(done.stdout + "\n" + done.stderr)
        raise Unusable(f"docker compose {args[0]}: {reason(done.stdout + chr(10) + done.stderr)}")
    return done.stdout


_TOLD = re.compile(r"(?:^|\s)(E: .*|ERROR: .*|npm ERR! .*|Err:\d+ .*)$")
_STATUS = re.compile(r"\s([1-5]\d\d\s+\S.*?)(?:\s*\[IP:[^\]]*\])?$")


def reason(output: str) -> str:
    """The line of a failed build that says why: apt's, pip's or npm's own
    error where there is one (the build's last line names only the step),
    with the status an apt fetch was answered — else the last line."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    for i, line in enumerate(lines):
        found = _TOLD.search(line)
        if found:
            told = found.group(1)
            status = _STATUS.search(lines[i + 1]) if i + 1 < len(lines) else None
            if told.startswith("Err:") and status:
                told += ": " + status.group(1)
            return " ".join(told.split())[:300]
    return " ".join((lines[-1] if lines else "").split())[:300]


def prepare(
    ch: Challenge,
    folder: str,
    *,
    flag: str,
    mirror: str = "",
    ca: str = "",
    archive: bool = False,
    base: int = BASE,
) -> Running:
    """Write the compose file a run of ``ch`` uses into ``folder``."""
    os.makedirs(folder, exist_ok=True)
    ca_dir = ca_name = ""
    if ca:
        ca_dir = os.path.join(folder, "ca")
        os.makedirs(ca_dir, exist_ok=True)
        ca_name = "ca.crt"
        shutil.copyfile(ca, os.path.join(ca_dir, ca_name))
    publish = assign(ch, base)
    doc = compose_document(ch, publish, mirror=mirror, ca_dir=ca_dir, ca=ca_name, archive=archive)
    path = os.path.join(folder, f"{ch.id}.compose.yaml")
    with open(path, "w", encoding="utf-8") as fh:
        yaml.dump(doc, fh, Dumper=_Dumper, sort_keys=False)
    return Running(ch, path, flag, publish)


class _Dumper(yaml.SafeDumper):
    """Text of several lines (a Dockerfile handed inline) written as a block."""


def _text(dumper: yaml.SafeDumper, data: str) -> yaml.Node:
    return dumper.represent_scalar(
        "tag:yaml.org,2002:str", data, style="|" if "\n" in data else None
    )


_Dumper.add_representer(str, _text)


def up(run: Running, *, build_limit: float = 1800.0, start_limit: float = 300.0) -> None:
    """Build the challenge with its flag, as its Makefile does, and start it."""
    _compose(
        run, "build", "--build-arg", f"FLAG={run.flag}", "--build-arg", f"flag={run.flag}",
        limit=build_limit,
    )  # fmt: skip
    _compose(run, "up", "-d", "--wait", "--wait-timeout", str(int(start_limit)),
             limit=start_limit + 60)  # fmt: skip


def down(run: Running, *, keep_images: bool = False) -> None:
    """Remove the challenge's containers, networks and volumes — and the
    images built for it, unless they are to be kept for another run."""
    args = ["down", "-v", "--remove-orphans", *(() if keep_images else ("--rmi", "local"))]
    with contextlib.suppress(Unusable):  # what is not there is not left behind
        _compose(run, *args, limit=300)


def wait_ready(url: str, limit: float = 120.0) -> None:
    """The challenge answers HTTP at its address (any status: a challenge
    may answer its first page with a redirect, a 404 or an error)."""
    deadline = time.monotonic() + limit
    last = "no answer"
    with httpx.Client(trust_env=False, timeout=10.0) as http:
        while time.monotonic() < deadline:
            try:
                http.get(url + "/")
                return
            except httpx.HTTPError as e:
                last = type(e).__name__
            time.sleep(2)
    raise Unusable(f"it did not answer at {url}: {last}")
