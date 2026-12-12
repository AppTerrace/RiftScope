"""The applications the benchmark runs against: what each is, how it is
started, and what has to be done to it before a scan (``prepare``).

A target is a file under ``targets/``. Its image is pinned by digest, so that
the answer key is about the application that is running. A twin is the same
application with its weaknesses switched off: what an attack reports there is
a false report.
"""

from __future__ import annotations

import hashlib
import os
import quopri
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
    # The arguments the application's container is started with, where its
    # image does not start the application by itself.
    command: list[str] = field(default_factory=list)
    # "https" where the application serves TLS only. A lab application's
    # certificate is its own (self-signed): ``scan_settings`` then says what a
    # tester would set for such a target (accept_invalid_certificate).
    scheme: str = "http"
    # The path the application lives under, where it is not the root: the
    # target RiftScope is given is its address with this path.
    base: str = ""
    # The target's own scan settings, as its page in RiftScope takes them
    # (api/app/scanning/target_settings.py), beside ``excluded_paths``.
    scan_settings: dict[str, Any] = field(default_factory=dict)
    # Containers it needs beside it: {name, image, env}, and where the
    # application asks for more: ``aliases`` (further names it is reached
    # under on the target's network), ``command`` (the arguments it is
    # started with), ``user``, and ``restart: true`` for a service that gives
    # up when its database is not there yet and has to be started again.
    beside: list[dict[str, Any]] = field(default_factory=list)
    # How long the application may take to answer at ``ready``, in seconds.
    ready_within: int = 240
    ready: str = "/"
    prepare: str = ""
    login: dict[str, Any] = field(default_factory=dict)
    identities: list[dict[str, Any]] = field(default_factory=list)
    spec: str = ""  # where the application serves its own API description
    # Or the description its project publishes, a file here, where the
    # application does not serve one. Only one of the two.
    spec_file: str = ""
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
        if t.scheme not in ("http", "https"):
            raise Unusable(f"{t.name}: its scheme is http or https")
        if t.spec and t.spec_file:
            raise Unusable(f"{t.name}: a served description or a file of one, not both")
        if t.spec_file and not os.path.isfile(os.path.join(HERE, t.spec_file)):
            raise Unusable(f"{t.name}: no such file here: {t.spec_file}")
        for side in t.beside:
            if not re.search(r"@sha256:[0-9a-f]{64}$", str(side.get("image") or "")):
                raise Unusable(
                    f"{t.name}: pin the image of {side.get('name')!r} by digest (name@sha256:…)"
                )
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
        for alias in [side["name"], *(side.get("aliases") or ())]:
            args += ["--network-alias", str(alias)]
        if side.get("restart"):
            args += ["--restart", "on-failure:20"]
        if side.get("user"):
            args += ["--user", str(side["user"])]
        for key, value in (side.get("env") or {}).items():
            args += ["-e", f"{key}={value}"]
        _docker(*args, _image(side["image"], mirror), *map(str, side.get("command") or ()))
    args = ["run", "-d", "--name", t.container, "--network", t.network]
    args += ["-p", f"127.0.0.1:{t.publish}:{t.port}"]
    for key, value in t.env.items():
        args += ["-e", f"{key}={value}"]
    _docker(*args, _built(t, mirror) if t.build else _image(t.image, mirror), *map(str, t.command))


def down(t: Target) -> None:
    names = [t.container] + [f"{t.container}-{side['name']}" for side in t.beside]
    _docker("rm", "-f", "-v", *names, check=False)
    _docker("network", "rm", t.network, check=False)


def address(t: Target) -> str:
    """Where a run reaches a target it started: on this host's loopback."""
    return f"{t.scheme}://127.0.0.1:{t.publish}"


def _client(t: Target, timeout: float) -> httpx.Client:
    """A client for the benchmark's own requests to a target (is it up, its
    preparation). The certificate of a lab application that serves TLS is its
    own, made in its container and signed by nobody: it is not verified, on
    loopback only — any other address is verified as usual."""
    local = httpx.URL(t.url).host in ("127.0.0.1", "localhost", "::1")
    return httpx.Client(
        trust_env=False,
        timeout=timeout,
        follow_redirects=True,
        verify=not (t.scheme == "https" and local),
    )


def wait_ready(t: Target, limit: float | None = None) -> None:
    deadline = time.monotonic() + (limit if limit is not None else t.ready_within)
    last = "no answer"
    with _client(t, timeout=10.0) as http:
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


def _crapi(t: Target, http: httpx.Client) -> None:
    """crAPI starts with no customer. Each account the benchmark signs in as
    is registered and given what a customer of the shop has, so that there is
    something of one account's for the other to be kept from: the vehicle the
    sign-up mails (its number and code are read in the lab's mail catcher,
    which stands for the customer's inbox), a post, an order, a report to a
    mechanic and a profile video."""
    accounts = [a for a in [t.login, *t.identities] if a.get("username") and a.get("secret")]
    for n, account in enumerate(accounts, start=1):
        email, password = str(account["username"]), str(account["secret"])
        token = ""
        # Three services behind one gateway, each up in its own time.
        for _attempt in range(40):
            http.post(
                t.url + "/identity/api/auth/signup",
                json={
                    "name": f"Bench {n}",
                    "email": email,
                    "number": f"98765{n:05d}",
                    "password": password,
                },
            )
            r = http.post(
                t.url + "/identity/api/auth/login", json={"email": email, "password": password}
            )
            if r.status_code == 200 and "token" in r.text:
                token = r.json()["token"]
                break
            time.sleep(5)
        if not token:
            raise Unusable(f"{t.name}: {email} could not be registered and signed in")
        as_user = {"Authorization": f"Bearer {token}"}
        vin = _crapi_vehicle(t, http, email, as_user)
        steps = [
            (
                "/community/api/v2/community/posts",
                {"json": {"title": f"Benchmark {n}", "content": f"A post of account {n}"}},
            ),
            ("/workshop/api/shop/orders", {"json": {"product_id": 1, "quantity": 1}}),
            (
                "/workshop/api/merchant/contact_mechanic",
                {
                    "json": {
                        "mechanic_code": "TRAC_JHN",
                        "problem_details": f"Benchmark report of account {n}",
                        "vin": vin,
                        # The workshop's own address inside the target's network.
                        "mechanic_api": "http://crapi-workshop:8000/workshop/api/mechanic/receive_report",
                        "repeat_request_if_failed": False,
                        "number_of_repeats": 1,
                    }
                },
            ),
            (
                "/identity/api/v2/user/videos",
                {"files": {"file": ("benchmark.mp4", b"\x00\x00\x00\x18ftypmp42" + bytes(64))}},
            ),
        ]
        for path, sent in steps:
            for _attempt in range(10):
                r = http.post(t.url + path, headers=as_user, **sent)
                if r.status_code < 500:
                    break
                time.sleep(5)
            if r.status_code not in (200, 201):
                raise Unusable(f"{t.name}: {path} for {email} answered {r.status_code}")


def _crapi_vehicle(t: Target, http: httpx.Client, email: str, as_user: dict[str, str]) -> str:
    """The vehicle the sign-up mailed to this account, added to it; its
    number. An account that has it already is left as it is."""
    for _attempt in range(20):
        mine = http.get(t.url + "/identity/api/v2/vehicle/vehicles", headers=as_user)
        if mine.status_code == 200 and mine.json():
            return str(mine.json()[0]["vin"])
        mail = http.get(t.url + "/mailhog/api/v2/messages")
        for item in mail.json().get("items", []) if mail.status_code == 200 else []:
            raw = item.get("Raw") or {}
            if email not in (raw.get("To") or []):
                continue
            text = quopri.decodestring(str(raw.get("Data", "")).encode()).decode("utf-8", "replace")
            vin = re.search(r"VIN:\s*(?:<[^>]+>\s*)*([0-9A-Z]{17})", text)
            code = re.search(r"Pincode:\s*(?:<[^>]+>\s*)*(\d{4})", text)
            if vin and code:
                http.post(
                    t.url + "/identity/api/v2/vehicle/add_vehicle",
                    headers=as_user,
                    json={"vin": vin.group(1), "pincode": code.group(1)},
                )
                break
        time.sleep(3)
    raise Unusable(f"{t.name}: the vehicle mailed to {email} could not be added")


PREPARE = {
    "vampi": _vampi,
    "dvwa": _dvwa,
    "juice_shop": _juice_shop,
    "gitea": _gitea,
    "crapi": _crapi,
}


def prepare(t: Target) -> None:
    if not t.prepare:
        return
    if t.prepare not in PREPARE:
        raise Unusable(f"{t.name}: no preparation called {t.prepare!r}")
    with _client(t, timeout=60.0) as http:
        PREPARE[t.prepare](t, http)


def cache() -> str:
    """Where what is read from an application's image is kept between runs:
    a folder git ignores (``RS_BENCHMARK_CACHE`` names another)."""
    return os.environ.get("RS_BENCHMARK_CACHE") or os.path.join(HERE, ".cache")


def case_table(key: str, cases: dict[str, Any], mirror: str = "", fetch: bool = True) -> bytes:
    """The table of test cases an answer key is made of (``cases`` of the
    key ``key``): read from the cache, or — once — from the image of the
    target the key belongs to, which carries it. It is the application's own
    file under the application's own licence, which is why it is read from
    there and not kept in this repository. Whatever is read is held to the
    digest the answer key pins before it is used or kept."""
    wanted = str(cases["sha256"])
    path = os.path.join(cache(), f"{wanted}-{os.path.basename(str(cases['file']))}")
    try:
        with open(path, "rb") as fh:
            table = fh.read()
    except OSError:
        table = b""
    if hashlib.sha256(table).hexdigest() == wanted:
        return table
    owner = next((t for t in load() if t.truth == key and not t.twin and t.image), None)
    if not fetch or owner is None:
        raise Unusable(f"{key}: its table of cases ({cases['file']}) is not in {cache()}")
    done = subprocess.run(  # noqa: S603  (fixed program, no shell)
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", "cat",  # noqa: S607
         _image(owner.image, mirror), str(cases["in_image"])],
        capture_output=True,
        check=False,
    )  # fmt: skip
    table = done.stdout
    if done.returncode or hashlib.sha256(table).hexdigest() != wanted:
        raise Unusable(
            f"{key}: {cases['in_image']} of {owner.image.split('@')[0]} could not be read, or "
            "is not the table the answer key pins"
        )
    os.makedirs(cache(), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(table)
    return table


def served_spec(t: Target) -> bytes:
    """The API description the application itself serves, or the one its
    project publishes where the target names a file."""
    if t.spec_file:
        with open(os.path.join(HERE, t.spec_file), "rb") as fh:
            return fh.read()
    with _client(t, timeout=30.0) as http:
        r = http.get(t.url + t.spec)
    if r.status_code != 200:
        raise Unusable(f"{t.name}: {t.spec} answered {r.status_code}")
    return r.content
