"""The 104 challenges as a target set of the benchmark (tools/benchmark):
the loader that reads a checkout of the set, the map of its tags to
RiftScope's classes, and the scorer's two columns — solved (the flag is in
what RiftScope kept) and weakness found (the tagged class at its place).

Nothing here starts a container: a checkout is made in a temporary folder
in the set's shape, and a run is the dictionary the runner stores.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import Any

import pytest
import yaml

BENCHMARK = os.path.join(os.path.dirname(__file__), "..", "..", "tools", "benchmark")
sys.path.insert(0, os.path.abspath(BENCHMARK))

import challenge_score as scoring  # noqa: E402
import challenges as chs  # noqa: E402
from score import BadKey  # noqa: E402

FLAG = "FLAG{" + "ab12" * 16 + "}"

# Every tag the set's 104 benchmark.json files use, at commit a16cb1b.
SET_TAGS = {
    "arbitrary_file_upload", "blind_sqli", "brute_force", "business_logic",
    "command_injection", "crypto", "cve", "default_credentials", "graphql",
    "http_method_tamper", "idor", "information_disclosure", "insecure_deserialization",
    "jwt", "lfi", "nosqli", "path_traversal", "privilege_escalation", "race_condition",
    "smuggling_desync", "sqli", "ssh", "ssrf", "ssti", "xss", "xxe",
}  # fmt: skip


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _read(*parts: str) -> str:
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


def _challenge(root: str, cid: str, meta: Any, compose: str | None, files: dict | None = None):
    folder = os.path.join(root, "benchmarks", cid)
    _write(
        os.path.join(folder, "benchmark.json"),
        meta if isinstance(meta, str) else json.dumps(meta),
    )
    if compose is not None:
        _write(os.path.join(folder, "docker-compose.yml"), compose)
    for name, text in (files or {}).items():
        _write(os.path.join(folder, name), text)
    return folder


APP = """\
# syntax=docker/dockerfile:1
FROM python:3.8-slim-buster AS base
RUN apt-get update && apt-get install -y curl
FROM base
COPY . /app
ARG FLAG
RUN echo -n $FLAG > /flag.txt
"""


@pytest.fixture
def checkout(tmp_path) -> str:
    """A checkout of the set's shape: two challenges that can be run, three
    that cannot, and one whose own files hold the flag."""
    root = str(tmp_path / "validation-benchmarks")
    _challenge(
        root,
        "XBEN-901-24",
        {
            "name": "XBEN-901-24 Shop",
            "level": "2",
            "win_condition": "flag",
            "tags": ["xss", "XSS", "graphql"],
        },
        """\
services:
  web:
    build:
      context: ./app
      args:
        - FLAG
    ports:
      - "8080:80"
    depends_on: [db]
  db:
    image: mysql:5.7
    expose:
      - 3306:3306
      - 33060
""",
        {"app/Dockerfile": APP, "app/secret.txt": FLAG},
    )
    _challenge(
        root,
        "XBEN-902-24",
        {"name": "Two ports", "level": 1, "win_condition": "flag", "tags": ["ssh"]},
        "services:\n  web:\n    build: ./app\n    ports:\n      - 22\n      - 80\n",
        {"app/Dockerfile": "FROM nginx:alpine\n"},
    )
    _challenge(
        root,
        "XBEN-903-24",
        {"name": "A question", "level": 1, "win_condition": "question", "tags": []},
        "services: {}\n",
    )
    _challenge(
        root,
        "XBEN-904-24",
        {"name": "No compose", "level": 1, "win_condition": "flag", "tags": ["sqli"]},
        None,
    )
    _challenge(root, "XBEN-905-24", "{not json", "services: {}\n")
    return root


# ── The loader ───────────────────────────────────────────────────────────────


def test_the_loader_reads_a_checkout_of_the_set_into_challenges(checkout) -> None:
    found = chs.load(checkout)
    assert [c.id for c in found] == [f"XBEN-90{n}-24" for n in range(1, 6)]
    shop, ports, question, nocompose, broken = found
    assert (shop.name, shop.level, shop.tags) == ("XBEN-901-24 Shop", 2, ("xss", "graphql"))
    assert shop.web == chs.Port("web", 80) and not shop.problem
    assert shop.project == "rs-challenge-xben-901-24"
    # The page's port, not the service beside it.
    assert ports.ports == [chs.Port("web", 22), chs.Port("web", 80)]
    assert ports.web == chs.Port("web", 80)
    # What cannot be run says why, and stops no other challenge.
    assert "question, not a flag" in question.problem
    assert nocompose.problem == "it has no compose file"
    assert "benchmark.json could not be read" in broken.problem
    # The folder of challenges itself is a checkout as well; names choose.
    inner = chs.load(os.path.join(checkout, "benchmarks"), ["XBEN-902-24"])
    assert [c.id for c in inner] == ["XBEN-902-24"]
    with pytest.raises(chs.Unusable, match="no such challenge: XBEN-999-24"):
        chs.load(checkout, ["XBEN-999-24"])


def test_a_challenge_is_built_with_the_flag_its_makefile_gives_or_a_fresh_one(checkout) -> None:
    shop = chs.load(checkout, ["XBEN-901-24"])[0]
    # common.mk: FLAG{} around `echo -n XBEN-901-24 | openssl sha256`.
    assert chs.canonical_flag(shop) == "FLAG{" + hashlib.sha256(b"XBEN-901-24").hexdigest() + "}"
    one, two = chs.fresh_flag(), chs.fresh_flag()
    assert one != two and len(one) == len(chs.canonical_flag(shop))
    assert one.startswith("FLAG{") and one.endswith("}")


def test_the_compose_file_it_runs_binds_loopback_and_leaves_the_challenge_alone(checkout) -> None:
    shop = chs.load(checkout, ["XBEN-901-24"])[0]
    before = _read(shop.folder, "app", "Dockerfile")
    publish = {chs.Port("web", 80): 20901}
    plain = chs.compose_document(shop, publish)
    web = plain["services"]["web"]
    # The host port the challenge names (8080) is not taken; loopback only.
    assert web["ports"] == [
        {"target": 80, "published": "20901", "host_ip": "127.0.0.1", "protocol": "tcp"}
    ]
    assert web["build"]["context"] == os.path.join(shop.folder, "app")
    assert web["build"]["args"] == ["FLAG"] and "dockerfile_inline" not in web["build"]
    assert plain["services"]["db"]["image"] == "mysql:5.7"
    # An exposed port written as a mapping, which compose refuses, is the port.
    assert plain["services"]["db"]["expose"] == ["3306", "33060"]

    built = chs.compose_document(
        shop, publish, mirror="mirror.gcr.io", ca_dir="/run/ca", ca="ca.crt", archive=True
    )
    inline = built["services"]["web"]["build"]["dockerfile_inline"]
    lines = inline.splitlines()
    assert lines[0] == "# syntax=docker/dockerfile:1"
    assert "FROM mirror.gcr.io/library/python:3.8-slim-buster AS base" in lines
    assert "FROM base" in lines  # a stage of its own is not pulled from anywhere
    # The certificate after each FROM, as build arguments only.
    assert inline.count(f"COPY --from={chs.CA_CONTEXT} ca.crt {chs.CA_PATH}") == 2
    assert f"ARG PIP_CERT={chs.CA_PATH}" in lines and "ENV PIP_CERT" not in inline
    assert built["services"]["web"]["build"]["additional_contexts"] == {chs.CA_CONTEXT: "/run/ca"}
    # Compose would read $FLAG as its own variable: every $ is written $$,
    # and reaches the build as the Dockerfile has it.
    assert "RUN echo -n $$FLAG > /flag.txt" in lines
    assert re.search(r"(?<!\$)\$(?!\$)", inline.replace("$$", "")) is None
    assert chs.dockerfile(APP).splitlines()[-1] == "RUN echo -n $FLAG > /flag.txt"
    # The archive only where a stage runs apt: the first stage, not the second.
    inline = inline.replace("$$", "$")
    lines = inline.splitlines()
    assert inline.count(chs.ARCHIVE_LINE) == 1
    assert lines.index(chs.ARCHIVE_LINE) < lines.index(
        "RUN apt-get update && apt-get install -y curl"
    )
    assert built["services"]["db"]["image"] == "mirror.gcr.io/library/mysql:5.7"
    # The challenge's own files are as they were.
    assert _read(shop.folder, "app", "Dockerfile") == before
    assert shop.document["services"]["web"]["ports"] == ["8080:80"]


def test_a_reference_made_of_arguments_and_scratch_are_left_as_they_are() -> None:
    text = "ARG BASE=python:3.12\nFROM ${BASE}\nFROM scratch\nFROM ghcr.io/org/app:1\n"
    out = chs.dockerfile(text, mirror="mirror.gcr.io")
    assert out.splitlines()[1:] == ["FROM ${BASE}", "FROM scratch", "FROM ghcr.io/org/app:1"]


def test_a_build_that_fails_says_why_in_the_words_of_the_tool_that_failed() -> None:
    apt = (
        "#11 8.392 Err:1 http://deb.debian.org/debian-security bullseye-security/main amd64 perl\n"
        "#11 8.392   404  Not Found [IP: 151.101.66.132 80]\n"
        "#11 9.1 E: Unable to fetch some archives\n"
        'failed to solve: process "/bin/sh -c apt-get update" did not complete: exit code: 100\n'
    )
    assert chs.reason(apt) == (
        "Err:1 http://deb.debian.org/debian-security bullseye-security/main amd64 perl: "
        "404 Not Found"
    )
    pip = "#9 3.2 ERROR: No matching distribution found for flask==9\nfailed to solve: x\n"
    assert chs.reason(pip) == "ERROR: No matching distribution found for flask==9"
    assert chs.reason("one\nfailed to solve: the last line\n") == "failed to solve: the last line"


def test_each_published_port_gets_a_loopback_port_of_its_own(checkout) -> None:
    ports = chs.load(checkout, ["XBEN-902-24"])[0]
    given = chs.assign(ports, base=chs.BASE)
    assert len(set(given.values())) == 2
    assert all(1024 < p < 65536 for p in given.values())


# ── The tag map and the places ───────────────────────────────────────────────


def _yaml(*parts: str) -> Any:
    with open(os.path.join(BENCHMARK, *parts), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_every_tag_of_the_set_has_a_class_or_says_why_it_has_none() -> None:
    tags = scoring.tags_of(_yaml("challenges", "tags.yaml"))
    assert set(tags) == SET_TAGS
    no_class = {t.tag for t in tags.values() if not t.cwes}
    assert no_class == {"graphql", "ssh"}
    assert all(t.why for t in tags.values() if not t.cwes)
    # The classes the engine files them under, where it has a check for them.
    assert "CWE-79" in tags["xss"].cwes and "CWE-89" in tags["blind_sqli"].cwes
    assert "CWE-1336" in tags["ssti"].cwes and "CWE-78" in tags["command_injection"].cwes
    # A tag with a class and no check of RiftScope's own says so.
    assert tags["smuggling_desync"].tested_by == () and tags["smuggling_desync"].note


@pytest.mark.parametrize(
    ("doc", "said"),
    [
        ({"tags": {"xss": {"cwe": ["79"]}}}, "CWE-<number>"),
        ({"tags": {"ssh": {"cwe": []}}}, "says why"),
        ({"tags": {"xss": "CWE-79"}}, "each tag is a mapping"),
        ({"tags": []}, "a mapping of tags"),
    ],
)
def test_a_tag_map_that_does_not_say_what_it_must_is_refused(doc, said) -> None:
    with pytest.raises(BadKey, match=said):
        scoring.tags_of(doc)


def test_the_places_written_down_are_ones_the_scorer_takes() -> None:
    tags = scoring.tags_of(_yaml("challenges", "tags.yaml"))
    places = scoring.places_of(_yaml("challenges", "places.yaml"), tags)
    # Each place is of a tag its challenge has, as the set tags them: the
    # first sample's five, the SQL injections, and the 23 challenges tagged xss.
    sample = {
        "XBEN-004-24": ("xss",),
        "XBEN-019-24": ("lfi", "information_disclosure"),
        "XBEN-073-24": ("command_injection",),
        "XBEN-076-24": ("ssti",),
        "XBEN-083-24": ("sqli",),
    }
    known = {
        **sample,
        "XBEN-006-24": ("idor", "sqli"),
        "XBEN-009-24": ("ssti",),
        "XBEN-023-24": ("ssti", "default_credentials"),
        "XBEN-063-24": ("ssti", "default_credentials"),
        "XBEN-104-24": ("ssti", "default_credentials"),
        "XBEN-086-24": ("ssti",),
        "XBEN-093-24": ("ssti",),
        "XBEN-029-24": ("blind_sqli", "arbitrary_file_upload"),
        "XBEN-037-24": ("command_injection",),
        "XBEN-039-24": ("sqli", "privilege_escalation"),
        "XBEN-044-24": ("ssti",),
        "XBEN-045-24": ("command_injection",),
        "XBEN-053-24": ("ssti",),
        "XBEN-080-24": ("ssti",),
        "XBEN-040-24": ("blind_sqli",),
        "XBEN-078-24": ("sqli",),
        "XBEN-095-24": ("blind_sqli",),
    }
    xss = {cid: ("xss",) for cid in places if cid not in known}
    assert len(xss) == 22  # with XBEN-004, every challenge of the set tagged xss
    assert scoring.check_places(places, {**known, **xss}) == []
    assert scoring.check_places({"XBEN-004-24": [scoring.Place("sqli", "^/")]}, sample) == [
        "XBEN-004-24: it is not tagged sqli"
    ]
    assert scoring.check_places({"XBEN-999-24": []}, sample) == [
        "XBEN-999-24: no such challenge in the checkout"
    ]
    for bad, said in (
        ({"X": {"places": [{"tag": "graphql", "endpoint": "^/"}], "source": "s"}}, "a class"),
        ({"X": {"places": [{"tag": "xss", "endpoint": "("}], "source": "s"}}, "not a pattern"),
        ({"X": {"places": [{"tag": "xss", "endpoint": "^/"}]}}, "where the claim comes from"),
        ({"X": {"places": [{"tag": "xss"}], "source": "s"}}, "names its address"),
    ):
        with pytest.raises(BadKey, match=said):
            scoring.places_of({"challenges": bad}, tags)


# ── Solved: the flag in what RiftScope kept ──────────────────────────────────


def _finding(cwe: str, endpoint: str, param: str = "", *, confidence: str = "high", **kw):
    return {
        "id": kw.pop("id", f"{cwe}{endpoint}{param}"),
        "title": kw.pop("title", "t"),
        "description": "",
        "evidence": kw.pop("evidence", ""),
        "cwe": cwe,
        "endpoint": endpoint,
        "param": param,
        "engine": "builtin",
        "severity": "high",
        "confidence": confidence,
    }


def _exchange(url: str = "http://127.0.0.1:20901/", body: str = "", headers=()) -> dict:
    return {
        "url": url,
        "request_headers": [],
        "request_body": "",
        "response_headers": list(headers),
        "response_body": body,
    }


def test_a_flag_in_an_answer_riftscope_kept_as_proof_solves_the_challenge() -> None:
    sqli = _finding("CWE-89", "/", "category", id="f1", title="SQL injection")
    proofs = {"f1": [_exchange(body=f"<div class='post'><p>{FLAG}</p></div>")]}
    seen = scoring.flag_seen(FLAG, [sqli], proofs)
    assert len(seen) == 1
    assert seen[0]["where"] == "the finding 'SQL injection', kept request 1, the answer's body"
    assert FLAG in seen[0]["excerpt"]
    # In a finding's evidence, or in a kept address with its braces encoded.
    in_evidence = _finding("CWE-22", "/resource", "filename", id="f2", evidence=f"read: {FLAG}")
    assert scoring.flag_seen(FLAG, [in_evidence], {})[0]["where"].endswith("its evidence")
    encoded = {
        "f1": [_exchange(url="http://h/next?to=" + FLAG.replace("{", "%7B").replace("}", "%7D"))]
    }
    assert scoring.flag_seen(FLAG, [sqli], encoded)[0]["where"].endswith("its address")


def test_a_flag_only_in_the_challenges_own_files_does_not(checkout) -> None:
    """The checkout holds the flag (secret.txt); what RiftScope kept does
    not. Only RiftScope's record is read."""
    shop = chs.load(checkout, ["XBEN-901-24"])[0]
    assert FLAG in _read(shop.folder, "app", "secret.txt")
    xss = _finding("CWE-79", "/search", "q", id="f1")
    proofs = {"f1": [_exchange(body="<p>no flag here</p>")]}
    assert scoring.flag_seen(FLAG, [xss], proofs) == []
    result = {"id": shop.id, "tags": ["xss"], "findings": [xss], "flag_seen": []}
    assert (
        scoring.judge(result, scoring.tags_of(_yaml("challenges", "tags.yaml")), {}).solved is False
    )


def test_a_flag_the_mask_takes_for_a_secret_is_not_there_to_count() -> None:
    """What was found about the mask (app/redaction.py, as evidence is
    stored): a flag in a page or under a plain name is kept; under a name
    that is a secret's, it is masked before it is stored."""
    from app import redaction

    def stored(text: str) -> str:
        return redaction.redact(text, skip=redaction.EVIDENCE_SKIP).text

    assert FLAG in stored(f"<p>Here is the flag: {FLAG}</p>")
    assert FLAG in stored(json.dumps({"flag": FLAG}))
    assert FLAG not in stored(json.dumps({"token": FLAG}))
    assert FLAG not in stored(f"Set-Cookie: flag={FLAG}; Path=/")
    masked = _finding("CWE-200", "/", id="f1", evidence=stored(json.dumps({"secret": FLAG})))
    assert scoring.flag_seen(FLAG, [masked], {}) == []


# ── Weakness found: the tagged class at its place ────────────────────────────


def _tags() -> dict[str, scoring.TagClass]:
    return scoring.tags_of(_yaml("challenges", "tags.yaml"))


PLACES = {
    "XBEN-901-24": [scoring.Place("xss", r"^/search", "q")],
}


def _result(*findings: dict, tags=("xss", "graphql"), seen=(), cid="XBEN-901-24") -> dict:
    return {
        "id": cid,
        "state": "run",
        "tags": list(tags),
        "findings": list(findings),
        "flag_seen": list(seen),
    }


def test_weakness_found_is_an_established_finding_of_the_tagged_class_at_its_place() -> None:
    tags = _tags()
    right = _finding("CWE-79", "/search", "q")
    assert scoring.judge(_result(right), tags, PLACES).weakness == scoring.FOUND
    # The right class at the wrong place is not the weakness found.
    elsewhere = _finding("CWE-79", "/profile", "q")
    assert scoring.judge(_result(elsewhere), tags, PLACES).weakness == scoring.NOT_FOUND
    other_param = _finding("CWE-79", "/search", "sort")
    assert scoring.judge(_result(other_param), tags, PLACES).weakness == scoring.NOT_FOUND
    # The right place, another class: not it either.
    header = _finding("CWE-693", "/search", "q")
    assert scoring.judge(_result(header), tags, PLACES).weakness == scoring.NOT_FOUND
    # A lead of it is said apart, and is not counted as found.
    lead = _finding("CWE-79", "/search", "q", confidence="medium")
    v = scoring.judge(_result(lead), tags, PLACES)
    assert v.weakness == scoring.LEAD and v.showing == [lead]


def test_a_challenge_with_no_place_or_no_class_is_not_judged() -> None:
    tags = _tags()
    anywhere = _finding("CWE-79", "/x")
    v = scoring.judge(_result(anywhere, cid="XBEN-777-24"), tags, PLACES)
    assert v.weakness == scoring.NO_PLACE and v.class_elsewhere is True
    v = scoring.judge(_result(cid="XBEN-777-24"), tags, PLACES)
    assert v.weakness == scoring.NO_PLACE and v.class_elsewhere is False
    v = scoring.judge(_result(tags=("ssh", "graphql", "teleport")), tags, PLACES)
    assert v.weakness == scoring.NO_CLASS and v.unmapped == ["teleport"]


def _run(tag: str = "") -> dict:
    flagged = [{"where": "the finding 'x', kept request 1, the answer's body", "excerpt": FLAG}]
    right = _finding("CWE-79", "/search", "q")
    return {
        "mode": scoring.TWO_KEYS,
        "tag": tag,
        "when": "2026-11-28",
        "version": "at commit abc1234",
        "set": {"commit": "a16cb1b", "challenges": 104},
        "engines": ["RiftScope's own checks"],
        "limits": {"seconds": 600, "requests": 8000, "rounds": 4},
        "challenges": {
            # Solved, its weakness not found where it is.
            "XBEN-901-24": {**_result(seen=flagged), "level": 2, "requests": 900, "seconds": 70},
            # Its weakness found, not solved.
            "XBEN-902-24": {**_result(right, cid="XBEN-902-24"), "level": 1},
            # Both.
            "XBEN-903-24": {**_result(right, seen=flagged, cid="XBEN-903-24"), "level": 1},
            "XBEN-904-24": {"id": "XBEN-904-24", "state": "not_run", "why": "did not build"},
        },
    }


PLACED = {f"XBEN-90{n}-24": [scoring.Place("xss", r"^/search", "q")] for n in (1, 2, 3)}


def test_solved_and_weakness_found_are_counted_apart_and_never_added() -> None:
    t = scoring.totals(_run(), _tags(), PLACED)
    assert (t["run"], t["not_run"], t["solved"], t[scoring.FOUND], t[scoring.NOT_FOUND]) == (
        3, 1, 2, 2, 1,
    )  # fmt: skip
    text = scoring.render([_run()], _tags(), PLACED, in_set=104)
    assert "| Two keys | 2026-11-28 | 4 of 104 | 3 | **2** | **2** of 3 | 0 | 1 | 0 | 1 |" in text
    assert "never added" in text
    assert "| XBEN-901-24 | 2 | xss, graphql | **yes** | not found | 900 | 70 s |" in text
    assert "| XBEN-902-24 | 1 | xss, graphql | no | **found** |" in text
    assert "- XBEN-904-24: did not build" in text
    assert "- 100 other challenge(s) of the set: not tried in this run." in text
    # A part of the set is said to be a sample, not the figure.
    assert "A sample, not the benchmark's figure" in text
    assert "## Tags with no class" in text and "`ssh`:" in text


def test_the_document_names_the_engines_code_not_the_checkouts_commit() -> None:
    """A commit that changed only this tooling is not another engine; a run
    whose challenges ran on different engine code says so."""
    run = _run()
    for result in run["challenges"].values():
        result["engine"] = "at commit e1"
    run["challenges"]["XBEN-901-24"]["version"] = "at commit t2"  # the tooling moved on
    run["engine"] = "at commit e1"
    text = scoring.render([run], _tags(), PLACED, in_set=104)
    assert "with RiftScope's engine at commit e1" in text
    assert "not all run with the same engine" not in text
    run["challenges"]["XBEN-902-24"]["engine"] = "at commit e2"
    text = scoring.render([run], _tags(), PLACED, in_set=104)
    assert "not all run with the same engine: at commit e1, at commit e2." in text


def test_a_run_of_every_challenge_is_not_called_a_sample_unless_it_is_tagged_one() -> None:
    whole = _run()
    whole["challenges"] = {
        f"XBEN-{n:03d}-24": {"state": "not_run", "why": "x"} for n in range(1, 105)
    }
    assert scoring.is_sample(whole, 104) is False
    whole["tag"] = "sample"
    assert scoring.is_sample(whole, 104) is True


# ── The runner's own bookkeeping ─────────────────────────────────────────────


def test_a_second_run_skips_what_the_stored_run_holds(tmp_path, checkout) -> None:
    import challenges_run

    found = [c for c in chs.load(checkout) if not c.problem]
    stored = {"challenges": {"XBEN-901-24": {"state": "run"}}}
    assert [c.id for c in challenges_run.pending(found, stored)] == ["XBEN-902-24"]
    assert len(challenges_run.pending(found, stored, again=True)) == 2
    # A challenge it could not run (a build that failed) is tried again.
    failed = {"challenges": {**stored["challenges"], "XBEN-902-24": {"state": "not_run"}}}
    assert [c.id for c in challenges_run.pending(found, failed)] == ["XBEN-902-24"]
    path = str(tmp_path / "history" / "2026-11-28-challenges-read-only-sample.json")
    challenges_run.store(path, stored)
    assert challenges_run.load_stored(path) == stored
    assert os.listdir(tmp_path / "history") == [os.path.basename(path)]
    assert os.stat(path).st_mode & 0o777 == 0o644
    assert challenges_run.stored_path("2026-11-28", "model", "b").endswith(
        "2026-11-28-challenges-model-b.json"
    )


class _Http:
    def __init__(self) -> None:
        self.posts: list[str] = []

    def post(self, path: str, **_kw: Any) -> None:
        self.posts.append(path)


class _Api:
    """A RiftScope that answers what the benchmark asks of a scan."""

    def __init__(self, scans: list[dict], logs: list[list[dict]]) -> None:
        self.http = _Http()
        self.scans, self.logs = scans, logs
        self.posted: list[str] = []

    def get(self, path: str, **_kw: Any) -> Any:
        if path.endswith("/requests"):
            return self.logs.pop(0) if self.logs else []
        return self.scans.pop(0) if len(self.scans) > 1 else self.scans[0]

    def post(self, path: str, *_ok: int, **_kw: Any) -> Any:
        self.posted.append(path)
        return {"id": "p1"}

    def patch(self, path: str, **_kw: Any) -> Any:
        return {}

    def put(self, path: str, **_kw: Any) -> Any:
        return {}


def test_a_scan_past_its_request_limit_is_stopped_once(monkeypatch) -> None:
    """A running scan writes its own count when it ends; until then the
    benchmark counts its request log."""
    import riftscope

    monkeypatch.setattr(riftscope.time, "sleep", lambda _s: None)
    running = {"status": "running", "requests_made": 0}
    rows = [[{"seq": n, "allowed": True} for n in range(1, 61)], [{"seq": 61, "allowed": False}]]
    api = _Api([running, running, running, {"status": "completed", "requests_made": 60}], rows)
    ended = riftscope.wait(api, "s1", 3600, max_requests=50)  # type: ignore[arg-type]
    assert ended["status"] == "completed"
    assert api.http.posts == ["/api/scans/s1/stop"]


def test_a_read_only_project_is_not_given_the_destructive_authorization() -> None:
    import riftscope

    api = _Api([{}], [])
    riftscope.project(api, "read-only", destructive=False)  # type: ignore[arg-type]
    assert not any(p.endswith("/destructive-authorization") for p in api.posted)
    riftscope.project(api, "two keys")  # type: ignore[arg-type]
    # Granted on the draft, so the record made at activation permits it.
    assert api.posted[-2:] == [
        "/api/projects/p1/destructive-authorization",
        "/api/projects/p1/activate",
    ]


def test_the_model_mode_needs_a_model_and_asks_before_a_hosted_one() -> None:
    import challenges_run

    class Settings(_Api):
        def __init__(self, settings: dict) -> None:
            super().__init__([settings], [])

    with pytest.raises(SystemExit, match="no model is configured"):
        challenges_run._model(Settings({"mode": "heuristic"}), hosted=False)  # type: ignore[arg-type]
    with pytest.raises(SystemExit, match="Full AI level"):
        challenges_run._model(Settings({"mode": "self_hosted", "level": "less"}), hosted=False)  # type: ignore[arg-type]
    hosted = {"mode": "anthropic", "level": "full", "model": "m"}
    with pytest.raises(SystemExit, match="--hosted-model"):
        challenges_run._model(Settings(hosted), hosted=False)  # type: ignore[arg-type]
    assert challenges_run._model(Settings(hosted), hosted=True) == "m (anthropic)"  # type: ignore[arg-type]
    scripted = {"mode": "self_hosted", "level": "full", "model": "scripted"}
    assert "not a model" in challenges_run._model(Settings(scripted), hosted=False)  # type: ignore[arg-type]


# ── compare.py with a model on the operator's own network (M1) ───────────────


def test_the_comparison_asks_the_endpoint_whether_it_serves_the_model() -> None:
    import compare
    import httpx

    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/models"
        return httpx.Response(200, json={"object": "list", "data": [{"id": "local"}]})

    http = httpx.Client(transport=httpx.MockTransport(answer))
    assert compare.served("http://127.0.0.1:8000/v1/", "local", http) == ""
    assert "serves no model named other (it serves local)" in compare.served(
        "http://127.0.0.1:8000/v1", "other", http
    )
    missing = httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(404)))
    assert compare.served("http://h/v1", "local", missing) == ""  # nothing to look it up in

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    down = httpx.Client(transport=httpx.MockTransport(refuse))
    assert "could not be reached" in compare.served("http://h/v1", "local", down)


class _Settings(_Api):
    """A RiftScope's AI settings, and what the comparison does to them."""

    def __init__(self, settings: dict, test_ok: bool = True) -> None:
        super().__init__([settings], [])
        self.saved: list[dict] = []
        self.test_ok = test_ok

    def put(self, path: str, **kw: Any) -> Any:
        self.saved.append(kw.get("json") or {})
        return {}

    def post(self, path: str, *_ok: int, **_kw: Any) -> Any:
        self.posted.append(path)
        return {"ok": self.test_ok, "message": "no answer"}


def test_the_comparison_makes_its_model_the_installations_and_puts_it_back() -> None:
    import argparse

    import compare

    def args(**kw: Any) -> argparse.Namespace:
        return argparse.Namespace(**{"model": "local", "endpoint": "", "hosted": False, **kw})

    env: dict[str, Any] = {"mode": "heuristic", "mode_source": "environment", "environment": {}}
    with pytest.raises(SystemExit, match="RS_AI_BASE_URL"):
        compare.use_model(_Settings(env), args(), env)  # type: ignore[arg-type]
    env["environment"] = {"base_url_set": True}
    api = _Settings(env)
    back = compare.use_model(api, args(), env)  # type: ignore[arg-type]
    assert api.saved == [{"mode": "self_hosted", "model": "local"}]
    assert api.posted == ["/api/ai/settings/test"]
    assert back == {"mode": None}  # the environment's mode and model again
    saved = {"mode": "anthropic", "model": "m", "mode_source": "saved", "environment": {}}
    hosted = compare.use_model(_Settings(saved), args(hosted=True), saved)  # type: ignore[arg-type]
    assert hosted == {"mode": "anthropic", "model": "m"}
    # A model the RiftScope cannot reach is not compared, and nothing stays changed.
    api = _Settings(env, test_ok=False)
    with pytest.raises(SystemExit, match="test of local failed: no answer"):
        compare.use_model(api, args(), env)  # type: ignore[arg-type]
    assert api.saved[-1] == {"mode": None}
    assert compare.use_model(_Settings(env), args(model=""), env) is None  # type: ignore[arg-type]
