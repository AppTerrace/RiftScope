"""The ZAP engine: the plan ZAP is given, the options it is started with, its
report read as findings, and the planner's opt-in. ZAP itself is never run
here — a script stands in for it (CI runs the real one in the worker image,
see .github/smoke-zap)."""

import html
import json
import os
import stat
import time
from types import SimpleNamespace
from urllib.parse import quote, urlsplit

import yaml

from app.config import get_settings
from app.enums import Confidence, ScanEngine, ScanIntensity, ScanProfile, Severity
from app.enums import TestClass as _TC
from app.models import Target
from app.scanning import engines, zap
from app.scanning.engines import ZapEngine
from app.scanning.planner import build_plan
from app.scanning.runner import zap_rate_for
from app.scanning.settings import ScanSettings
from tests.stored_diagnostics import stored_diagnostics

PROXY = "http://127.0.0.1:9911"

REPORT = {
    "@programName": "ZAP",
    "@version": "2.17.0",
    "site": [
        {
            "@name": "https://app.example",
            "@host": "app.example",
            "@port": "443",
            "@ssl": "true",
            "alerts": [
                {
                    "pluginid": "10038",
                    "alertRef": "10038-1",
                    "alert": "Content Security Policy (CSP) Header Not Set",
                    "name": "Content Security Policy (CSP) Header Not Set",
                    "riskcode": "2",
                    "confidence": "3",
                    "riskdesc": "Medium (High)",
                    "desc": "<p>Content Security Policy is an added layer of security.</p>"
                    "<p>It helps to detect and mitigate certain attacks.</p>",
                    "instances": [
                        {
                            "id": "3",
                            "uri": "https://app.example/account/settings",
                            "method": "GET",
                            "param": "",
                            "attack": "",
                            "evidence": "",
                            "otherinfo": "",
                        },
                        {
                            "id": "1",
                            "uri": "https://app.example/",
                            "method": "GET",
                            "param": "",
                            "attack": "",
                            "evidence": "",
                            "otherinfo": "",
                        },
                    ],
                    "count": "2",
                    "systemic": True,
                    "solution": "<p>Set the Content-Security-Policy header.</p>",
                    "otherinfo": "",
                    "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP</p>"
                    "<p>https://www.w3.org/TR/CSP/</p>",
                    "cweid": "693",
                    "wascid": "15",
                    "sourceid": "1",
                },
                {
                    "pluginid": "10010",
                    "alertRef": "10010",
                    "name": "Cookie No HttpOnly Flag",
                    "riskcode": "1",
                    "confidence": "2",
                    "desc": "<p>A cookie has been set without the HttpOnly flag.</p>",
                    "instances": [
                        {
                            "uri": "https://app.example/login?next=%2F",
                            "method": "GET",
                            "param": "session",
                            "evidence": "Set-Cookie: session",
                        }
                    ],
                    "count": "1",
                    "solution": "<p>Ensure that the HttpOnly flag is set for all cookies.</p>",
                    "reference": "<p>https://owasp.org/www-community/HttpOnly</p>",
                    "cweid": "1004",
                },
                {
                    # ZAP's own verdict: not worth reporting.
                    "pluginid": "10027",
                    "alertRef": "10027",
                    "name": "Information Disclosure - Suspicious Comments",
                    "riskcode": "0",
                    "confidence": "0",
                    "desc": "<p>x</p>",
                    "instances": [{"uri": "https://app.example/app.js", "method": "GET"}],
                    "cweid": "615",
                },
                {
                    "pluginid": "10109",
                    "alertRef": "10109",
                    "name": "Modern Web Application",
                    "riskcode": "0",
                    "confidence": "2",
                    "desc": "<p>The application appears to be a modern web application.</p>",
                    "instances": [
                        {"uri": f"https://app.example/p/{n}", "method": "GET"} for n in range(14)
                    ],
                    "count": "14",
                    "solution": "",
                    "reference": "",
                    "cweid": "-1",
                },
            ],
        },
        {
            # The same rule on the site's other scheme: one finding, not two.
            "@name": "http://app.example",
            "alerts": [
                {
                    "pluginid": "10038",
                    "alertRef": "10038-1",
                    "name": "Content Security Policy (CSP) Header Not Set",
                    "riskcode": "2",
                    "confidence": "3",
                    "instances": [{"uri": "http://app.example/robots.txt", "method": "GET"}],
                    "cweid": "693",
                }
            ],
        },
    ],
}


# ── The plan ─────────────────────────────────────────────────────────────────


def test_the_context_is_the_target_and_nothing_beside_it() -> None:
    # A default port in a context URL matches nothing; no path would also take
    # in every host whose name merely starts the same way.
    assert zap.context_url("https://app.example") == "https://app.example/"
    assert zap.context_url("https://App.Example:443/") == "https://app.example/"
    assert zap.context_url("http://app.example:80/shop") == "http://app.example/shop"
    assert zap.context_url("http://app.example:8080") == "http://app.example:8080/"
    assert zap.context_url("http://[::1]:8080/x") == "http://[::1]:8080/x"


def test_a_whole_target_is_spidered_get_only_and_read_passively() -> None:
    plan = zap.build_plan(
        "https://app.example",
        report_dir="/work",
        limit=900,
        excluded_paths=("/admin/", "/a.b"),
        user_agent="RiftScope/1.0 (+assessment)",
    )
    assert yaml.safe_load(yaml.safe_dump(plan)) == plan  # it is plain YAML
    context = plan["env"]["contexts"][0]
    assert context["urls"] == ["https://app.example/"]
    # The target's own first, then the links named for an action
    # (tests/test_zap_spider_actions.py).
    assert context["excludePaths"] == [
        "https?://[^/]+/admin/.*",
        r"https?://[^/]+/a\.b.*",
        *zap.action_patterns(),
    ]
    assert plan["env"]["parameters"]["failOnWarning"] is False
    kinds = [job["type"] for job in plan["jobs"]]
    # No active-scan job, in any plan: ZAP sends no attack request.
    assert kinds == ["passiveScan-config", "spider", "passiveScan-wait", "report"]
    spider = plan["jobs"][1]["parameters"]
    assert spider["url"] == "https://app.example/" and spider["context"] == "target"
    assert spider["postForm"] is False and spider["logoutAvoidance"] is True
    assert spider["userAgent"] == "RiftScope/1.0 (+assessment)"
    # The spider and the wait for the passive scanner end inside the limit.
    wait = plan["jobs"][2]["parameters"]["maxDuration"]
    assert (spider["maxDuration"], wait) == (8, 3) and (8 + 3) * 60 < 900
    assert plan["jobs"][0]["parameters"]["scanOnlyInScope"] is True
    report = plan["jobs"][3]["parameters"]
    assert report["template"] == "traditional-json-plus" and report["reportDir"] == "/work"
    assert report["reportFile"] == zap.REPORT_NAME


def test_the_shortest_limit_still_leaves_time_for_the_report() -> None:
    least = ScanSettings.model_fields["zap_timeout_seconds"].metadata[0].ge
    spider, wait = zap.durations(least)
    assert (spider, wait) == (1, 1) and (spider + wait) * 60 < least


def test_a_scoped_scan_requests_its_functions_and_does_not_spider() -> None:
    plan = zap.build_plan(
        "https://app.example/",
        report_dir="/work",
        limit=900,
        urls=[
            "https://app.example/api/users",
            "https://app.example/admin/x",
            "https://app.example/",
        ],
        excluded_paths=("/admin/",),
        auth_headers={"Authorization": "Bearer t0ken", "X-Tenant": "7"},
    )
    kinds = [job["type"] for job in plan["jobs"]]
    assert kinds == [
        "passiveScan-config",
        "replacer",
        "requestor",
        "requestor",
        "passiveScan-wait",
        "report",
    ]
    # One job per address (a failed request ends its job), GET, and never an
    # excluded path.
    requested = [job["requests"] for job in plan["jobs"] if job["type"] == "requestor"]
    assert requested == [
        [{"url": "https://app.example/", "method": "GET"}],
        [{"url": "https://app.example/api/users", "method": "GET"}],
    ]
    rules = plan["jobs"][1]["rules"]
    assert [(r["matchType"], r["matchString"], r["replacementString"]) for r in rules] == [
        ("req_header", "Authorization", "Bearer t0ken"),
        ("req_header", "X-Tenant", "7"),
    ]
    # …on requests to the target's own origin, and on no other.
    assert {r["url"] for r in rules} == {zap.origin_pattern("https://app.example/")}
    assert all(r["matchRegex"] is False for r in rules)


def test_zap_is_started_silent_proxied_and_rate_limited() -> None:
    args = zap.config_args(PROXY, port=18080, user_agent="RiftScope/1.0 (a=b, c)", rate_limit=4)
    pairs = dict(a.split("=", 1) for a in args[1::2])
    assert args[0::2] == ["-config"] * len(pairs)
    assert pairs["network.connection.httpProxy.enabled"] == "true"
    assert pairs["network.connection.httpProxy.host"] == "127.0.0.1"
    assert pairs["network.connection.httpProxy.port"] == "9911"
    # Nothing is excluded from the proxy, and ZAP's own port is this run's alone.
    assert not any("exclusion" in key or "socks" in key.lower() for key in pairs)
    assert pairs["network.localServers.mainProxy.port"] == "18080"
    assert pairs["network.localServers.mainProxy.address"] == "127.0.0.1"
    assert pairs["network.connection.defaultUserAgent"] == "RiftScope/1.0 (a=b, c)"
    rule = "network.ratelimit.rules.rule(0)."
    assert pairs[rule + "reqsPerSec"] == "4" and pairs[rule + "matchStr"] == ".*"
    assert pairs[rule + "regex"] == "true" and pairs[rule + "groupBy"] == "RULE"
    assert not any("ratelimit" in a for a in zap.config_args(PROXY, port=1))

    command = ZapEngine().command(PROXY, "/work/home", "/work/plan.yaml", port=18080)
    assert command[1:5] == ["-cmd", "-silent", "-dir", "/work/home"]
    assert command[-2:] == ["-autorun", "/work/plan.yaml"]
    assert "-daemon" not in command
    assert zap.free_port() > 1024


def test_the_plans_rate_is_zaps_rate_and_never_under_one() -> None:
    assert [zap_rate_for(r) for r in (0.2, 1, 2.9, 8)] == [1, 1, 2, 8]


# ── The report ───────────────────────────────────────────────────────────────


def test_an_alert_rule_is_one_finding_with_where_it_fired() -> None:
    found = {f.title: f for f in zap.parse_report(json.dumps(REPORT))}
    # What ZAP itself marks a false positive is left out — and what it rates
    # as information and no risk is not a finding either: it is listed.
    assert sorted(found) == [
        "Content Security Policy (CSP) Header Not Set",
        "Cookie No HttpOnly Flag",
    ]
    assert zap.noted(json.dumps(REPORT)) == ["Modern Web Application (14)"]
    assert zap.noted("") == zap.noted("<html>") == []
    csp = found["Content Security Policy (CSP) Header Not Set"]
    assert csp.engine == ScanEngine.ZAP and csp.severity == Severity.MEDIUM
    assert csp.confidence == Confidence.HIGH and csp.cwe == "CWE-693"
    # The shortest path it fired on, on either scheme; the rule tells it apart.
    assert csp.endpoint == "/" and csp.param == "zap-10038-1"
    assert csp.description == (
        "Content Security Policy is an added layer of security.\n"
        "It helps to detect and mitigate certain attacks."
    )
    assert csp.remediation == "Set the Content-Security-Policy header."
    assert csp.references == [
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        "https://www.w3.org/TR/CSP/",
    ]
    assert csp.evidence.splitlines() == [
        "GET https://app.example/account/settings",
        "GET https://app.example/",
        "GET http://app.example/robots.txt",
    ]
    cookie = found["Cookie No HttpOnly Flag"]
    assert cookie.severity == Severity.LOW and cookie.confidence == Confidence.MEDIUM
    assert cookie.endpoint == "/login?next=%2F" and cookie.cwe == "CWE-1004"
    assert cookie.evidence == (
        "GET https://app.example/login?next=%2F [session] — Set-Cookie: session"
    )


def test_a_report_that_is_not_one_gives_nothing() -> None:
    assert zap.parse_report("") == zap.parse_report("<html>") == []
    assert zap.parse_report("[]") == zap.parse_report('{"site": null}') == []
    assert zap.parse_report('{"site": [{"alerts": [{"confidence": "2"}, 7]}, "x"]}') == []
    # One site, written as an object rather than a list of one.
    one = {"site": {"alerts": [REPORT["site"][0]["alerts"][1]]}}
    assert [f.title for f in zap.parse_report(json.dumps(one))] == ["Cookie No HttpOnly Flag"]


def test_what_zap_said_is_read_for_the_reason_and_the_count() -> None:
    out = (
        "Job spider started\nJob spider found 12 URLs\nJob spider finished, time taken: 00:00:03\n"
    )
    assert zap.urls_found(out) == 12 and zap.urls_found("nothing") is None
    assert zap.error_line(
        out + "Job report error: Unknown template\nAutomation plan failed!\n"
    ) == ("Automation plan failed!")
    assert zap.error_line("a\nb\n") == "b" and zap.error_line(" \n") == "no output"


# ── The run ──────────────────────────────────────────────────────────────────


def _stand_in(tmp_path, monkeypatch, body: str) -> str:
    """A script in ZAP's place. It gets ZAP's arguments; ``$plan`` is the plan
    it was given and the working directory is where the report belongs."""
    script = tmp_path / "zap.sh"
    script.write_text(
        "#!/bin/sh\n"
        f'env > "{tmp_path}/env"\n'
        f'echo "$@" > "{tmp_path}/args"\n'
        'for a in "$@"; do plan=$a; done\n'
        f'cp "$plan" "{tmp_path}/plan.yaml"\n' + body
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    (tmp_path / "report.json").write_text(json.dumps(REPORT))
    monkeypatch.setattr(get_settings(), "zap_path", str(script))
    return str(script)


def test_run_unavailable_without_zap(monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "zap_path", "no-such-zap.sh")
    assert engines.zap_available() is False
    result = ZapEngine().run("http://t/", PROXY)
    assert result.available is False and "not installed" in result.detail


def test_a_run_gives_zap_its_plan_and_reads_its_report(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("RS_SECRET_KEY", "not-for-zap")
    _stand_in(
        tmp_path,
        monkeypatch,
        'echo "Job spider found 12 URLs"\n'
        f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\n',
    )
    assert engines.zap_available() is True
    result = ZapEngine().run(
        "https://app.example",
        PROXY,
        timeout=600,
        rate_limit=3,
        excluded_paths=("/admin/",),
        user_agent="RiftScope/1.0",
        auth_headers={"Cookie": "sid=abc"},
    )
    assert result.available is True and result.timed_out is False
    assert len(result.findings) == 2 and result.detail == "the spider found 12 URLs"
    assert {f.engine for f in result.findings} == {ScanEngine.ZAP}

    args = (tmp_path / "args").read_text().split()
    assert args[:3] == ["-cmd", "-silent", "-dir"] and args[-2] == "-autorun"
    assert "network.connection.httpProxy.port=9911" in args
    assert "network.ratelimit.rules.rule(0).reqsPerSec=3" in args
    plan = yaml.safe_load((tmp_path / "plan.yaml").read_text())
    assert plan["env"]["contexts"][0]["excludePaths"][:1] == ["https?://[^/]+/admin/.*"]
    assert plan["jobs"][1]["rules"][0]["replacementString"] == "sid=abc"
    assert plan["jobs"][2]["parameters"]["maxDuration"] == 5  # of a 10 minute limit

    # ZAP reads what the target sends: it has nothing of this process's
    # environment, a home of its own, and a JVM told where that home is.
    env = dict(line.split("=", 1) for line in (tmp_path / "env").read_text().splitlines())
    assert "RS_SECRET_KEY" not in env and "RS_DATABASE_URL" not in env
    home = env["HOME"]
    assert args[3] == home and f"-Duser.home={home}" in env["_JAVA_OPTIONS"]
    assert f"-Xmx{get_settings().zap_memory_mb}m" in env["_JAVA_OPTIONS"]
    # The run's directory — plan, session, report — is gone with it.
    assert not os.path.exists(os.path.dirname(home))


def test_a_scoped_run_says_what_it_requested(tmp_path, monkeypatch) -> None:
    _stand_in(tmp_path, monkeypatch, f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\n')
    result = ZapEngine().run(
        "https://app.example/", PROXY, urls=["https://app.example/api/a", "https://app.example/"]
    )
    assert result.detail == "2 addresses requested and read"
    plan = yaml.safe_load((tmp_path / "plan.yaml").read_text())
    assert "spider" not in [job["type"] for job in plan["jobs"]]


def test_a_plan_that_fails_is_an_engine_that_did_not_finish(tmp_path, monkeypatch) -> None:
    from app.scanning.runner import _engine_partial_reason, _engine_ran_fully

    _stand_in(tmp_path, monkeypatch, 'echo "Job spider error: no route" >&2\nexit 1\n')
    result = ZapEngine().run("https://app.example", PROXY)
    assert result.findings == [] and result.timed_out is False
    assert result.detail == "zap exited with code 1: Job spider error: no route"
    entry = {"available": True, "findings": 0, "detail": result.detail}
    assert not _engine_ran_fully(entry)
    assert _engine_partial_reason("zap", entry) == "the zap engine did not finish"

    # An error in the plan, and a report all the same: what it holds is kept.
    _stand_in(
        tmp_path,
        monkeypatch,
        f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\necho "Job x failed"\nexit 1\n',
    )
    result = ZapEngine().run("https://app.example", PROXY)
    assert len(result.findings) == 2
    assert result.detail == "zap exited with code 1: Job x failed — what it reported is kept"

    # Warnings (exit code 2) with a report are a run that finished.
    _stand_in(
        tmp_path,
        monkeypatch,
        f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\nexit 2\n',
    )
    result = ZapEngine().run("https://app.example", PROXY)
    assert len(result.findings) == 2 and result.detail == ""
    assert _engine_ran_fully({"available": True, "detail": result.detail})


def test_the_time_limit_and_the_kill_switch_stop_zap_and_what_it_started(
    tmp_path, monkeypatch
) -> None:
    # The launcher starts another process, as zap.sh starts the JVM.
    _stand_in(tmp_path, monkeypatch, f"sh -c 'echo $$ > \"{tmp_path}/child\"; sleep 60' &\nwait\n")
    started = time.monotonic()
    result = ZapEngine().run("https://app.example", PROXY, timeout=1)
    assert time.monotonic() - started < 20
    assert result.timed_out is True and result.findings == []
    assert result.detail.startswith("stopped at its 1 s time limit before it wrote its report")
    child = int((tmp_path / "child").read_text())
    for _ in range(50):  # the signal is sent; the process goes a moment later
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("the process ZAP's launcher started is still running")

    result = ZapEngine().run("https://app.example", PROXY, halt_check=lambda: True)
    assert result.detail == "stopped by the kill switch" and result.timed_out is False


def test_the_session_is_sent_to_the_targets_origin_and_nowhere_else() -> None:
    import re

    def sent(base_url: str, url: str) -> bool:
        pattern = re.compile(zap.origin_pattern(base_url))
        # Whichever way ZAP applies the rule's pattern, it says the same.
        assert bool(pattern.fullmatch(url)) == bool(pattern.search(url))
        return bool(pattern.search(url))

    for url in (
        "https://app.example",
        "https://app.example/",
        "https://app.example/account?next=https://other.example/",
        "https://app.example:443/x",
        "HTTPS://APP.Example/x",
    ):
        assert sent("https://app.example/shop", url), url
    for url in (
        "http://app.example/",  # the session, in the clear
        "https://app.example:8443/",
        "https://app.example.other.test/",
        "https://cdn.other.example/lib.js",
        "https://appXexample/",
        "https://app.example@other.example/",
        "https://other.example/?next=https://app.example/",
    ):
        assert not sent("https://app.example/shop", url), url
    # A port of its own is part of the origin; an IPv6 host keeps its brackets.
    assert sent("http://app.example:8080", "http://app.example:8080/x")
    assert not sent("http://app.example:8080", "http://app.example/x")
    assert sent("http://[::1]:8080/", "http://[::1]:8080/x")


def test_one_address_that_cannot_be_requested_does_not_cost_the_report() -> None:
    plan = zap.build_plan(
        "https://app.example", report_dir="/w", limit=900, urls=["https://app.example/api/a"]
    )
    # With failOnError on, a requestor job that fails ends the plan before the
    # report job, and what ZAP saw of every other address is lost with it.
    assert plan["env"]["parameters"]["failOnError"] is False
    assert plan["jobs"][-1]["type"] == "report"


def test_a_scoped_run_counts_only_what_it_requested_and_read(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime, timedelta

    from app.scanning import runner
    from app.scanning.policy import EgressContext

    report = f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\n'
    urls = ["https://app.example/api/a", "https://app.example/admin/users"]
    _stand_in(tmp_path, monkeypatch, report)
    result = ZapEngine().run("https://app.example", PROXY, urls=urls, excluded_paths=("/admin/",))
    # The address under an excluded path was never asked for: it is not counted.
    assert result.detail == "2 addresses requested and read; 1 under an excluded path left out"
    assert not result.incomplete

    # ZAP says one request failed, and exits as if all went well.
    _stand_in(
        tmp_path,
        monkeypatch,
        'echo "Job requestor started"\n'
        'echo "Job requestor failed to send a request to https://app.example/api/a : reset"\n'
        'echo "Job requestor finished, time taken: 00:00:00"\n' + report,
    )
    result = ZapEngine().run("https://app.example", PROXY, urls=urls[:1])
    assert result.detail == "1 address requested and read"
    assert result.incomplete == "1 of 2 addresses could not be requested"
    assert len(result.findings) == 2  # what the other address showed is kept

    # As ZAP 2.17.0 says it: where it happened, and once more in the summary
    # that ends the plan. That is one request that failed, not two.
    said = "Error sending message  in job requestor : NoHttpResponseException: failed to respond"
    _stand_in(
        tmp_path,
        monkeypatch,
        'echo "Job requestor started"\n'
        f'echo "{said}"\n'
        'echo "Job requestor finished, time taken: 00:00:00"\n'
        + report
        + 'echo "Automation plan warnings:"\n'
        f'printf "\\t{said}\\n"\n',
    )
    result = ZapEngine().run("https://app.example", PROXY, urls=urls[:1])
    assert result.incomplete == "1 of 2 addresses could not be requested"
    assert zap.requests_failed(f"Automation plan warnings:\n\t{said}\n\t{said}\n") == 2
    twice = f"{said}\nAutomation plan warnings:\n\t{said}\nJob report started\n{said}"
    assert zap.requests_failed(twice) == 2

    # In a scan, that is a partial result.
    class _Zap:
        engine = ScanEngine.ZAP

        def is_available(self) -> bool:
            return True

        def run(self, base_url, proxy_url, **kwargs):
            return result

    monkeypatch.setitem(runner.ENGINES, ScanEngine.ZAP, _Zap())
    now = datetime.now(UTC)
    ctx = EgressContext(frozenset({"app.example"}), now - timedelta(hours=1), now)
    _raw, coverage = runner._run_engines(
        [_TC.ZAP], "https://app.example", ctx, halt_check=lambda: False
    )
    entry = coverage["zap"]
    assert entry["partial"] is True and not runner._engine_ran_fully(entry)
    assert runner._engine_partial_reason("zap", entry) == (
        "the zap engine did not see everything: 1 of 2 addresses could not be requested"
    )


def test_a_report_written_before_zap_hung_is_kept_and_said_as_that(tmp_path, monkeypatch) -> None:
    _stand_in(
        tmp_path,
        monkeypatch,
        f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\nsleep 60\n',
    )
    result = ZapEngine().run("https://app.example", PROXY, timeout=1)
    assert result.timed_out is True and len(result.findings) == 2
    assert result.detail == (
        "stopped at its 1 s time limit after it wrote its report: ZAP had not exited by "
        "itself — what it reported is kept"
    )
    # Stopped in the middle of writing it: there is no report to keep.
    _stand_in(
        tmp_path,
        monkeypatch,
        f'head -c 200 "{tmp_path}/report.json" > "./{zap.REPORT_NAME}.json"\nsleep 60\n',
    )
    result = ZapEngine().run("https://app.example", PROXY, timeout=1)
    assert result.findings == []
    assert result.detail.startswith("stopped at its 1 s time limit before it wrote its report")


def test_alerts_on_another_host_are_not_findings_on_the_target() -> None:
    elsewhere = {
        "@name": "https://cdn.other.example",
        "alerts": [
            {
                "pluginid": "10017",
                "alertRef": "10017",
                "name": "Cross-Domain JavaScript Source File Inclusion",
                "riskcode": "1",
                "confidence": "2",
                "instances": [{"uri": "https://cdn.other.example/x.js", "method": "GET"}],
            },
            # The same rule as one on the target: its place there is not evidence here.
            {
                "pluginid": "10038",
                "alertRef": "10038-1",
                "name": "Content Security Policy (CSP) Header Not Set",
                "riskcode": "2",
                "confidence": "3",
                "instances": [{"uri": "https://cdn.other.example/", "method": "GET"}],
            },
        ],
    }
    report = json.dumps({"site": [*REPORT["site"], elsewhere]})
    found = {f.title: f for f in zap.parse_report(report, "https://app.example/shop")}
    assert sorted(found) == [
        "Content Security Policy (CSP) Header Not Set",
        "Cookie No HttpOnly Flag",
    ]
    assert zap.noted(report, "https://app.example/shop") == ["Modern Web Application (14)"]
    csp = found["Content Security Policy (CSP) Header Not Set"]
    # Both schemes of the target's own host, and nothing of the other host.
    assert len(csp.evidence.splitlines()) == 3 and "cdn.other.example" not in csp.evidence
    # A site that does not say whose it is, is read by where its alerts fired.
    unnamed = json.dumps({"site": [{"alerts": elsewhere["alerts"] + REPORT["site"][1]["alerts"]}]})
    only = zap.parse_report(unnamed, "https://app.example")
    assert [f.evidence for f in only] == ["GET http://app.example/robots.txt"]


def test_zap_is_started_once_more_when_its_port_was_taken(tmp_path, monkeypatch) -> None:
    _stand_in(
        tmp_path,
        monkeypatch,
        f'echo start >> "{tmp_path}/starts"\n'
        f'if [ "$(wc -l < "{tmp_path}/starts")" -eq 1 ]; then\n'
        '  echo "Cannot listen on port: java.net.BindException: Address already in use" >&2\n'
        "  exit 1\nfi\n"
        f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\n',
    )
    result = ZapEngine().run("https://app.example", PROXY)
    assert len(result.findings) == 2 and "exited with code" not in result.detail
    assert (tmp_path / "starts").read_text().count("start") == 2

    # Any other failure is the run's result, not a reason to start again; and
    # a port taken twice is not tried a third time.
    for message in ("Job spider error: no route", "Address already in use"):
        (tmp_path / "starts").unlink()
        _stand_in(
            tmp_path,
            monkeypatch,
            f'echo start >> "{tmp_path}/starts"\necho "{message}" >&2\nexit 1\n',
        )
        result = ZapEngine().run("https://app.example", PROXY)
        assert result.detail == f"zap exited with code 1: {message}"
        starts = (tmp_path / "starts").read_text().count("start")
        assert starts == (2 if "in use" in message else 1)


# ── The planner and the API ──────────────────────────────────────────────────


def _target(**settings) -> Target:
    return Target(hostname="app.example", base_url="https://app.example", scan_settings=settings)


def test_planner_includes_zap_only_when_requested_and_available() -> None:
    plain = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, _target())
    off = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, _target(), use_zap=True)
    on = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, _target(), use_zap=True, zap_available=True
    )
    assert _TC.ZAP not in plain.test_classes and _TC.ZAP not in off.test_classes
    assert on.test_classes[-1] == _TC.ZAP
    assert on.estimated_requests > plain.estimated_requests
    assert on.as_dict()["zap_timeout_seconds"] == 900
    note = next(n for n in on.notes if n.startswith("ZAP:"))
    assert "no POST forms" in note and "no attack requests" in note
    assert "At most 4 request(s)/second for at most 15 min" in note
    assert not any("excluded paths" in n or "below 1" in n for n in on.notes)


def test_the_plan_says_what_zap_cannot_promise() -> None:
    cfg = ScanSettings(zap_timeout_seconds=600)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        _target(excluded_paths=["/admin/"], max_rate_per_second=0.5),
        use_zap=True,
        zap_available=True,
        settings=cfg,
    )
    notes = "\n".join(plan.notes)
    assert "At most 1 request(s)/second for at most 10 min" in notes
    assert "ZAP cannot go below 1 request/second" in notes and "rate of 0.5" in notes
    assert "ZAP is told to skip this target's excluded paths" in notes

    focus = build_plan(
        ScanProfile.FOCUS,
        ScanIntensity.ACTIVE,
        _target(),
        [{"function_id": "f1", "path": "/api/users", "method": "GET", "name": "Users"}],
        use_zap=True,
        zap_available=True,
        # Told not to stay on its functions: ZAP runs, over what it is handed.
        focus_only=False,
    )
    note = next(n for n in focus.notes if n.startswith("ZAP:"))
    assert "no spider" in note and "requested once (GET)" in note
    # A Focus scan that stays on its functions does not run ZAP, and says so:
    # ZAP asks the base address too, and over TLS its proxy sees no path.
    stays = build_plan(
        ScanProfile.FOCUS,
        ScanIntensity.ACTIVE,
        _target(),
        [{"function_id": "f1", "path": "/api/users", "method": "GET", "name": "Users"}],
        use_zap=True,
        zap_available=True,
    )
    assert _TC.ZAP not in stays.test_classes
    assert not any(n.startswith("ZAP:") for n in stays.notes)
    assert any(n.startswith("Focus:") and "ZAP" in n for n in stays.notes)


def test_scan_engines_endpoint_says_whether_zap_can_run(client, make_user, login, monkeypatch):
    from app.rbac import Role

    login(make_user(Role.TESTER))
    monkeypatch.setattr(get_settings(), "zap_path", "no-such-zap.sh")
    assert client.get("/api/system/scan-engines").json()["zap"] == {"available": False}
    monkeypatch.setattr(get_settings(), "zap_path", "sh")
    assert client.get("/api/system/scan-engines").json()["zap"] == {"available": True}


# ── An active scan ───────────────────────────────────────────────────────────

from app.scanning import zap_rules  # noqa: E402

ATTACKED = zap.Active(
    (
        zap.Seed("GET", "https://app.example/item?id=1"),
        zap.Seed("POST", "https://app.example/lookup", "host=localhost&csrf_token=t0k3n"),
        zap.Seed("GET", "https://app.example/item?id=1"),  # said twice
        zap.Seed("GET", "https://app.example/admin/users?id=1"),  # an excluded path
        zap.Seed("GET", "https://other.example/item?id=1"),  # not the target
        zap.Seed("DELETE", "https://app.example/item?id=1"),  # not a method it starts from
    )
)


def test_only_vetted_rules_run_and_the_dangerous_ones_never() -> None:
    vetted = [r.id for r in zap_rules.VETTED]
    stored = [r.id for r in zap_rules.STORED_XSS]
    assert len(set(vetted)) == len(vetted) and not set(vetted) & set(stored)
    # What must never run is on no list that runs, whatever is switched on.
    assert not set(zap_rules.NEVER) & {*vetted, *stored}
    for never in (40044, 30001, 20015, 90028, 40043, 40046, 40041):
        assert never in zap_rules.NEVER
    # Every rule off, then the list on: a rule ZAP has and this does not name
    # does not run.
    policy = zap_rules.policy()
    assert policy["defaultThreshold"] == "Off"
    assert [r["id"] for r in policy["rules"]] == vetted
    assert {r["threshold"] for r in policy["rules"]} == {"Medium"}
    assert 40018 in vetted and 40012 in vetted and 90020 in vetted
    # Persistent XSS leaves script on the target: only where it was switched on.
    assert not {r["id"] for r in policy["rules"]} & set(stored)
    assert [r["id"] for r in zap_rules.policy(True)["rules"]][-3:] == stored
    assert zap_rules.is_active("40018") and zap_rules.is_active("6-2")
    assert not zap_rules.is_active("10038") and not zap_rules.is_active("x-1")


def test_an_active_plan_attacks_what_it_is_handed_and_nothing_it_finds() -> None:
    plan = zap.build_plan(
        "https://app.example/",
        report_dir="/work",
        limit=1800,
        excluded_paths=("/admin/",),
        auth_headers={"Cookie": "sid=abc"},
        active=ATTACKED,
    )
    kinds = [job["type"] for job in plan["jobs"]]
    assert kinds == [
        "passiveScan-config",
        "replacer",
        "requestor",
        "requestor",
        "activeScan-config",
        "activeScan",
        "passiveScan-wait",
        "report",
    ]
    assert "spider" not in kinds
    requested = [job["requests"][0] for job in plan["jobs"] if job["type"] == "requestor"]
    assert requested == [
        {"url": "https://app.example/item?id=1", "method": "GET"},
        {
            "url": "https://app.example/lookup",
            "method": "POST",
            "headers": ["Content-Type:application/x-www-form-urlencoded"],
            "data": "host=localhost&csrf_token=t0k3n",
        },
    ]
    config = plan["jobs"][kinds.index("activeScan-config")]
    vectors = config["inputVectors"]
    # Values are written into parameters — not where the session is.
    assert vectors["urlQueryStringAndDataDrivenNodes"]["enabled"] is True
    assert vectors["postData"]["enabled"] is True
    assert vectors["httpHeaders"]["enabled"] is False
    assert vectors["cookieData"]["enabled"] is False and vectors["urlPath"] is False
    assert config["excludePaths"] == ["https?://[^/]+/admin/.*"]
    scan = plan["jobs"][kinds.index("activeScan")]
    assert scan["parameters"]["context"] == zap.CONTEXT
    assert scan["parameters"]["addQueryParam"] is False
    assert scan["policyDefinition"] == zap_rules.policy()
    # It ends inside its limit, with time left for the report.
    minutes = scan["parameters"]["maxScanDurationInMins"]
    wait = plan["jobs"][kinds.index("passiveScan-wait")]["parameters"]["maxDuration"]
    assert (minutes + wait) * 60 < 1800 and scan["parameters"]["maxRuleDurationInMins"] < minutes
    # The same plan without the attack is the passive one, as before.
    passive = zap.build_plan("https://app.example/", report_dir="/work", limit=900)
    assert "activeScan" not in [job["type"] for job in passive["jobs"]]


def test_what_an_active_rule_found_is_a_finding_per_place_under_the_parameters_name() -> None:
    report = {
        "site": [
            {
                "@name": "https://app.example",
                "alerts": [
                    {
                        "pluginid": "40018",
                        "alertRef": "40018",
                        "name": "SQL Injection",
                        "riskcode": "3",
                        "confidence": "2",
                        "cweid": "89",
                        "desc": "<p>SQL injection may be possible.</p>",
                        "solution": "<p>Use prepared statements.</p>",
                        "instances": [
                            {
                                "uri": "https://app.example/item?id=1+AND+1%3D1",
                                "method": "GET",
                                "param": "id",
                                "attack": "1 AND 1=1 -- ",
                                "evidence": "",
                            },
                            {
                                "uri": "https://app.example/lookup",
                                "method": "POST",
                                "param": "host",
                                "attack": "localhost' OR '1'='1",
                            },
                        ],
                    },
                    {
                        "pluginid": "10038",
                        "alertRef": "10038",
                        "name": "Content Security Policy (CSP) Header Not Set",
                        "riskcode": "2",
                        "confidence": "3",
                        "cweid": "693",
                        "instances": [
                            {"uri": "https://app.example/", "method": "GET"},
                            {"uri": "https://app.example/item?id=1", "method": "GET"},
                        ],
                    },
                ],
            }
        ]
    }
    found = zap.parse_report(json.dumps(report), "https://app.example")
    by = {(f.endpoint, f.param): f for f in found}
    # Where a built-in class files the same weakness: its path and parameter.
    item = by[("/item", "id")]
    assert item.cwe == "CWE-89" and item.severity == Severity.HIGH
    assert item.title == "SQL Injection: parameter 'id'" and "sent: 1 AND 1=1" in item.evidence
    assert by[("/lookup", "host")].evidence.startswith("POST https://app.example/lookup [host]")
    # A passive rule stays one finding with every page it fired on.
    [passive] = [f for f in found if f.param == "zap-10038"]
    assert passive.endpoint == "/" and len(found) == 3


def test_an_active_run_needs_the_authorization_and_says_what_it_attacked(
    tmp_path, monkeypatch
) -> None:
    (tmp_path / "report.json").write_text(json.dumps(REPORT))
    _stand_in(tmp_path, monkeypatch, f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\n')
    held = ZapEngine().run("https://app.example", PROXY, timeout=1800, active=ATTACKED)
    assert held.findings == [] and held.incomplete == "the active scan was not run"
    assert not (tmp_path / "plan.yaml").exists()  # ZAP was not started

    result = ZapEngine().run(
        "https://app.example",
        PROXY,
        timeout=1800,
        active=ATTACKED,
        allow_unsafe_methods=True,
        excluded_paths=("/admin/",),
    )
    plan = yaml.safe_load((tmp_path / "plan.yaml").read_text())
    assert "activeScan" in [job["type"] for job in plan["jobs"]]
    assert (
        result.detail == f"active scan of 2 request(s) with {len(zap_rules.VETTED)} vetted rule(s)"
    )
    assert result.incomplete == ""


def test_the_plan_of_an_active_scan_needs_both_keys_and_says_what_zap_will_do() -> None:
    asked = {"use_zap": True, "zap_available": True, "zap_active": True}
    # Without the destructive authorization ZAP reads, and does not attack.
    without = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, _target(), **asked)
    assert "zap_active" not in without.as_dict()
    assert any("no attack requests" in n for n in without.notes)

    plan = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, _target(), destructive=True, **asked)
    frozen = plan.as_dict()
    assert frozen["zap_active"] is True and frozen["zap_active_stored_xss"] is False
    assert frozen["zap_active_rules"] == [r.id for r in zap_rules.VETTED]
    assert frozen["zap_timeout_seconds"] == 1800
    notes = "\n".join(n for n in plan.notes if n.startswith("ZAP:"))
    assert "an ACTIVE scan — ZAP sends attack requests" in notes
    assert "Its spider does not run" in notes and "vetted rules run" in notes
    assert "Persistent cross-site scripting is off" in notes
    assert "the proxy sees the host, not the path" in notes

    switched = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        _target(),
        destructive=True,
        settings=ScanSettings(zap_active_stored_xss=True, zap_active_timeout_seconds=600),
        **asked,
    )
    frozen = switched.as_dict()
    assert frozen["zap_active_stored_xss"] is True and 40014 in frozen["zap_active_rules"]
    assert frozen["zap_timeout_seconds"] == 600
    assert any("Persistent cross-site scripting IS among them" in n for n in switched.notes)


def test_zap_is_handed_what_the_attack_classes_would_attack_and_no_more() -> None:
    from app.scanning import attacks
    from tests.attack_target import serving
    from tests.test_attacks import _client

    with serving() as shop:
        base = f"http://127.0.0.1:{shop.port}"
        client = _client()
        handed, left = attacks.requests_of(client, [base + "/"], 150)
        gets = {u.replace(base, "") for m, u, _b in handed if m == "GET"}
        posts = {u.replace(base, ""): b for m, u, b in handed if m == "POST"}
        # The page, its links with a query, its GET forms as a browser sends them…
        assert "/" in gets and "/item?id=1" in gets
        assert any(u.startswith("/search?q=app") for u in gets)
        # …and its POST forms, with the values the page has in them.
        assert "host=localhost" in posts["/lookup"] and "csrf_token=t0k3n" in posts["/lookup"]
        # Not a form named for what it does, not an upload, not a login.
        assert "/account/delete" not in posts and "/upload" not in posts
        assert not any("/login" in u for _m, u, _b in handed)
        assert any('"delete"' in said for said in left)
        # Nothing was sent to learn this but GETs of the pages.
        assert {r.method for r in client.records} == {"GET"}
        few, _left = attacks.requests_of(client, [base + "/"], 3)
        assert len(few) == 3


def test_a_scan_with_both_keys_has_zap_attack_what_the_run_found(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """Planned, approved and run: ZAP is given the requests of the run's own
    pages, a finding of its at a place a built-in class also found is that
    same finding, and without both keys the request is refused by name."""
    from app.rbac import Role
    from app.scanning import runner
    from tests.attack_target import serving
    from tests.test_destructive import _destructive_target, _wait

    given: dict = {}

    class _Zap:
        engine = ScanEngine.ZAP

        def is_available(self) -> bool:
            return True

        def run(self, base_url, proxy_url, **kwargs):
            given.update(kwargs)
            report = {
                "site": [
                    {
                        "@name": base_url,
                        "alerts": [
                            {
                                "pluginid": "40018",
                                "alertRef": "40018",
                                "name": "SQL Injection",
                                "riskcode": "3",
                                "confidence": "2",
                                "cweid": "89",
                                "desc": "<p>SQL injection may be possible.</p>",
                                "instances": [
                                    {
                                        "uri": f"{base_url}/item?id=1",
                                        "method": "GET",
                                        "param": "id",
                                        "attack": "1 AND 1=1 -- ",
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
            return engines.EngineResult(
                ScanEngine.ZAP,
                True,
                zap.parse_report(json.dumps(report), base_url),
                "active scan of 9 request(s) with 52 vetted rule(s)",
            )

    monkeypatch.setitem(runner.ENGINES, ScanEngine.ZAP, _Zap())
    monkeypatch.setattr(get_settings(), "zap_path", "sh")  # "installed", for the plan
    with serving() as shop:
        target = _destructive_target(db, make_project, shop.port, granted=True)
        login(make_user(Role.LEAD))
        body = {
            "profile": "full",
            "intensity": "active",
            "use_zap": True,
            "zap_active": True,
            "checks": ["security_headers"],
            "rate_per_second": 50,
        }
        # Asked for by name without the scan's own key: refused, not turned
        # into a passive scan.
        r = client.post(f"/api/targets/{target.id}/scans", json=body)
        assert r.status_code == 422 and "needs ZAP in the plan and the destructive" in r.text
        r = client.post(
            f"/api/targets/{target.id}/scans", json={**body, "destructive": True, "use_zap": False}
        )
        assert r.status_code == 422

        r = client.post(f"/api/targets/{target.id}/scans", json={**body, "destructive": True})
        assert r.status_code == 201, r.text
        scan = r.json()
        assert scan["plan"]["zap_active"] is True
        assert scan["plan"]["zap_active_rules"] == [x.id for x in zap_rules.VETTED]
        assert any("an ACTIVE scan" in n for n in scan["plan"]["notes"])
        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        done = _wait(client, scan["id"], seconds=180)
        assert done["status"] == "completed", done

        attacked = given["active"]
        assert given["allow_unsafe_methods"] is True and attacked.stored_xss is False
        seeds = {(s.method, urlsplit(s.url).path or "/") for s in attacked.seeds}
        assert {("GET", "/"), ("GET", "/item"), ("POST", "/lookup")} <= seeds
        assert ("POST", "/account/delete") not in seeds and ("POST", "/upload") not in seeds
        assert not any("/login" in s.url for s in attacked.seeds)
        entry = done["engines"]["zap"]
        stored = stored_diagnostics(db, done)
        assert "active scan of 9 request(s)" in stored.engines["zap"]["detail"]
        assert (
            "named for what sending them does were not handed to ZAP"
            in stored.engines["zap"]["detail"]
        )
        assert {"/", "/item", "/lookup"} <= set(entry["attacked"])

        # ZAP's SQL injection at /item?id is the one the built-in class filed.
        findings = client.get(f"/api/targets/{target.id}/findings").json()
        at_item = [f for f in findings if f["endpoint"] == "/item" and f["cwe"] == "CWE-89"]
        assert len(at_item) == 1 and at_item[0]["param"] == "id"


def test_what_an_attack_found_is_looked_for_again_only_by_an_attack_at_that_place() -> None:
    from types import SimpleNamespace

    from app import findings_scope

    assert zap.was_attack("id") and zap.was_attack("zap-40035") and not zap.was_attack("zap-10038")

    def looked(plan: dict, entry: dict, endpoint: str, param: str) -> bool:
        scan = SimpleNamespace(plan=plan)
        finding = SimpleNamespace(endpoint=endpoint, param=param)
        return findings_scope._zap_looked(scan, entry, finding)  # type: ignore[arg-type]

    # A run in which ZAP only read says nothing of what an attack found…
    assert not looked({}, {}, "/item", "id")
    # …and everything of what reading found, as it always did.
    assert looked({}, {}, "/", "zap-10038")
    # A run in which ZAP attacked saw what it was handed, and nothing beside.
    attacked = {"zap_active": True}
    entry = {"attacked": ["/", "/item", "/lookup"]}
    assert looked(attacked, entry, "/item", "id") and looked(attacked, entry, "/", "zap-10038")
    assert not looked(attacked, entry, "/quiet-item", "id")
    assert not looked(attacked, entry, "/about", "zap-10038")
    assert not looked(attacked, {}, "/item", "id")  # a run that did not say where it went


def test_a_finding_carries_the_request_and_answer_zap_kept() -> None:
    """ZAP's fuller report holds, for each place an alert fired, what it sent
    and what came back: that is the finding's proof, read as it stands."""
    import json

    from app.scanning import exchanges

    def instance(uri: str, param: str = "", attack: str = "", evidence: str = "") -> dict:
        return {
            "uri": uri,
            "method": "GET",
            "param": param,
            "attack": attack,
            "evidence": evidence,
            "request-header": (
                f"GET {uri} HTTP/1.1\r\nhost: app.example\r\n"
                "Authorization: Bearer the-session-token-123\r\nCookie: sid=abcdef0123456789\r\n"
            ),
            "request-body": "",
            "response-header": (
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                "Set-Cookie: a=1111111111; Path=/\r\nSet-Cookie: b=2222222222; Path=/\r\n"
            ),
            "response-body": "<p>You said: <script>alert(1)</script> &amp; more</p>",
        }

    report = json.dumps(
        {
            "site": [
                {
                    "@name": "https://app.example",
                    "alerts": [
                        {
                            "alertRef": "10038-1",
                            "name": "CSP Header Not Set",
                            "riskcode": "2",
                            "confidence": "3",
                            "cweid": "693",
                            "instances": [
                                instance("https://app.example/deep/page"),
                                instance("https://app.example/"),
                            ],
                        },
                        {
                            "alertRef": "40012",
                            "name": "Cross Site Scripting (Reflected)",
                            "riskcode": "3",
                            "confidence": "2",
                            "cweid": "79",
                            "instances": [
                                instance(
                                    "https://app.example/echo?q=x",
                                    "q",
                                    "<script>alert(1)</script>",
                                    "<script>alert(1)</script>",
                                )
                            ],
                        },
                        # A rule that fired on no message keeps none.
                        {
                            "alertRef": "10099",
                            "name": "Something general",
                            "riskcode": "1",
                            "confidence": "2",
                            "cweid": "200",
                            "instances": [{"uri": "https://app.example/", "method": "GET"}],
                        },
                    ],
                }
            ]
        }
    )
    by_title = {f.title: f for f in zap.parse_report(report, "https://app.example")}
    # A passive rule's finding is filed at the shortest path it fired on: its
    # proof is what ZAP read there.
    passive = by_title["CSP Header Not Set"]
    assert passive.endpoint == "/" and [p.exchange.url for p in passive.proof] == [
        "https://app.example/"
    ]
    attack = by_title["Cross Site Scripting (Reflected): parameter 'q'"]
    (shown,) = attack.proof
    assert (shown.exchange.method, shown.exchange.status) == ("GET", 200)
    assert shown.around == "<script>alert(1)</script>"
    # As it stands: the report escapes for JSON, not for HTML.
    assert "&amp; more" in shown.exchange.response_text
    assert by_title["Something general"].proof == []
    # Stored, the session ZAP was given is masked like any other.
    row = exchanges.stored(shown, exchanges.no_mask)
    text = repr(row)
    assert "the-session-token-123" not in text and "abcdef0123456789" not in text
    assert "1111111111" not in text and "2222222222" not in text
    assert dict(row["request_headers"])["Authorization"] == f"Bearer {exchanges.MASK}"
    assert dict(row["response_headers"])["set-cookie"].count(exchanges.MASK) == 2


# ── A pause ZAP reports, asked again ─────────────────────────────────────────


class _Timed:
    """A client that answers in the time a function of the request says."""

    def __init__(self, took) -> None:
        self.took = took
        self.sent: list[tuple[str, str, bytes | None]] = []

    def request(self, method, url, headers=None, *, body=None):
        self.sent.append((method, url, body))

        class _Answer:
            elapsed_ms = self.took(method, url, body)

        return _Answer()


def _timing_report(method: str = "GET", body: str = "") -> str:
    attack = "case randomblob(1000000) when not null then 1 else 1 end"
    uri = "https://app.example/note" + ("" if body else "?direction=" + quote(attack))
    return json.dumps(
        {
            "site": [
                {
                    "@name": "https://app.example",
                    "alerts": [
                        {
                            "pluginid": "40024",
                            "alertRef": "40024",
                            "name": "SQL Injection - SQLite (Time Based)",
                            "riskcode": "3",
                            "confidence": "2",
                            "cweid": "89",
                            "desc": "<p>SQL injection may be possible.</p>",
                            "instances": [
                                {
                                    "uri": uri,
                                    "method": method,
                                    "param": "direction",
                                    "attack": attack,
                                    "request-header": (
                                        f"{method} {uri} HTTP/1.1\r\nHost: app.example"
                                    ),
                                    "request-body": body,
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )


def test_a_pause_zap_reported_stays_a_finding_only_where_it_is_there_again() -> None:
    """ZAP goes by time on a host it is loading itself: a page with no
    database behind it was reported as injectable for answering late once."""
    [claimed] = zap.parse_report(_timing_report())
    assert claimed.title == "SQL Injection - SQLite (Time Based): parameter 'direction'"
    assert isinstance(claimed.claim, zap.TimingClaim) and claimed.claim.param == "direction"

    # A page that is as quick with ZAP's value as without it: a slow answer.
    even = _Timed(lambda m, u, b: 40)
    kept, not_filed = zap.reask(even, [claimed])
    assert kept == [] and len(not_filed) == 1
    assert "reported by ZAP from a pause, and not filed" in not_filed[0]
    assert "/note" in not_filed[0] and "40 ms" in not_filed[0]
    # The request as ZAP sent it and with a plain value, twice each, turn about.
    assert len(even.sent) == zap.TIMING_REQUESTS == 4
    assert ["randomblob" in u for _m, u, _b in even.sent] == [True, False, True, False]
    assert "direction=1" in even.sent[1][1]

    # A page that waits each time it is given the value: it stays, and says so.
    [claimed] = zap.parse_report(_timing_report())
    waits = _Timed(lambda m, u, b: 3100 if "randomblob" in u else 60)
    kept, not_filed = zap.reask(waits, [claimed])
    assert not_filed == [] and kept == [claimed]
    assert claimed.confidence == Confidence.HIGH
    assert "Asked again by the scan's own client" in claimed.evidence
    assert "3100 ms" in claimed.evidence and "60 ms" in claimed.evidence

    # Late once and not again: not a pause.
    [claimed] = zap.parse_report(_timing_report())
    once = iter([5000, 50, 60, 50])
    kept, not_filed = zap.reask(_Timed(lambda m, u, b: next(once)), [claimed])
    assert kept == [] and len(not_filed) == 1


def test_a_pause_in_a_posted_form_is_asked_again_in_its_body() -> None:
    attack = "case randomblob(1000000) when not null then 1 else 1 end"
    body = "message=a&direction=" + quote(attack)
    [claimed] = zap.parse_report(_timing_report("POST", body))
    client = _Timed(lambda m, u, b: 2500 if b and b"randomblob" in b else 30)
    kept, not_filed = zap.reask(client, [claimed])
    assert kept == [claimed] and not_filed == []
    assert [m for m, _u, _b in client.sent] == ["POST"] * 4
    assert client.sent[1][2] == b"message=a&direction=1"


def test_what_cannot_be_asked_again_is_left_as_zap_reported_it() -> None:
    from app.scanning.transport import RequestFailed

    class _Down:
        def request(self, *a, **k):
            raise RequestFailed("https://app.example/note", "no answer")

    [claimed] = zap.parse_report(_timing_report())
    kept, not_filed = zap.reask(_Down(), [claimed])
    assert kept == [claimed] and not_filed == []
    assert "Could not be asked again" in claimed.evidence
    # A finding that rests on no pause is not asked about at all.
    others = zap.parse_report(json.dumps(REPORT))
    quiet = _Timed(lambda m, u, b: 1)
    assert zap.reask(quiet, others) == (others, []) and quiet.sent == []
    # No more than the bound are asked about in one run.
    many = [zap.parse_report(_timing_report())[0] for _ in range(zap.MAX_TIMING_CLAIMS + 2)]
    quiet = _Timed(lambda m, u, b: 1)
    kept, not_filed = zap.reask(quiet, many)
    assert len(not_filed) == zap.MAX_TIMING_CLAIMS and len(kept) == 2
    assert len(quiet.sent) == zap.MAX_TIMING_CLAIMS * zap.TIMING_REQUESTS


# ── A reflected script ZAP reports, asked again ──────────────────────────────


def _reflected_report(method: str = "POST", param: str = "imageUrl") -> str:
    attack = "<scrIpt>alert(1);</scRipt>"
    body = f"{param}={quote(attack)}&save=1" if method == "POST" else ""
    uri = "https://app.example/profile/image" + ("" if body else f"?{param}={quote(attack)}")
    return json.dumps(
        {
            "site": [
                {
                    "@name": "https://app.example",
                    "alerts": [
                        {
                            "pluginid": "40012",
                            "alertRef": "40012",
                            "name": "Cross Site Scripting (Reflected)",
                            "riskcode": "3",
                            "confidence": "2",
                            "cweid": "79",
                            "desc": "<p>A script was written back.</p>",
                            "instances": [
                                {
                                    "uri": uri,
                                    "method": method,
                                    "param": param,
                                    "attack": attack,
                                    "evidence": attack,
                                    "request-header": (
                                        f"{method} {uri} HTTP/1.1\r\nHost: app.example"
                                    ),
                                    "request-body": body,
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )


class _Writes:
    """A client whose target answers a request by what a function says:
    (status, headers, body), with the value it was sent to hand."""

    def __init__(self, answer) -> None:
        self.answer = answer
        self.sent: list[tuple[str, str, bytes | None]] = []

    def request(self, method, url, headers=None, *, body=None):
        from urllib.parse import parse_qsl

        self.sent.append((method, url, body))
        sent = dict(parse_qsl((body or b"").decode() or urlsplit(url).query))
        status, answered, text = self.answer(method, urlsplit(url).path, sent)
        return SimpleNamespace(status=status, headers=answered, text=text)


def test_a_script_zap_says_was_written_back_stays_only_where_a_marker_is() -> None:
    """On a profile page ZAP reported a reflected script in the address of
    the picture: the form answers with a redirect, and the page it leads to
    has the value encoded in the picture's address and as it was sent in a
    header. Nothing of it is markup. The request is sent once more by the
    scan's own client, with a marker and the characters that end a context
    in place of ZAP's script."""
    [claimed] = zap.parse_report(_reflected_report())
    assert claimed.title == "Cross Site Scripting (Reflected): parameter 'imageUrl'"
    assert isinstance(claimed.claim, zap.ReflectionClaim) and claimed.claim.param == "imageUrl"
    kept_value: list[str] = []

    def encodes(method, path, sent):
        # The form keeps the value and sends the visitor to the page, which
        # writes it encoded, in an attribute.
        if method == "POST":
            kept_value[:] = [sent["imageUrl"]]
            return 302, {"location": "/profile"}, ""
        shown = html.escape(kept_value[0], quote=True) if kept_value else ""
        return 200, {}, f'<html><img src="{shown}" alt="picture"></html>'

    client = _Writes(encodes)
    kept, not_filed = zap.reask(client, [claimed])
    assert kept == [] and len(not_filed) == 1
    assert "reported by ZAP as a script written back, and not filed" in not_filed[0]
    assert "HTTP 302, then HTTP 200" in not_filed[0]
    # One request as ZAP sent it — the other field as it was — and the page it led to.
    assert [(m, urlsplit(u).path) for m, u, _b in client.sent] == [
        ("POST", "/profile/image"),
        ("GET", "/profile"),
    ]
    assert len(client.sent) == zap.REFLECTION_REQUESTS
    sent = client.sent[0][2].decode()
    assert "save=1" in sent and "rsrefl" in sent
    # No script was sent for it: a marker, and the characters that end a context.
    assert "script" not in sent.lower() and "alert" not in sent

    # A page that writes the value back as it came: the finding stays, and says so.
    [claimed] = zap.parse_report(_reflected_report())

    def writes_raw(method, path, sent):
        return 200, {}, f"<html><p>Picture at {sent.get('imageUrl', '')}</p></html>"

    kept, not_filed = zap.reask(_Writes(writes_raw), [claimed])
    assert kept == [claimed] and not_filed == []
    assert "it came back as it was sent (HTTP 200)" in claimed.evidence

    # By GET, in the query, the same.
    [claimed] = zap.parse_report(_reflected_report("GET", "q"))
    by_get = _Writes(lambda m, p, sent: (200, {}, f"<html>Results for {sent.get('q', '')}</html>"))
    kept, not_filed = zap.reask(by_get, [claimed])
    assert kept == [claimed] and [m for m, _u, _b in by_get.sent] == ["GET"]


def test_a_reflection_that_cannot_be_asked_again_is_left_as_zap_reported_it() -> None:
    from app.scanning.transport import RequestFailed

    class _Down:
        def request(self, *a, **k):
            raise RequestFailed("https://app.example/profile/image", "no answer")

    [claimed] = zap.parse_report(_reflected_report())
    kept, not_filed = zap.reask(_Down(), [claimed])
    assert kept == [claimed] and not_filed == []
    assert (
        "Could not be asked again by the scan's own client: as ZAP reported it" in claimed.evidence
    )
    # No more than the bound are asked about in one run; the rest stay.
    many = [zap.parse_report(_reflected_report())[0] for _ in range(zap.MAX_REFLECTION_CLAIMS + 2)]
    quiet = _Writes(lambda m, p, sent: (200, {}, "<html>nothing of it</html>"))
    kept, not_filed = zap.reask(quiet, many)
    assert len(not_filed) == zap.MAX_REFLECTION_CLAIMS and len(kept) == 2


# ── Words and digits that say nothing about what they are ────────────────────


def _passive(ref: str, name: str, risk: str, confidence: str, places: list[tuple[str, str]]):
    """A passive alert that fired at ``places``: (address, content type)."""
    return {
        "pluginid": ref,
        "alertRef": ref,
        "name": name,
        "riskcode": risk,
        "confidence": confidence,
        "desc": "<p>…</p>",
        "cweid": "550" if ref == "90022" else "1295" if ref == "10023" else "497",
        "instances": [
            {
                "uri": uri,
                "method": "GET",
                "evidence": "HTTP/1.1 500 Internal Server Error",
                "request-header": f"GET {uri} HTTP/1.1\r\nHost: app.example\r\n",
                "response-header": f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n" if kind else "",
            }
            for uri, kind in places
        ],
    }


def _one_site(*alerts: dict) -> str:
    return json.dumps({"site": [{"@name": "https://app.example", "alerts": list(alerts)}]})


def test_error_words_in_a_text_document_are_noted_and_on_a_page_filed() -> None:
    readme = ("https://app.example/README.md", "text/markdown; charset=utf-8")
    page = ("https://app.example/orders?id=x", "text/html; charset=utf-8")

    # A document alone: the words are the document's own.
    report = _one_site(_passive("90022", "Application Error Disclosure", "2", "2", [readme]))
    assert zap.parse_report(report, "https://app.example") == []
    assert zap.noted(report, "https://app.example") == ["Application Error Disclosure (1)"]

    # A page of the application: filed, as before.
    report = _one_site(_passive("90022", "Application Error Disclosure", "2", "2", [page]))
    (finding,) = zap.parse_report(report, "https://app.example")
    assert finding.title == "Application Error Disclosure"
    assert finding.endpoint == "/orders?id=x"
    assert zap.noted(report, "https://app.example") == []

    # Both: filed for the page, and the document is neither its address nor
    # its evidence.
    report = _one_site(
        _passive("10023", "Information Disclosure - Debug Error Messages", "1", "2", [readme, page])
    )
    (finding,) = zap.parse_report(report, "https://app.example")
    assert finding.endpoint == "/orders?id=x"
    assert "README" not in finding.evidence
    assert zap.noted(report, "https://app.example") == [
        "Information Disclosure - Debug Error Messages (1)"
    ]


def test_the_scans_own_callback_address_shown_back_is_not_a_private_address_given_away(
    monkeypatch,
) -> None:
    def private(evidence: str, uri: str = "https://app.example/audit") -> dict:
        alert = _passive("2", "Private IP Disclosure", "1", "2", [(uri, "text/html")])
        alert["instances"][0]["evidence"] = evidence
        return alert

    # No callback address is configured: filed as ever.
    report = _one_site(private("172.17.0.1"))
    assert len(zap.parse_report(report, "https://app.example")) == 1

    monkeypatch.setattr(get_settings(), "oast_public_url", "http://172.17.0.1:8787")
    # The listener's own address, with or without its port: the scan put it there.
    for evidence in ("172.17.0.1", "172.17.0.1:8787"):
        report = _one_site(private(evidence))
        assert zap.parse_report(report, "https://app.example") == []
        assert zap.noted(report, "https://app.example") == ["Private IP Disclosure (1)"]
    # Another private address on the same page is the application's own.
    report = _one_site(private("10.0.3.7"))
    (finding,) = zap.parse_report(report, "https://app.example")
    assert finding.title == "Private IP Disclosure"
    assert zap.noted(report, "https://app.example") == []
    # …and an address that only begins like the listener's is another address.
    assert len(zap.parse_report(_one_site(private("172.17.0.10")), "https://app.example")) == 1


def test_a_document_is_told_by_its_type_and_only_then_by_its_name() -> None:
    # A route that ends in .md and answers with a page is a page.
    named = _passive(
        "90022",
        "Application Error Disclosure",
        "2",
        "2",
        [("https://app.example/x.md", "text/html")],
    )
    assert len(zap.parse_report(_one_site(named), "https://app.example")) == 1
    # A report that kept no headers: the ending of the path is all there is.
    bare = _passive(
        "90022",
        "Application Error Disclosure",
        "2",
        "2",
        [("https://app.example/CHANGELOG.txt", "")],
    )
    assert zap.parse_report(_one_site(bare), "https://app.example") == []
    # Another rule is not touched by any of this.
    other = _passive(
        "10021",
        "X-Content-Type-Options Header Missing",
        "1",
        "2",
        [("https://app.example/README.md", "text/markdown")],
    )
    assert len(zap.parse_report(_one_site(other), "https://app.example")) == 1


def test_digits_that_could_be_a_date_are_noted_not_filed() -> None:
    stamp = _passive(
        "10096",
        "Timestamp Disclosure - Unix",
        "1",
        "1",
        [("https://app.example/a", "text/html"), ("https://app.example/b", "text/html")],
    )
    report = _one_site(stamp)
    assert zap.parse_report(report, "https://app.example") == []
    assert zap.noted(report, "https://app.example") == ["Timestamp Disclosure - Unix (2)"]
