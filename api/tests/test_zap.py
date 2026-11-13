"""The ZAP engine: the plan ZAP is given, the options it is started with, its
report read as findings, and the planner's opt-in. ZAP itself is never run
here — a script stands in for it (CI runs the real one in the worker image,
see .github/smoke-zap)."""

import json
import os
import stat
import time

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
    assert context["excludePaths"] == ["https?://[^/]+/admin/.*", r"https?://[^/]+/a\.b.*"]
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
    assert report["template"] == "traditional-json" and report["reportDir"] == "/work"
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
    assert sorted(found) == [
        "Content Security Policy (CSP) Header Not Set",
        "Cookie No HttpOnly Flag",
        "Modern Web Application",
    ]  # what ZAP itself marks a false positive is left out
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
    modern = found["Modern Web Application"]
    assert modern.severity == Severity.INFO and modern.cwe == "CWE-0"
    assert modern.evidence.splitlines()[-1] == "… and 4 more"
    assert len(modern.evidence.splitlines()) == zap.MAX_INSTANCES_SHOWN + 1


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
    assert len(result.findings) == 3 and result.detail == "the spider found 12 URLs"
    assert {f.engine for f in result.findings} == {ScanEngine.ZAP}

    args = (tmp_path / "args").read_text().split()
    assert args[:3] == ["-cmd", "-silent", "-dir"] and args[-2] == "-autorun"
    assert "network.connection.httpProxy.port=9911" in args
    assert "network.ratelimit.rules.rule(0).reqsPerSec=3" in args
    plan = yaml.safe_load((tmp_path / "plan.yaml").read_text())
    assert plan["env"]["contexts"][0]["excludePaths"] == ["https?://[^/]+/admin/.*"]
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
    assert len(result.findings) == 3
    assert result.detail == "zap exited with code 1: Job x failed — what it reported is kept"

    # Warnings (exit code 2) with a report are a run that finished.
    _stand_in(
        tmp_path,
        monkeypatch,
        f'cp "{tmp_path}/report.json" "./{zap.REPORT_NAME}.json"\nexit 2\n',
    )
    result = ZapEngine().run("https://app.example", PROXY)
    assert len(result.findings) == 3 and result.detail == ""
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
    assert len(result.findings) == 3  # what the other address showed is kept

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
    assert result.timed_out is True and len(result.findings) == 3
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
        "Modern Web Application",
    ]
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
    assert len(result.findings) == 3 and "exited with code" not in result.detail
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
    assert "POST forms are not submitted" in note and "no attack requests" in note
    assert "At most 4 request(s)/second for at most 15 min" in note
    assert not any("excluded paths" in n or "fewer than 1" in n for n in on.notes)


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
    assert "ZAP cannot send fewer than 1 request/second" in notes and "rate of 0.5" in notes
    assert "ZAP is told to leave this target's excluded paths alone" in notes

    focus = build_plan(
        ScanProfile.FOCUS,
        ScanIntensity.ACTIVE,
        _target(),
        [{"function_id": "f1", "path": "/api/users", "method": "GET", "name": "Users"}],
        use_zap=True,
        zap_available=True,
    )
    note = next(n for n in focus.notes if n.startswith("ZAP:"))
    assert "its spider does not run" in note and "requested once (GET)" in note


def test_scan_engines_endpoint_says_whether_zap_can_run(client, make_user, login, monkeypatch):
    from app.rbac import Role

    login(make_user(Role.TESTER))
    monkeypatch.setattr(get_settings(), "zap_path", "no-such-zap.sh")
    assert client.get("/api/system/scan-engines").json()["zap"] == {"available": False}
    monkeypatch.setattr(get_settings(), "zap_path", "sh")
    assert client.get("/api/system/scan-engines").json()["zap"] == {"available": True}
