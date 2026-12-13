"""Web messaging read from a page's scripts (app/scanning/web_messaging.py,
WSTG-CLNT-11): a message posted to any origin and a listener that does not
compare the sender's origin are found in a lab page, and the same page
written properly — its hardened twin — is left alone. Nothing is run and
nothing but the target's own pages and script files is asked for."""

from __future__ import annotations

import pytest

from app.enums import Confidence, Severity, TestClass
from app.scanning import check_registry, checks, web_messaging
from app.scanning.checks import CheckContext

from .test_storage_names import BASE, _run

POSTED = "client_scripts.message_posted_to_any_origin"
LISTENER = "client_scripts.message_origin_not_checked"

PAGE = """<!doctype html><html><head><title>Checkout</title>
<script src="/static/pay.js"></script>
<script>{inline}</script>
</head><body><div id="out"></div><iframe id="pay" src="https://pay.example.test/frame"></iframe>
</body></html>"""

# ── the lab case: each line is one thing the check has to find ───────────────
WEAK_INLINE = """
window.addEventListener("message", function (event) {
  document.getElementById("out").innerHTML = event.data.html;
}, false);
"""
WEAK_SCRIPT = """
function resize(ev) { if (ev.origin.indexOf(".example.test") !== -1) { box.height = ev.data; } }
window.addEventListener("message", resize);
parent.postMessage({type: "resize", h: document.body.scrollHeight}, "*");
window.opener.postMessage(JSON.stringify({token: localStorage.getItem("token")}), '*');
"""
# ── its hardened twin: the same page, each of those written properly ─────────
HARD_INLINE = """
window.addEventListener("message", function (event) {
  if (event.origin !== "https://pay.example.test") return;
  document.getElementById("out").textContent = event.data.html;
}, false);
"""
HARD_SCRIPT = """
const PAY = "https://pay.example.test";
function resize(ev) { if (ev.origin !== PAY) { return; } box.height = ev.data; }
window.addEventListener("message", resize);
parent.postMessage({type: "resize", h: document.body.scrollHeight}, PAY);
window.opener.postMessage(JSON.stringify({token: localStorage.getItem("token")}), PAY);
"""


def _site(inline: str, script: str) -> dict[str, tuple[str, str]]:
    return {
        f"{BASE}/": ("text/html", PAGE.format(inline=inline)),
        f"{BASE}/static/pay.js": ("application/javascript", script),
    }


def _of(found, check: str):
    return [f for f in found if f.check == check]


def test_the_lab_page_is_found_and_only_the_targets_own_files_are_asked() -> None:
    found, asked, _looked_up = _run(_site(WEAK_INLINE, WEAK_SCRIPT))
    posted = _of(found, POSTED)
    listeners = _of(found, LISTENER)
    # One finding for the script's two calls; the one that names a token
    # raises it.
    assert [f.endpoint for f in posted] == ["/static/pay.js"]
    assert posted[0].severity == Severity.MEDIUM and "token" in posted[0].evidence
    assert posted[0].cwe == "CWE-201" and posted[0].param == "post-message-target"
    # Two listeners: the inline one checks nothing and writes into the page,
    # the script's compares a part of the origin's text.
    by_place = {f.endpoint: f for f in listeners}
    assert set(by_place) == {"/", "/static/pay.js"}
    assert by_place["/"].title.startswith("Web message listener does not check")
    assert by_place["/"].severity == Severity.MEDIUM and "innerHTML" in by_place["/"].evidence
    assert "by a part of its text" in by_place["/static/pay.js"].title
    assert by_place["/static/pay.js"].severity == Severity.LOW
    assert {f.cwe for f in listeners} == {"CWE-940"}
    for f in posted + listeners:
        assert f.confidence == Confidence.MEDIUM and "lead" in f.description.lower()
        assert checks._in_band(f.severity, f.cvss_vector), (f.title, f.cvss_vector)
        assert f.test_class == TestClass.CLIENT_SCRIPTS.value
        entry = check_registry.get(f.check)
        assert entry is not None and f.cwe in entry.cwe and f.cvss_vector in entry.cvss
    # Read, never run: GETs of the page and its own script, nothing else.
    assert {(m, u) for m, u in asked} <= {("GET", f"{BASE}/"), ("GET", f"{BASE}/static/pay.js")}


def test_the_hardened_twin_is_silent() -> None:
    found, _asked, _looked_up = _run(_site(HARD_INLINE, HARD_SCRIPT))
    assert _of(found, POSTED) == [] and _of(found, LISTENER) == []


def test_a_script_is_reported_once_however_many_pages_load_it() -> None:
    site = _site(WEAK_INLINE, WEAK_SCRIPT)
    site[f"{BASE}/orders"] = site[f"{BASE}/"]
    ctx = CheckContext()
    first, _a, _l = _run(site, ctx=ctx)
    again, _a, _l = _run(site, f"{BASE}/orders", ctx=ctx)
    assert len(_of(first, POSTED)) == 1 and len(_of(first, LISTENER)) == 2
    assert _of(again, POSTED) == [] and _of(again, LISTENER) == []


@pytest.mark.parametrize(
    "script",
    [
        # a whole-origin comparison, in each of the usual spellings
        'window.addEventListener("message", (e) => { if (e.origin !== OK) return; go(e.data); });',
        'addEventListener("message", ({origin, data}) => { if (origin === ORIGIN) go(data); });',
        "window.onmessage = function (m) { if (ALLOWED.has(m.origin)) { go(m.data); } };",
        # the sender's window is compared: a frame the page made itself
        'self.addEventListener("message", t => { t.source === fr.contentWindow && go(t.data) });',
        # the event is handed on whole: the check may be made there, unseen
        'window.addEventListener("message", e => router.dispatch(e));',
        # the handler is defined in another file: nothing to judge
        'window.addEventListener("message", onFrameMessage);',
        # a worker's and a channel's messages carry no origin to check
        'worker.addEventListener("message", function (e) { box.innerHTML = e.data; });',
        "channel.port1.onmessage = (e) => { box.innerHTML = e.data; };",
        # a listener that does not read the message
        'window.addEventListener("message", function () { counter += 1; });',
    ],
)
def test_what_the_text_does_not_decide_is_not_reported(script: str) -> None:
    assert web_messaging.listeners(script) == []


@pytest.mark.parametrize(
    "script",
    [
        'frame.contentWindow.postMessage(msg, "https://pay.example.test");',
        "frame.contentWindow.postMessage(msg, PAY_ORIGIN);",
        "frame.contentWindow.postMessage(msg, location.origin);",
        "port.postMessage(data, [buffer]);",  # a channel's port: no origin
        "worker.postMessage({cmd: '*'});",  # the star is the message
        'w.postMessage(msg, {targetOrigin: "https://pay.example.test"});',
    ],
)
def test_a_message_with_a_named_receiver_is_not_reported(script: str) -> None:
    assert web_messaging.posted_to_any_origin(script) == []


def test_the_spellings_of_any_origin_are_all_read() -> None:
    script = """
    a.postMessage(one, "*");
    b.postMessage(two, '*');
    c.postMessage(three, `*`);
    d.postMessage(four, {targetOrigin: "*"});
    e.postMessage(wrap("(", ")"), "*");
    """
    assert len(web_messaging.posted_to_any_origin(script)) == 5
    assert not any(p.names_a_credential for p in web_messaging.posted_to_any_origin(script))


def test_a_part_of_the_origin_is_told_from_no_check_at_all() -> None:
    part = (
        'window.addEventListener("message", function (e) '
        '{ if (e.origin.endsWith("shop.test")) go(e.data); });'
    )
    none = 'window.addEventListener("message", function (e) { eval(e.data); });'
    (a,) = web_messaging.listeners(part)
    (b,) = web_messaging.listeners(none)
    assert (a.check, b.check) == (web_messaging.PART, web_messaging.NONE)
    assert "endsWith" in a.how and b.sinks == ("eval",)


def test_text_that_is_not_script_and_text_too_long_do_no_harm() -> None:
    assert web_messaging.inline_scripts(
        '<script src="/a.js"></script><script type="application/json">{"a":1}</script>'
        "<script>window.x=1</script><SCRIPT type=module>import a</SCRIPT>"
    ) == ["window.x=1", "import a"]
    # A call that never closes, and a very long line, are read to a bound.
    unclosed = 'x.postMessage(a, "*"' + " " * 50_000
    assert web_messaging.posted_to_any_origin(unclosed) == []
    long = "a" * (web_messaging.MAX_TEXT + 10) + ' x.postMessage(a, "*");'
    assert web_messaging.posted_to_any_origin(long[: web_messaging.MAX_TEXT]) == []
