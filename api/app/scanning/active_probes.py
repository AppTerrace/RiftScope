"""Active probes of the parameters a page really has.

The reflection and redirect checks ask a page about a list of likely names.
The two checks here ask about the names the page is *known* to take — its own
address's, those of its forms and links, those a crawl or a rendering crawl
saw requested, those of an approved function — and send each a small number
of requests that show a weakness without using it:

``injection_probes``
    - **template injection**: one value that is arithmetic in the common
      template syntaxes. A product in the answer means the value was run as a
      template expression. Nothing but a multiplication is asked for.
    - **header injection**: a value with a line break and a header of ours
      after it. That header in the answer means the value reaches the
      response's headers unencoded.
    - **path traversal**, for a parameter that names a file (by its name or
      by what it holds): a path that climbs to ``/etc/passwd``, then to
      ``win.ini``. The file's unmistakable first lines in the answer mean the
      parameter chooses which file is read. Both files are readable by every
      user of their system and hold no secret; one line is kept as evidence.

``out_of_band``
    - **server-side request forgery**: a parameter that holds or names an
      address is handed one of the callback listener's (app/oast), and so are
      two request headers some servers fetch. A request arriving there means
      the server fetches what it is handed. Needs a listener the target can
      reach; without one the check is not planned. Where the listener also
      answers DNS for a zone (app/oast/dns.py) the address carries a name of
      its own, and a lookup of that name is heard too. A lookup alone is
      weaker than a request — it shows that the value reached something that
      resolves names — and is filed as a lead for a person to confirm.

GET only, like every built-in check, and a page whose address is named for
what it does (``/cart/add``) is left alone, as the reflection check leaves it.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.oast.session import OobSession, Planted
    from app.oast.store import Hit
    from app.scanning.checks import CheckContext
    from app.scanning.transport import ScopedHttpClient, ScopedResponse

# Parameters probed per page, and the most each costs: the planner's estimate
# is these multiplied out.
MAX_INJECTION_PARAMS = 8
INJECTION_REQUESTS_PER_PARAM = 4  # template, header, two traversal paths
MAX_OOB_PARAMS = 6
OOB_HOST_REQUESTS = 1  # the header probe, once per run

# A parameter that names a file: by its own name…
_FILE_NAMES = frozenset(
    {
        "file", "filename", "filepath", "path", "pathname", "page", "doc", "document",
        "template", "tpl", "include", "inc", "dir", "folder", "download", "load", "read",
        "view", "img", "image", "src", "lang", "locale", "language", "style", "theme",
        "module", "layout", "attachment", "report", "log",
    }
)  # fmt: skip
# …or by what it holds: a path, or a name with an extension.
_FILE_VALUE = re.compile(r"[/\\]|\.[A-Za-z0-9]{2,5}$")
# A parameter that names an address.
_URL_NAMES = frozenset(
    {
        "url", "uri", "link", "href", "src", "source", "dest", "destination", "redirect",
        "redirect_uri", "redirect_url", "return", "returnurl", "return_url", "next", "target",
        "callback", "callback_url", "webhook", "webhook_url", "feed", "rss", "host", "domain",
        "site", "endpoint", "proxy", "fetch", "load", "image", "image_url", "img", "avatar",
        "avatar_url", "open", "to", "out", "continue", "goto", "ref", "reference", "import",
        "remote", "website", "page_url",
    }
)  # fmt: skip
_URL_VALUE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[:/]|$)", re.I)

_PASSWD_LINE = re.compile(r"root:[^:\n]{0,40}:0:0:[^\n]{0,120}")
_WIN_INI = re.compile(r"(?i)for 16-bit app support|\[fonts\][\s\S]{0,400}\[extensions\]")
_TRAVERSALS = (
    ("../" * 8 + "etc/passwd", "/etc/passwd"),
    ("..\\" * 8 + "windows\\win.ini", "win.ini"),
)
_CRLF_HEADER = "x-rs-probe"
# The headers some servers fetch the address in: where the visitor came from,
# and a device description a few gateways still download.
_OOB_HEADERS = ("Referer", "X-Wap-Profile")


def _names(client: ScopedHttpClient, url: str, ctx: CheckContext, most: int) -> list[str]:
    """The parameter names the page is known to take: those the run was given
    for it (a crawl's, a retest's), then the page's own."""
    from app.scanning import checks

    found = list(dict.fromkeys(ctx.found_params))
    if ctx.page_params:
        # The names in the address itself, whatever it answers with — an API's
        # endpoint is JSON, and has no form or link to read a name from —
        # then those the page shows for its own address.
        own = [n for n in _values(url) if n and len(n) <= 100 and set(n) <= checks._PARAM_NAME_OK]
        found += [n for n in own if n not in found]
        found += [n for n in checks._page_params(client, url, ctx) if n not in found]
    return found[:most]


def _values(url: str) -> dict[str, str]:
    try:
        return dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    except ValueError:
        return {}


def names_a_file(name: str, value: str) -> bool:
    return name.lower() in _FILE_NAMES or bool(value and _FILE_VALUE.search(value))


def names_an_address(name: str, value: str) -> bool:
    return name.lower() in _URL_NAMES or bool(value and _URL_VALUE.search(value))


# ── Injection probes ─────────────────────────────────────────────────────────


def _template_probe() -> tuple[str, dict[int, str]]:
    """A value that is a multiplication in four template syntaxes, each with
    factors of its own, and what each product would mean."""
    forms = (
        ("{{%d*%d}}", "{{ … }} (Jinja2, Twig, Nunjucks and their like)"),
        ("${%d*%d}", "${ … } (FreeMarker, Thymeleaf, expression language)"),
        ("<%%= %d*%d %%>", "<%= … %> (ERB, EJS, JSP)"),
        ("#{%d*%d}", "#{ … } (Ruby, Pug, expression language)"),
    )
    parts: list[str] = []
    products: dict[int, str] = {}
    for form, said in forms:
        a, b = 1000 + secrets.randbelow(9000), 1000 + secrets.randbelow(9000)
        parts.append(form % (a, b))
        products[a * b] = f"{form % (a, b)} = {a * b}, the syntax {said}"
    return "rs" + "".join(parts), products


def _template_finding(endpoint: str, field: str, sent: str, said: str, status: int) -> RawFinding:
    return RawFinding(
        title=f"Parameter '{field}' is evaluated as a template expression",
        description=(
            f"A multiplication written in template syntax in '{field}' came back as its "
            "product: the value is run by the server's template engine instead of being "
            "shown. Most template engines let an expression reach objects of the program, "
            "which is how server-side template injection becomes reading files or running "
            "commands. Only the multiplication was sent — a human must confirm how far the "
            "expression language goes here."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-1336",
        owasp_category="A03:2021",
        # AC:H: evaluation was shown, not what it can reach.
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        endpoint=endpoint,
        param=field,
        evidence=f"Sent {field}={sent!r} -> HTTP {status}; the answer holds the product: {said}.",
        check="injection_probes.template_injection",
    )


def _header_finding(endpoint: str, field: str, marker: str, status: int) -> RawFinding:
    return RawFinding(
        title=f"Parameter '{field}' can add a header to the response",
        description=(
            f"A line break in '{field}' was written into the response's headers as it was "
            "sent, and the line after it arrived as a header of its own. Whoever sets the "
            "parameter can then set headers for the visitor — a cookie, a redirect — or, "
            "with a second line break, the page itself (response splitting)."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        cwe="CWE-113",
        owasp_category="A03:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        endpoint=endpoint,
        param=field,
        evidence=(
            f"Sent {field}='rs' + CR LF + 'X-Rs-Probe: {marker}' -> HTTP {status}; the response "
            f"carries the header X-Rs-Probe: {marker}."
        ),
        check="injection_probes.header_injection",
    )


def _traversal_finding(
    endpoint: str, field: str, sent: str, name: str, line: str, status: int
) -> RawFinding:
    return RawFinding(
        title=f"Parameter '{field}' reads files outside the application (path traversal)",
        description=(
            f"A path that climbs out of the application's directory in '{field}' was "
            f"answered with the contents of {name}: the parameter chooses which file the "
            "server reads. Whatever the application's user can read is then readable — "
            "its configuration and credentials first of all. Only this one file, which "
            "every user of the system may read, was asked for."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-22",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        endpoint=endpoint,
        param=field,
        evidence=(
            f"Sent {field}={sent!r} -> HTTP {status}; the answer holds a line of {name}:\n"
            f"{line[:160]}"
        ),
        check="injection_probes.path_traversal",
    )


def check_injection_probes(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    from app.scanning import checks

    if checks._action_link(client, base_url, ctx):
        return
    endpoint = urlsplit(base_url).path or "/"
    own = _values(base_url)
    cut: list[str] = []
    plain: ScopedResponse | None = None
    plain_asked = False

    def page_says(pattern: re.Pattern[str]) -> bool:
        """Whether the page shows this without any probe (asked once)."""
        nonlocal plain, plain_asked
        if not plain_asked:
            plain_asked = True
            plain = checks._page(client, base_url, ctx)
        return plain is not None and pattern.search(plain.text or "") is not None

    try:
        for field in _names(client, base_url, ctx, MAX_INJECTION_PARAMS):
            # Template injection.
            value, products = _template_probe()
            resp = checks._probe_page(client, checks._with_query(base_url, {field: value}), cut)
            if resp is not None:
                body = resp.text or ""
                for product, said in products.items():
                    if str(product) in body:
                        yield _template_finding(endpoint, field, value, said, resp.status)
                        break
            # Header injection.
            marker = secrets.token_hex(4)
            resp = checks._safe_get(
                client,
                checks._with_query(base_url, {field: f"rs\r\nX-Rs-Probe: {marker}"}),
            )
            if resp is not None and marker in resp.headers.get(_CRLF_HEADER, ""):
                yield _header_finding(endpoint, field, marker, resp.status)
            # Path traversal, where the parameter names a file.
            if not names_a_file(field, own.get(field, "")):
                continue
            for path, name in _TRAVERSALS:
                resp = checks._safe_get(client, checks._with_query(base_url, {field: path}))
                if resp is None:
                    continue
                pattern = _PASSWD_LINE if name == "/etc/passwd" else _WIN_INI
                found = pattern.search(resp.text or "")
                if found is not None and not page_says(pattern):
                    yield _traversal_finding(
                        endpoint, field, path, name, found.group(0), resp.status
                    )
                    break
    finally:
        checks._say_cut(ctx, cut)


# ── Out of band ──────────────────────────────────────────────────────────────


def _after(seconds: float) -> str:
    """How long after a probe its callback came, in the unit that reads."""
    if seconds < 120:
        return f"{seconds:.1f} s"
    if seconds < 2 * 3600:
        return f"{seconds / 60:.0f} minutes"
    return f"{seconds / 3600:.1f} hours"


def only_looked_up(hits: list[Hit]) -> bool:
    """Whether a probe's callbacks are lookups of its name and nothing more."""
    return bool(hits) and all(h.kind == "dns" for h in hits)


def _lookup_finding(
    planted: Planted, hits: list[Hit], what: str, late: str, stage: str
) -> RawFinding:
    """A probe whose name was looked up, and whose address nobody fetched.

    It is a lead, not a finding: the lookup shows that the value reached
    something that resolves names. That is the application's server as a
    rule — one that may fetch what it is handed and is kept from connecting
    out — and it can also be a mail filter, a log pipeline or a security
    product reading what the application was sent. Low confidence says so,
    and keeps it out of a report's numbers until a person has looked."""
    first = hits[0]
    waited = max(0.0, (first.received_at - planted.at).total_seconds())
    return RawFinding(
        title=f"The name in {what} is looked up from the server's side (possible request forgery)",
        description=(
            f"An address of RiftScope's callback listener, written with a name of its own, "
            f"was sent in {what}. No request for the address arrived, but the name was "
            "looked up: something that was given the value resolves names it finds there. "
            "That is the first step of fetching an address, and a server that takes it may "
            "fetch addresses only it can reach — an internal service, a cloud metadata "
            "endpoint — while being kept from reaching the listener. It can also be "
            "something beside the application that reads what it was sent: a mail filter, a "
            "log pipeline, a security product. The lookup came from a resolver, not from "
            "the target, so who asked cannot be told from here. A human must confirm "
            "whether the application fetches what it is handed."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        cwe="CWE-918",
        owasp_category="A10:2021",
        # AC:H: a lookup was seen, not a fetch.
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:L/A:N",
        endpoint=planted.endpoint,
        param=planted.param,
        evidence=(
            f"Sent {planted.sent}. {_after(waited)} later the callback listener's DNS "
            f"responder was asked for {first.path} by "
            f"{first.remote_addr or 'an unknown address'} (a resolver's address, as a rule)"
            + (f"; {len(hits)} lookup(s) in all" if len(hits) > 1 else "")
            + ". No request for the address arrived."
            + late
        ),
        check=f"{stage}.name_looked_up",
    )


def _oob_finding(
    planted: Planted,
    hits: list[Hit],
    target_ips: set[str],
    *,
    late: str = "",
    stage: str = TestClass.OUT_OF_BAND.value,
) -> RawFinding:
    """The finding of one probe that was called back. ``late``: a sentence
    for the evidence, where the callback came after the run had ended.
    ``stage``: whose probe it was, where not this check's own (the input
    tests', a model's request): the finding names that stage's check
    (app/scanning/check_registry.yaml)."""
    if planted.param.startswith("header:"):
        what = f"the {planted.param.split(':', 1)[1]} request header"
    else:
        what = f"parameter '{planted.param}'"
    if only_looked_up(hits):
        return _lookup_finding(planted, hits, what, late, stage)
    lookups = sum(1 for h in hits if h.kind == "dns")
    hits = [h for h in hits if h.kind != "dns"]
    first = hits[0]
    waited = max(0.0, (first.received_at - planted.at).total_seconds())
    from_target = first.remote_addr in target_ips
    return RawFinding(
        title=f"Server fetches the address in {what} (server-side request forgery)",
        description=(
            f"An address of RiftScope's callback listener was sent in {what}, and a request "
            "for it arrived there: something on the server's side fetches the address it is "
            "handed. Pointed at an address only the server can reach — an internal service, "
            "a cloud metadata endpoint — the same fetch is made from inside. "
            + (
                "The request came from the target's own address. "
                if from_target
                else "The request came from an address that is not the target's: an outbound "
                "proxy or a gateway in front of it, as a rule — or something else that reads "
                "the target's traffic or logs and opens what it finds there. "
            )
            + "A human must confirm what the fetch can reach and whether its answer is shown."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH if from_target else Confidence.MEDIUM,
        cwe="CWE-918",
        owasp_category="A10:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        endpoint=planted.endpoint,
        param=planted.param,
        evidence=(
            f"Sent {planted.sent}. {_after(waited)} later the callback listener received "
            f"{first.method} {first.path} from {first.remote_addr or 'an unknown address'}"
            + (f" (User-Agent: {first.user_agent})" if first.user_agent else "")
            + (f"; {len(hits)} request(s) in all." if len(hits) > 1 else ".")
            + (f" Its name was looked up by DNS as well ({lookups} lookup(s))." if lookups else "")
            + late
        ),
        check=f"{stage}.address_fetched",
    )


def heard(ctx: CheckContext, *, settled: bool = False) -> Iterator[RawFinding]:
    """A finding for each probe that has been called back since last asked.
    One that was only looked up by name is reported once the run has
    ``settled`` — the request that says more usually follows the lookup."""
    oob: OobSession | None = ctx.oob
    if oob is None:
        return
    for planted, hits in oob.heard(settled=settled, target_ips=ctx.target_ips):
        rf = _oob_finding(planted, hits, ctx.target_ips)
        rf.test_class = TestClass.OUT_OF_BAND.value
        yield rf


def settle(ctx: CheckContext) -> Iterator[RawFinding]:
    """After the last probe of a run: wait out its grace, then report what
    was heard. A callback that comes later than that is not lost: what each
    address was for is kept with the callbacks, and the housekeeping pass
    files it (app/oast/late.py)."""
    oob: OobSession | None = ctx.oob
    if oob is None or not oob.planted:
        return
    if oob.unanswered_of():
        oob.wait()
    yield from heard(ctx, settled=True)


def check_out_of_band(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    from app.scanning import checks

    oob: OobSession | None = ctx.oob
    if oob is None:
        if "oob-missing" not in ctx.once:
            ctx.once.add("oob-missing")
            ctx.gaps.append(
                "no callback address is configured (RS_OAST_PUBLIC_URL), so nothing could "
                "be handed to the target to fetch"
            )
        return
    if not oob.listening():
        if "oob-silent" not in ctx.once:
            ctx.once.add("oob-silent")
            ctx.gaps.append(
                "the callback listener is not running (python -m app.oast): no address "
                "was handed to the target, since nobody would have heard it fetched"
            )
        return
    if checks._action_link(client, base_url, ctx):
        return
    endpoint = urlsplit(base_url).path or "/"

    def note_ips(resp: ScopedResponse | None) -> None:
        if resp is not None:
            ctx.target_ips.update(resp.resolved_ips or ())

    if "oob-headers" not in ctx.once:
        # About the site, not the page: once per run, at the first page.
        ctx.once.add("oob-headers")
        headers: dict[str, str] = {}
        for name in _OOB_HEADERS:
            planted = oob.plant(endpoint, f"header:{name}", f"the request header {name}: {{url}}")
            headers[name] = planted.url
        note_ips(checks._safe_get(client, base_url, headers))
    own = _values(base_url)
    asked = 0
    for field in _names(client, base_url, ctx, MAX_INJECTION_PARAMS + MAX_OOB_PARAMS):
        if asked >= MAX_OOB_PARAMS:
            break
        if not names_an_address(field, own.get(field, "")):
            continue
        asked += 1
        planted = oob.plant(endpoint, field, f"{field}={{url}}")
        note_ips(checks._safe_get(client, checks._with_query(base_url, {field: planted.url})))
    # What has come back so far — for this page's probes or an earlier one's.
    yield from heard(ctx)
