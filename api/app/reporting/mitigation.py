"""Pick the remediation advice shown for a finding, in the app and in reports.

Every finding gets one, from the most specific source available:

  1. ``header``    — a security header that is missing or set to a value that
                     does not protect: the exact header and value to send.
  2. ``component`` — a known-vulnerable version (the finding carries CVE ids):
                     upgrade, with the NVD entry for each CVE.
  3. ``playbook``  — a fix written for what this check found, naming the cookie,
                     parameter, path or method involved (cookie flags, CORS, open
                     redirect, reflected input, exposed files, directory listing,
                     verbose errors, HTTP methods, cleartext transport, banners,
                     TLS certificates and legacy protocol versions, security.txt
                     and robots.txt, mixed content, subresource integrity, caching
                     of signed-in pages, exposed API documentation, GraphQL
                     introspection).
  4. ``library``   — the resolution library's guide for the CWE (stack-aware).
                     Not used for informational findings, whose CWE is often a
                     loose label (an IPv6 DNS record tagged CWE-200).
  5. ``engine``    — the scan engine's own advice (a Nuclei template's remediation).
                     For a finding from the APK analysis this comes first: its
                     checks write advice for the app, and sources 1-4 are about
                     a web server.
  6. ``informational`` / ``generic`` — a plain next step when nothing else fits.

A CWE alone is too coarse to choose by: the header checks share CWE-1021 and
CWE-693 with clickjacking and MIME sniffing, and a vulnerable Apache carries the
CWE of its bug (path traversal), not "upgrade me". So 1-3 key on what the check
reported, and the CWE library is the fallback.

Beyond the advice itself each result carries:

  ``action``        the one-line recommendation used in summary tables;
  ``code_example``  configuration or code for the target's stack;
  ``verify``        how to confirm the fix: commands to run and what to expect;
  ``engine_advice`` the scan engine's own text, when another source was chosen.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable
from urllib.parse import urlsplit

from app.enums import ACCOUNT_TEST_CLASSES, BASELINE_TEST_CLASSES, NETWORK_TEST_CLASSES
from app.reporting import remediation_snippets as snippets
from app.reporting.i18n import t

# header -> (recommended value, what it protects against: en, id)
_HEADERS: dict[str, tuple[str, str, str]] = {
    "content-security-policy": (
        "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        "limits where scripts, styles and frames may load from, which blunts cross-site "
        "scripting and data injection",
        "membatasi sumber skrip, gaya, dan bingkai yang boleh dimuat, sehingga meredam "
        "cross-site scripting dan injeksi data",
    ),
    "x-frame-options": (
        "DENY",
        "stops other sites from framing the page for clickjacking",
        "mencegah situs lain membingkai halaman untuk clickjacking",
    ),
    "x-content-type-options": (
        "nosniff",
        "stops browsers from guessing a response's type and running it as script",
        "mencegah peramban menebak tipe respons dan menjalankannya sebagai skrip",
    ),
    "referrer-policy": (
        "strict-origin-when-cross-origin",
        "keeps full URLs, which can carry tokens or IDs, from leaking to other sites",
        "mencegah URL lengkap, yang dapat memuat token atau ID, bocor ke situs lain",
    ),
    "permissions-policy": (
        "camera=(), microphone=(), geolocation=(), payment=()",
        "switches off browser features the site does not use, so injected code cannot use them",
        "menonaktifkan fitur peramban yang tidak dipakai situs, sehingga kode sisipan tidak "
        "dapat memakainya",
    ),
    "cross-origin-opener-policy": (
        "same-origin",
        "isolates the page from windows opened by other sites (cross-window attacks, XS-Leaks)",
        "mengisolasi halaman dari jendela yang dibuka situs lain (serangan lintas jendela, "
        "XS-Leaks)",
    ),
    "cross-origin-resource-policy": (
        "same-origin",
        "stops other sites from embedding or reading the site's resources (Spectre-style "
        "side channels, hotlinking)",
        "mencegah situs lain menyematkan atau membaca sumber daya situs (kanal samping gaya "
        "Spectre, hotlinking)",
    ),
    "strict-transport-security": (
        "max-age=31536000; includeSubDomains",
        "forces HTTPS on every visit, so connections cannot be downgraded and intercepted",
        "memaksa HTTPS pada setiap kunjungan, sehingga koneksi tidak dapat diturunkan dan disadap",
    ),
}

_HEADER_REFS = ["https://owasp.org/www-project-secure-headers/"]
_HEADER_EXTRA_REFS = {
    "content-security-policy": "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
    "strict-transport-security": "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
}
_HEADER_RE = re.compile(r"^Missing security header:\s*([a-z0-9-]+)", re.I)
_WEAK_HEADER_RE = re.compile(r"^Weak security header:\s*([a-z0-9-]+)", re.I)
_COMPONENT_RE = re.compile(r"^Known-vulnerable version:\s*(.+?)\s*\(CVE-", re.I)
_JS_LIBRARY_RE = re.compile(r"^Known-vulnerable JavaScript library:\s*(.+?)\s*$", re.I)
# (Not the checks that ask as an account: app/scanning/retest.py says why.)
_RETESTABLE = {tc.value for tc in BASELINE_TEST_CLASSES} - {tc.value for tc in ACCOUNT_TEST_CLASSES}
_NETWORK = {tc.value for tc in NETWORK_TEST_CLASSES}


def _first_sentence(text: str) -> str:
    text = " ".join(text.split())
    m = re.match(r"(.+?[.!?])(\s|$)", text)
    return (m.group(1) if m else text)[:220]


# ── Where the finding lives, for the verification commands ───────────────────


def _root(f: dict) -> str:
    """scheme://host[:port] of the finding's target."""
    base = f.get("base_url") or ""
    if base:
        parts = urlsplit(base)
        return f"{parts.scheme}://{parts.netloc}"
    return f"https://{f.get('target_hostname') or 'TARGET'}"


def _served_path(f: dict) -> str:
    """The finding's endpoint — or, where that stands for a file whose name
    changes with each build (``/assets/vendor.*.js``), the file as the
    evidence names it: that is the one a command can ask for."""
    endpoint = f.get("endpoint") or ""
    if "*" not in endpoint:
        return endpoint
    pattern = re.escape(endpoint).replace(r"\*", r"[^/\s*]+")
    named = re.search(pattern, f.get("evidence") or "")
    return named.group() if named else endpoint


def _page(f: dict) -> str:
    """The URL the finding was observed at (the site root when it has no path)."""
    endpoint = _served_path(f)
    return _root(f) + (endpoint if endpoint.startswith("/") else "/")


def _step(run: str, expect: str) -> dict:
    return {"run": run, "expect": expect}


def _grep_header(url: str, header: str, extra: str = "") -> str:
    return f"curl -sI {extra}{shlex.quote(url)} | grep -i '^{header}'"


def _pick(table: dict[str, tuple[str, str]], stack: str) -> tuple[str, str]:
    return table.get(stack) or table["generic"]


def _advice(
    kind: str,
    lang: str,
    *,
    code: tuple[str, str] = ("", ""),
    references: list[str],
    verify: list[dict],
    short_key: str | None = None,
    source: str = "playbook",
    summary: str = "",
    **fmt: str,
) -> dict:
    """Assemble a playbook's advice from its string block (see remediation_text)."""
    return {
        "source": source,
        "title": t(lang, f"mit.{kind}.title", **fmt),
        "summary": summary,
        "short_term": t(lang, short_key or f"mit.{kind}.short", **fmt),
        "permanent_fix": t(lang, f"mit.{kind}.permanent", **fmt),
        "code_example": code[0],
        "code_language": code[1],
        "references": references,
        "action": t(lang, f"mit.{kind}.action", **fmt),
        "verify": verify,
    }


# ── 1. Security headers ──────────────────────────────────────────────────────


def _header(header: str, lang: str, stack: str, f: dict, weak: bool = False) -> dict | None:
    spec = _HEADERS.get(header.lower())
    if spec is None:
        return None
    value, why_en, why_id = spec
    name = "-".join(p.capitalize() for p in header.split("-"))
    code, code_lang = snippets.set_header_snippet(stack, name, value)
    permanent = t(lang, "mit.header.permanent", header=name, value=value)
    if header.lower() == "content-security-policy":
        permanent += t(lang, "mit.header.csp_rollout")
    extra = _HEADER_EXTRA_REFS.get(header.lower())
    out = {
        "source": "header",
        "title": t(lang, "mit.header.title", header=name),
        "summary": t(
            lang, "mit.header.summary", header=name, why=why_id if lang == "id" else why_en
        ),
        "short_term": t(lang, "mit.header.short"),
        "permanent_fix": permanent,
        "code_example": code,
        "code_language": code_lang,
        "references": [*_HEADER_REFS, *([extra] if extra else [])],
        "action": t(lang, "mit.header.action", header=name, value=value),
        "verify": [_step(_grep_header(_page(f), header.lower()), t(lang, "mit.header.expect"))],
    }
    if weak:
        # The header is there but its value does not protect: say what is wrong
        # with it (the check's own words) and what to send instead.
        out["title"] = t(lang, "mit.weak.title", header=name)
        out["summary"] = f.get("description") or out["summary"]
        out["short_term"] = t(lang, "mit.weak.short")
        out["action"] = t(lang, "mit.weak.action", header=name, value=value)
    return out


# ── 2. Known-vulnerable component ────────────────────────────────────────────


def _component(f: dict, lang: str) -> dict:
    cves = [c.strip() for c in f["cve"].split(",") if c.strip()]
    verify: list[dict] = []
    # "Known-vulnerable version: Apache/2.4.49 (CVE-…)" names what to upgrade;
    # so does "Known-vulnerable JavaScript library: jQuery 1.12.4".
    named = _COMPONENT_RE.match(f["title"]) or _JS_LIBRARY_RE.match(f["title"])
    component = named.group(1).strip() if named else ""
    if f.get("test_class") == "banner_disclosure":
        verify.append(
            _step(
                _grep_header(_page(f), "server\\|^x-powered-by"),
                t(lang, "mit.component.expect", cves=", ".join(cves[:3])),
            )
        )
    elif f.get("test_class") == "client_scripts":
        # Filed under the script itself (its banner says the version), or under
        # the page that loads it from another host (its <script> tag does).
        endpoint = f.get("endpoint") or "/"
        is_script = endpoint.lower().endswith((".js", ".mjs"))
        run = (
            f"curl -s {shlex.quote(_page(f))} | head -c 400"
            if is_script
            else f"curl -s {shlex.quote(_page(f))} | grep -io '<script[^>]*src=[^>]*>'"
        )
        verify.append(
            _step(
                run,
                t(
                    lang,
                    "mit.jslib.expect",
                    component=component.rsplit(" ", 1)[0] or component,
                    cves=", ".join(cves[:3]),
                ),
            )
        )
    else:
        verify.append(_step("", t(lang, "mit.verify.rescan")))
    return {
        "source": "component",
        "title": t(lang, "mit.component.title_named", component=component)
        if component
        else t(lang, "mit.component.title"),
        "summary": f["description"] or t(lang, "mit.component.summary"),
        "short_term": t(lang, "mit.component.short"),
        "permanent_fix": t(lang, "mit.component.permanent", cves=", ".join(cves)),
        "code_example": "",
        "code_language": "",
        "references": [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves],
        "action": t(lang, "mit.component.action", cves=", ".join(cves[:3])),
        "verify": verify,
    }


# ── 3. Playbooks: one per thing a built-in check reports ─────────────────────

# The cookie's name in a line of the cookie check's evidence, as the check
# writes it now (cookie "sid" lacks …) and as it used to (Set-Cookie sid: missing …).
_COOKIE_NAME_RE = re.compile(r'^(?:cookie "([^"\n]+)" |Set-Cookie (\S+): missing)', re.M)
_OWASP_CS = "https://cheatsheetseries.owasp.org/cheatsheets"
# The guide's pages of the version the methodology cites (v4.2,
# app/methodology.py): "latest" is the edition in development, whose cases
# are renumbered and renamed as it is written.
_WSTG = "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing"
# A case the guide gained after v4.2 has no page of that version. It is
# linked where it stands today; that address may move.
_WSTG_IN_DEVELOPMENT = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing"


def _banner(f: dict, lang: str, stack: str) -> dict:
    header = (f.get("param") or "server").lower()
    name = "-".join(p.capitalize() for p in header.split("-"))
    return _advice(
        "banner",
        lang,
        code=snippets.banner_snippet(header, stack),
        references=[
            f"{_WSTG}/01-Information_Gathering/02-Fingerprint_Web_Server",
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
        verify=[_step(_grep_header(_page(f), header), t(lang, "mit.banner.expect", header=name))],
        header=name,
    )


def _cookie(f: dict, lang: str, stack: str) -> dict:
    found = [new or old for new, old in _COOKIE_NAME_RE.findall(f.get("evidence") or "")]
    names = ", ".join(found[:5]) or ("cookie sesi" if lang == "id" else "session cookies")
    return _advice(
        "cookie",
        lang,
        code=_pick(snippets.COOKIE, stack),
        references=[
            f"{_OWASP_CS}/Session_Management_Cheat_Sheet.html",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
        ],
        verify=[_step(_grep_header(_page(f), "set-cookie"), t(lang, "mit.cookie.expect"))],
        names=names,
    )


def _cors(f: dict, lang: str, stack: str) -> dict:
    param = f.get("param") or ""
    variant = {
        "origin": "origin",
        "origin-null": "null",
        "origin-prefix": "lookalike",
        "origin-suffix": "lookalike",
        "origin-cleartext": "lookalike",
    }.get(param, "wildcard")
    host = urlsplit(_root(f)).hostname or "TARGET"
    probe = {
        "origin-null": "null",
        # The origin the check was let in with: the site's own name, with
        # something of the sender's attached, or over plain HTTP.
        "origin-prefix": f"https://{host}.attacker.example",
        "origin-suffix": f"https://attacker{host}",
        "origin-cleartext": f"http://{urlsplit(_root(f)).netloc}",
    }.get(param, "https://attacker.example")
    return _advice(
        "cors",
        lang,
        short_key=f"mit.cors.short.{variant}",
        code=_pick(snippets.CORS, stack),
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
            "https://portswigger.net/web-security/cors",
        ],
        verify=[
            _step(
                _grep_header(
                    _page(f), "access-control-allow", extra=f"-H {shlex.quote('Origin: ' + probe)} "
                ),
                t(lang, "mit.cors.expect"),
            )
        ],
    )


def _with_query(f: dict, param: str, value: str) -> str:
    return f"{_page(f)}?{param}={value}"


def _redirect(f: dict, lang: str, stack: str) -> dict:
    param = f.get("param") or "next"
    url = _with_query(f, param, "https://example.org/")
    return _advice(
        "redirect",
        lang,
        code=_pick(snippets.REDIRECT, stack),
        references=[
            f"{_OWASP_CS}/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/601.html",
        ],
        verify=[_step(_grep_header(url, "location"), t(lang, "mit.redirect.expect"))],
        param=param,
    )


def _xss(f: dict, lang: str, stack: str) -> dict:
    param = f.get("param") or "q"
    url = _with_query(f, param, "rsProbe%27%22%3Cx%3E")
    return _advice(
        "xss",
        lang,
        code=_pick(snippets.XSS, stack),
        references=[
            f"{_OWASP_CS}/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/79.html",
        ],
        # What follows the marker, wherever it lands: a value encoded for text
        # may still carry a raw quote into an attribute or a script.
        verify=[
            _step(
                f"curl -s {shlex.quote(url)} | grep -o 'rsProbe.\\{{0,24\\}}'",
                t(lang, "mit.xss.expect"),
            )
        ],
        param=param,
    )


def _sqli(f: dict, lang: str, stack: str) -> dict:
    param = f.get("param") or "id"
    url = _with_query(f, param, "1%27")
    return _advice(
        "sqli",
        lang,
        code=(
            "# Python (DB-API): the driver sends the value apart from the SQL\n"
            'cur.execute("SELECT * FROM items WHERE id = %s", (item_id,))\n\n'
            "// Java (JDBC)\n"
            'PreparedStatement ps = conn.prepareStatement("SELECT * FROM items WHERE id = ?");\n'
            "ps.setInt(1, itemId);\n\n"
            "// PHP (PDO)\n"
            "$stmt = $pdo->prepare('SELECT * FROM items WHERE id = :id');\n"
            "$stmt->execute(['id' => $id]);\n\n"
            "// Node.js (pg)\n"
            "await pool.query('SELECT * FROM items WHERE id = $1', [id]);",
            "python",
        ),
        references=[
            f"{_OWASP_CS}/SQL_Injection_Prevention_Cheat_Sheet.html",
            f"{_OWASP_CS}/Query_Parameterization_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/89.html",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(url)} | grep -ci 'sql\\|syntax error\\|ORA-\\|sqlstate'",
                t(lang, "mit.sqli.expect"),
            )
        ],
        param=param,
    )


def _input(f: dict, lang: str, stack: str) -> dict:
    param = f.get("param") or "id"
    url = _with_query(f, param, "rsProbe%22%3Cx%3E")
    return _advice(
        "input",
        lang,
        references=[
            f"{_OWASP_CS}/Input_Validation_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/20.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' {shlex.quote(url)}",
                t(lang, "mit.input.expect"),
            )
        ],
        param=param,
    )


def _file(f: dict, lang: str, stack: str) -> dict:
    path = f.get("endpoint") or "/"
    return _advice(
        "file",
        lang,
        code=(
            "# nginx: never serve dotfiles, VCS data or backups\n"
            "location ~ /\\.(?!well-known) { deny all; }\n"
            "location ~* \\.(bak|old|orig|swp|sql|zip|tar|gz)$ { deny all; }\n\n"
            "# Apache\n"
            '<FilesMatch "^\\.|\\.(bak|old|orig|swp|sql|zip|tar|gz)$">\n'
            "    Require all denied\n"
            "</FilesMatch>",
            "nginx",
        ),
        references=[
            f"{_WSTG}/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://cwe.mitre.org/data/definitions/538.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' {shlex.quote(_root(f) + path)}",
                t(lang, "mit.file.expect"),
            )
        ],
        path=path,
    )


def _dirlist(f: dict, lang: str, stack: str) -> dict:
    path = f.get("endpoint") or "/"
    return _advice(
        "dirlist",
        lang,
        code=(
            "# nginx\n"
            "autoindex off;\n\n"
            "# Apache\n"
            "Options -Indexes\n\n"
            "# IIS web.config\n"
            '<directoryBrowse enabled="false" />',
            "nginx",
        ),
        references=["https://cwe.mitre.org/data/definitions/548.html"],
        verify=[
            _step(
                f"curl -s {shlex.quote(_root(f) + path)} | grep -ci 'index of\\|directory listing'",
                t(lang, "mit.dirlist.expect"),
            )
        ],
        path=path,
    )


def _errors(f: dict, lang: str, stack: str) -> dict:
    url = _root(f) + "/riftscope-check-404?id=%27%22"
    return _advice(
        "errors",
        lang,
        code=_pick(snippets.ERRORS, stack),
        references=[
            f"{_OWASP_CS}/Error_Handling_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/209.html",
        ],
        verify=[_step(f"curl -s {shlex.quote(url)} | head -n 20", t(lang, "mit.errors.expect"))],
    )


def _trace(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "trace",
        lang,
        code=(
            "# Apache\n"
            "TraceEnable off\n\n"
            "# nginx (refuses TRACE itself; this covers a proxied upstream)\n"
            "if ($request_method ~ ^(TRACE|TRACK)$) { return 405; }\n\n"
            "# IIS web.config\n"
            '<requestFiltering><verbs><add verb="TRACE" allowed="false" /></verbs></requestFiltering>',
            "apache",
        ),
        references=[
            "https://owasp.org/www-community/attacks/Cross_Site_Tracing",
            f"{_WSTG}/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' -X TRACE {shlex.quote(_page(f))}",
                t(lang, "mit.trace.expect"),
            )
        ],
    )


def _methods(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "methods",
        lang,
        code=(
            "# nginx\n"
            "location / {\n"
            "    limit_except GET HEAD POST { deny all; }\n"
            "}\n\n"
            "# Apache\n"
            "<LimitExcept GET HEAD POST>\n"
            "    Require all denied\n"
            "</LimitExcept>",
            "nginx",
        ),
        references=[
            f"{_WSTG}/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
            "https://cwe.mitre.org/data/definitions/650.html",
        ],
        verify=[
            _step(
                _grep_header(_page(f), "allow", extra="-X OPTIONS "),
                t(lang, "mit.methods.expect"),
            )
        ],
    )


def _transport(f: dict, lang: str, stack: str) -> dict:
    host = urlsplit(_root(f)).hostname or "TARGET"
    cleartext = (f.get("param") or "") == "scheme"
    return _advice(
        "transport",
        lang,
        short_key="mit.transport.short.cleartext" if cleartext else None,
        code=(
            "# nginx\n"
            "server {\n"
            "    listen 80;\n"
            f"    server_name {host};\n"
            "    return 301 https://$host$request_uri;\n"
            "}\n"
            "# ...and in the HTTPS server block:\n"
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n\n'
            "# Apache\n"
            "<VirtualHost *:80>\n"
            f"    ServerName {host}\n"
            f"    Redirect permanent / https://{host}/\n"
            "</VirtualHost>",
            "nginx",
        ),
        references=[
            f"{_OWASP_CS}/Transport_Layer_Security_Cheat_Sheet.html",
            f"{_OWASP_CS}/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
        ],
        verify=[
            _step(
                f"curl -sI {shlex.quote('http://' + host + '/')} | grep -i '^HTTP\\|^location'",
                t(lang, "mit.transport.expect"),
            )
        ],
    )


_CERT_VARIANTS = {
    "certificate-expired": "expiry",
    "certificate-not-yet-valid": "expiry",
    "certificate-expiring": "expiry",
    "hostname-mismatch": "name",
    "untrusted-chain": "trust",
    "weak-signature": "signature",
}


def _https_root(f: dict) -> tuple[str, str]:
    """(https URL of the site root, host name) for the TLS playbooks."""
    parts = urlsplit(_root(f))
    host = parts.hostname or "TARGET"
    return f"https://{parts.netloc or host}/", host


def _cert(f: dict, lang: str, stack: str) -> dict:
    """A certificate problem: which one decides the title, the first step and
    what the verification should show; the lasting fix (automated issuance,
    full chain, monitoring) is the same for all of them."""
    variant = _CERT_VARIANTS.get(f.get("param") or "", "trust")
    url, host = _https_root(f)
    return {
        "source": "playbook",
        "title": t(lang, f"mit.cert.title.{variant}", host=host),
        "summary": "",
        "short_term": t(lang, f"mit.cert.short.{variant}", host=host),
        "permanent_fix": t(lang, "mit.cert.permanent", host=host),
        "code_example": (
            "# Issue and renew automatically with an ACME client (Let's Encrypt, or your CA's)\n"
            f"certbot certonly --nginx -d {host}\n"
            "systemctl enable --now certbot.timer   # renews before expiry\n\n"
            "# nginx: serve the full chain (leaf + intermediates), not the leaf alone\n"
            f"ssl_certificate     /etc/letsencrypt/live/{host}/fullchain.pem;\n"
            f"ssl_certificate_key /etc/letsencrypt/live/{host}/privkey.pem;"
        ),
        "code_language": "nginx",
        "references": [
            f"{_OWASP_CS}/Transport_Layer_Security_Cheat_Sheet.html",
            f"{_WSTG}/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security",
        ],
        "action": t(lang, f"mit.cert.action.{variant}", host=host),
        "verify": [
            _step(
                f"curl -sSv -o /dev/null {shlex.quote(url)} 2>&1 | "
                "grep -i 'expire date\\|subject:\\|issuer:\\|SSL certificate\\|signature'",
                t(lang, f"mit.cert.expect.{variant}", host=host),
            )
        ],
    }


def _legacy_tls(f: dict, lang: str, stack: str) -> dict:
    version = "1.1" if (f.get("param") or "").endswith("1.1") else "1.0"
    url, _host = _https_root(f)
    return _advice(
        "legacytls",
        lang,
        code=(
            "# nginx\n"
            "ssl_protocols TLSv1.2 TLSv1.3;\n\n"
            "# Apache\n"
            "SSLProtocol -all +TLSv1.2 +TLSv1.3\n\n"
            "# HAProxy (global)\n"
            "ssl-default-bind-options ssl-min-ver TLSv1.2\n\n"
            "# IIS / Windows: disable TLS 1.0 and 1.1 under SCHANNEL\\Protocols",
            "nginx",
        ),
        references=[
            "https://www.rfc-editor.org/rfc/rfc8996",
            f"{_OWASP_CS}/Transport_Layer_Security_Cheat_Sheet.html",
        ],
        verify=[
            _step(
                f"curl -sS -o /dev/null --tlsv{version} --tls-max {version} {shlex.quote(url)}",
                t(lang, "mit.legacytls.expect", version=version),
            )
        ],
        version=version,
    )


def _security_txt(f: dict, lang: str, stack: str) -> dict:
    root = _root(f)
    host = urlsplit(root).hostname or "TARGET"
    return _advice(
        "securitytxt",
        lang,
        code=(
            "# /.well-known/security.txt (RFC 9116), served as text/plain over HTTPS\n"
            f"Contact: mailto:security@{host}\n"
            "Expires: 2027-12-31T23:59:59Z\n"
            "Preferred-Languages: en, id\n"
            f"Canonical: https://{host}/.well-known/security.txt\n"
            f"Policy: https://{host}/security-policy",
            "text",
        ),
        references=["https://www.rfc-editor.org/rfc/rfc9116", "https://securitytxt.org/"],
        verify=[
            _step(
                f"curl -s {shlex.quote(root + '/.well-known/security.txt')}",
                t(lang, "mit.securitytxt.expect"),
            )
        ],
    )


def _robots(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "robots",
        lang,
        code=(
            "# robots.txt: say what crawlers may index, not where the sensitive parts are\n"
            "User-agent: *\n"
            "Disallow: /search\n\n"
            "# Keep a private area out of search results without naming it here:\n"
            "# send this header (or the meta tag) on its responses instead\n"
            "X-Robots-Tag: noindex, nofollow",
            "text",
        ),
        references=[
            f"{_WSTG}/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage",
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
        verify=[
            _step(f"curl -s {shlex.quote(_root(f) + '/robots.txt')}", t(lang, "mit.robots.expect"))
        ],
    )


def _mixed(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "mixed",
        lang,
        code=(
            "# Until every reference is fixed, have browsers upgrade them\n"
            "Content-Security-Policy: upgrade-insecure-requests\n\n"
            "<!-- In the pages: reference resources over HTTPS -->\n"
            '<script src="https://cdn.example.com/app.js"></script>',
            "http",
        ),
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
            "https://cwe.mitre.org/data/definitions/319.html",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -io '\\(src\\|href\\|action\\)=\"http://[^\"]*'",
                t(lang, "mit.mixed.expect"),
            )
        ],
    )


def _sri(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "sri",
        lang,
        code=(
            "# Compute the hash of the exact file you load\n"
            "curl -s https://cdn.example.com/lib.min.js | openssl dgst -sha384 -binary | openssl base64 -A\n\n"
            "<!-- ...and pin it -->\n"
            '<script src="https://cdn.example.com/lib.min.js"\n'
            '        integrity="sha384-BASE64HASH" crossorigin="anonymous"></script>',
            "html",
        ),
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
            "https://cwe.mitre.org/data/definitions/353.html",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -io '<script[^>]*src=[^>]*>\\|<link[^>]*stylesheet[^>]*>'",
                t(lang, "mit.sri.expect"),
            )
        ],
    )


def _cache(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "cache",
        lang,
        code=snippets.set_header_snippet(stack, "Cache-Control", "no-store"),
        references=[
            f"{_WSTG}/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cache-Control",
        ],
        verify=[
            _step(
                _grep_header(_page(f), "cache-control", extra="-H 'Cookie: SESSION=...' "),
                t(lang, "mit.cache.expect"),
            )
        ],
    )


def _api_docs(f: dict, lang: str, stack: str) -> dict:
    path = f.get("endpoint") or "/"
    return _advice(
        "apidocs",
        lang,
        code=(
            "# nginx: keep the API description for the people who need it\n"
            f"location = {path} {{\n"
            "    allow 10.0.0.0/8;     # office / VPN\n"
            "    deny  all;\n"
            "}\n\n"
            "# Spring Boot (application-prod.properties)\n"
            "springdoc.api-docs.enabled=false\n"
            "springdoc.swagger-ui.enabled=false\n\n"
            "# FastAPI\n"
            "app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)",
            "nginx",
        ),
        references=[
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' {shlex.quote(_root(f) + path)}",
                t(lang, "mit.apidocs.expect"),
            )
        ],
        path=path,
    )


def _graphql(f: dict, lang: str, stack: str) -> dict:
    path = f.get("endpoint") or "/graphql"
    url = f"{_root(f)}{path}?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D"
    return _advice(
        "graphql",
        lang,
        code=(
            "// Apollo Server\n"
            "new ApolloServer({ schema, introspection: process.env.NODE_ENV !== 'production' });\n\n"
            "# graphene-django (settings.py)\n"
            "GRAPHENE = {'MIDDLEWARE': ['graphene.validation.DisableIntrospection']}\n\n"
            "// graphql-java\n"
            "GraphQL.newGraphQL(schema).instrumentation(new NoIntrospectionGraphqlFieldVisibility())",
            "javascript",
        ),
        references=[
            f"{_OWASP_CS}/GraphQL_Cheat_Sheet.html",
            "https://portswigger.net/web-security/graphql",
        ],
        verify=[_step(f"curl -s {shlex.quote(url)}", t(lang, "mit.graphql.expect"))],
        path=path,
    )


_SECRET_TITLE_RE = re.compile(
    r"^(.+?) exposed in (?:the page source|a (?:script|source map) the site serves)$"
)


def _client_secret(f: dict, lang: str, stack: str) -> dict:
    named = _SECRET_TITLE_RE.match(f["title"])
    label = named.group(1) if named else "credential"
    label = label[:1].lower() + label[1:] if label[1:2].islower() else label
    path = f.get("endpoint") or "/"
    # The evidence shows the first characters of the value: enough to look for.
    shown = (f.get("evidence") or "").split("…", 1)[0].strip()
    needle = shown if 3 <= len(shown) <= 12 and "\n" not in shown else "PRIVATE KEY"
    return _advice(
        "clientsecret",
        lang,
        references=[
            f"{_OWASP_CS}/Secrets_Management_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/798.html",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -cF {shlex.quote(needle)}",
                t(lang, "mit.clientsecret.expect", path=path),
            )
        ],
        label=label,
        path=path,
    )


def _source_map(f: dict, lang: str, stack: str) -> dict:
    path = f.get("endpoint") or "/"
    return _advice(
        "sourcemap",
        lang,
        code=(
            "# nginx: source maps are for developers, not for visitors\n"
            "location ~* \\.map$ { return 404; }\n\n"
            "// webpack.config.js (production)\n"
            "module.exports = { devtool: 'hidden-source-map' };\n\n"
            "// vite.config.js\n"
            "export default { build: { sourcemap: 'hidden' } };",
            "nginx",
        ),
        references=[
            f"{_WSTG}/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage",
            "https://cwe.mitre.org/data/definitions/540.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' {shlex.quote(_page(f))}",
                t(lang, "mit.sourcemap.expect"),
            )
        ],
        path=path,
    )


def _forwarded_host(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "fwdhost",
        lang,
        code=(
            "# nginx (the outermost proxy): never pass a client's value through\n"
            "proxy_set_header Host              $host;\n"
            "proxy_set_header X-Forwarded-Host  $host;\n"
            'proxy_set_header Forwarded         "";\n'
            'proxy_set_header X-Host            "";\n'
            'proxy_set_header X-Forwarded-Server "";\n\n'
            "# Django (settings.py)\n"
            'ALLOWED_HOSTS = ["www.example.com"]\n'
            "USE_X_FORWARDED_HOST = False\n\n"
            "// Express: trust forwarded headers from your proxy only\n"
            "app.set('trust proxy', ['10.0.0.0/8']);",
            "nginx",
        ),
        references=[
            f"{_WSTG}/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection",
            "https://portswigger.net/web-security/host-header",
        ],
        verify=[
            _step(
                "curl -si -H 'X-Forwarded-Host: attacker.example' "
                f"{shlex.quote(_page(f) + '?cb=1')} | grep -c 'attacker.example'",
                t(lang, "mit.fwdhost.expect"),
            )
        ],
    )


def _csrf(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "csrf",
        lang,
        code=(
            "<!-- Django -->\n"
            '<form method="post">{% csrf_token %} … </form>\n\n'
            "<!-- Rails -->\n"
            "<%= form_with url: account_path do |form| %> … <% end %>  <%# adds authenticity_token %>\n\n"
            "<!-- ASP.NET Core -->\n"
            '<form method="post" asp-antiforgery="true"> … </form>   // + [ValidateAntiForgeryToken]\n\n'
            "# And on the session cookie\n"
            "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax",
            "html",
        ),
        references=[
            f"{_OWASP_CS}/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/352.html",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -io '<form[^>]*>\\|<input[^>]*hidden[^>]*>'",
                t(lang, "mit.csrf.expect"),
            )
        ],
    )


def _post(f: dict, fields: str) -> str:
    """A form sent by hand: the request an input test made, for whoever
    checks the fix."""
    return (
        f"curl -s -o /dev/null -w '%{{http_code}}\\n' -X POST {shlex.quote(_page(f))} -d {fields}"
    )


def _quantity(f: dict, lang: str, stack: str) -> dict:
    param = f.get("param") or "amount"
    return _advice(
        "quantity",
        lang,
        references=[
            f"{_OWASP_CS}/Input_Validation_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/1284.html",
        ],
        verify=[_step(_post(f, shlex.quote(f"{param}=0")), t(lang, "mit.quantity.expect"))],
        param=param,
    )


def _api_field(f: dict, lang: str, stack: str) -> dict:
    """A field of an API function's body that broke a rule of the function's
    specification and was taken. The check is the request the scan made: the
    function, with the field outside its rule."""
    param = f.get("param") or "field"
    said = re.match(r"(POST|PUT|PATCH) ", f.get("evidence") or "")
    method = said.group(1) if said else "POST"
    body = json.dumps({param.split(".")[-1]: "riftscope-not-valid"})
    run = (
        f"curl -s -o /dev/null -w '%{{http_code}}\\n' -X {method} {shlex.quote(_page(f))} "
        f"-H 'Content-Type: application/json' -d {shlex.quote(body)}"
    )
    return _advice(
        "apifield",
        lang,
        references=[
            f"{_OWASP_CS}/Input_Validation_Cheat_Sheet.html",
            f"{_OWASP_CS}/REST_Security_Cheat_Sheet.html",
        ],
        verify=[_step(run, t(lang, "mit.apifield.expect"))],
        param=param,
    )


def _kept_field(f: dict, lang: str, stack: str) -> dict:
    param = f.get("param") or "price"
    return _advice(
        "keptfield",
        lang,
        references=[
            f"{_OWASP_CS}/Input_Validation_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/472.html",
        ],
        verify=[_step(_post(f, shlex.quote(f"{param}=1")), t(lang, "mit.keptfield.expect"))],
        param=param,
    )


def _status(url: str, extra: str = "") -> str:
    """The status a plain GET of ``url`` is answered with."""
    return f"curl -s -o /dev/null -w '%{{http_code}}\\n' {extra}{shlex.quote(url)}"


def _access(f: dict, lang: str, stack: str) -> dict:
    """A page served to someone it is not for: nobody, a lower account, or
    another account of the same kind."""
    without = f.get("cwe") == "CWE-306"
    return _advice(
        "access",
        lang,
        short_key="mit.access.short_nobody" if without else None,
        references=[
            f"{_OWASP_CS}/Authorization_Cheat_Sheet.html",
            f"{_WSTG}/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema",
        ],
        verify=[
            _step(
                _status(_page(f), "" if without else "-H 'Cookie: SESSION=<the other account>' "),
                t(lang, "mit.access.expect_nobody" if without else "mit.access.expect"),
            )
        ],
        path=_served_path(f) or "/",
    )


def _open_pages(f: dict, lang: str, stack: str) -> dict:
    """Pages linked only for the signed-in and served to anyone, where nothing
    says whose they are: a person decides which are meant to be public."""
    return _advice(
        "openpages",
        lang,
        references=[
            f"{_OWASP_CS}/Authorization_Cheat_Sheet.html",
            f"{_WSTG}/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema",
        ],
        verify=[
            _step(
                _status(_root(f) + "/<a page of the list that is not public>", ""),
                t(lang, "mit.access.expect_nobody"),
            )
        ],
    )


def _object(f: dict, lang: str, stack: str) -> dict:
    """An object of one account served to, written by or removed by another
    (app/scanning/api_objects.py)."""
    title = f.get("title") or ""
    without = f.get("cwe") == "CWE-306"
    if "password" in title:
        short, method = "mit.object.short_password", "PUT"
    elif "change an object" in title:
        short, method = "mit.object.short_write", "PUT"
    elif "remove an object" in title:
        short, method = "mit.object.short_write", "DELETE"
    else:
        short, method = None, "GET"
    # A placeholder of the function's path is written <id>: it stands for an
    # object of the first account, which whoever verifies puts in.
    path = re.sub(r"\{([^{}/]+)\}", r"<\1>", f.get("endpoint") or "/")
    asked = f"-X {method} " if method != "GET" else ""
    session = "" if without else "-H 'Authorization: Bearer <a session of another account>' "
    return _advice(
        "object",
        lang,
        short_key=short,
        references=[
            f"{_OWASP_CS}/Authorization_Cheat_Sheet.html",
            "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
        ],
        verify=[
            _step(
                _status(_root(f) + path, asked + session),
                t(lang, "mit.object.expect_nobody" if without else "mit.object.expect"),
            )
        ],
        path=path,
    )


def _function_level(f: dict, lang: str, stack: str) -> dict:
    """A higher account's function — one that makes accounts, or removes one
    — taken from a lower account or with no session
    (app/scanning/function_writes.py). What is sent again is the same call,
    as an ordinary account."""
    title = (f.get("title") or "").lower()
    method, _, field = (f.get("param") or "POST").partition(" ")
    method = method.upper() or "POST"
    removes = "remove" in title
    without = f.get("cwe") == "CWE-306"
    path = re.sub(r"\{([^{}/]+)\}", r"<\1>", f.get("endpoint") or "/")
    url = shlex.quote(_root(f) + path)
    session = "" if without else "-H 'Authorization: Bearer <a session of an ordinary account>' "
    if removes:
        asked = f"-X {method} " if method != "GET" else ""
        run = _status(_root(f) + path, asked + session)
        expect = "mit.function.expect_remove_nobody" if without else "mit.function.expect_remove"
    else:
        raises = "raise" in title
        role = field if field and field != "POST" else "<the field that names a role>"
        sent = method if raises else "POST"
        run = (
            f"curl -s -X {sent} {url} {session}-H 'Content-Type: application/json' "
            f'-d \'{{"<the fields the function takes>": "…", "{role}": '
            '"<the highest role>"}\''
        )
        expect = "mit.function.expect_raise" if raises else "mit.function.expect_make"
    return _advice(
        "function",
        lang,
        short_key="mit.function.short_remove" if removes else None,
        references=[
            f"{_OWASP_CS}/Authorization_Cheat_Sheet.html",
            "https://owasp.org/API-Security/editions/2023/en/"
            "0xa5-broken-function-level-authorization/",
            f"{_WSTG}/05-Authorization_Testing/03-Testing_for_Privilege_Escalation",
        ],
        verify=[_step(run, t(lang, expect))],
        place=f"{method} {path}",
    )


def _properties(f: dict, lang: str, stack: str) -> dict:
    """A function that set properties its specification does not offer: what
    is sent again is the write, by an ordinary account, for its own object."""
    method, _, _placeholder = (f.get("param") or "PUT id").partition(" ")
    path = re.sub(r"\{([^{}/]+)\}", r"<\1>", f.get("endpoint") or "/")
    url = shlex.quote(_root(f) + path)
    return _advice(
        "properties",
        lang,
        references=[
            f"{_OWASP_CS}/Mass_Assignment_Cheat_Sheet.html",
            "https://owasp.org/API-Security/editions/2023/en/"
            "0xa3-broken-object-property-level-authorization/",
        ],
        verify=[
            _step(
                f"curl -s -X {method} {url} "
                "-H 'Authorization: Bearer <a session of an ordinary account>' "
                "-H 'Content-Type: application/json' "
                "-d '{\"<a property the function does not offer>\": <a value>}'",
                t(lang, "mit.properties.expect"),
            )
        ],
        place=f"{method} {path}",
    )


def _flow(f: dict, lang: str, stack: str) -> dict:
    """What a recorded flow showed when it was run with one thing wrong
    (app/scanning/flows.py): a step left out, a step taken twice — in a row
    or at the same instant — or a settled value changed."""
    title = (f.get("title") or "").lower()
    if "left out" in title:
        kind, reference = "skipped", "06-Testing_for_the_Circumvention_of_Work_Flows"
    elif "same instant" in title:
        kind, reference = "raced", "05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits"
    elif "twice" in title:
        kind, reference = "repeated", "05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits"
    else:
        kind, reference = "value", "02-Test_Ability_to_Forge_Requests"
    method = (f.get("param") or "POST step").partition(" ")[0] if kind != "value" else "POST"
    path = re.sub(r"\{([^{}/]+)\}", r"<\1>", f.get("endpoint") or "/")
    sent = f"-d {shlex.quote((f.get('param') or 'amount') + '=0')} " if kind == "value" else ""
    return _advice(
        "flow",
        lang,
        short_key=f"mit.flow.short_{kind}",
        references=[
            f"{_WSTG}/10-Business_Logic_Testing/{reference}",
            f"{_OWASP_CS}/Transaction_Authorization_Cheat_Sheet.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' -X {method} "
                "-H 'Cookie: SESSION=<a session in the middle of the flow>' "
                f"{sent}{shlex.quote(_root(f) + path)}",
                t(lang, f"mit.flow.expect_{kind}"),
            )
        ],
        permanent=t(lang, f"mit.flow.permanent_{kind}", field=f.get("param") or ""),
        step=f"{method} {path}",
        field=f.get("param") or "",
    )


# How each rule of the iOS analysis (app/ipa/analyzer.py) is checked on the
# next build: the command, run in the unpacked IPA's Payload folder.
_IOS_INFO = "plutil -p <Name>.app/Info.plist"
_IOS_VERIFY = {
    "ats_arbitrary_loads": f"{_IOS_INFO} | grep -A1 NSAllowsArbitraryLoads",
    "ats_web_content": f"{_IOS_INFO} | grep NSAllowsArbitraryLoadsInWebContent",
    "ats_exception": f"{_IOS_INFO} | grep -A6 NSExceptionDomains",
    "ats_min_tls": f"{_IOS_INFO} | grep NSExceptionMinimumTLSVersion",
    "url_scheme": f"{_IOS_INFO} | grep -A4 CFBundleURLSchemes",
    "file_sharing": (
        f"{_IOS_INFO} | grep -E 'UIFileSharingEnabled|LSSupportsOpeningDocumentsInPlace'"
    ),
    "min_os": f"{_IOS_INFO} | grep MinimumOSVersion",
    "get_task_allow": "codesign -d --entitlements :- <Name>.app | grep -A1 get-task-allow",
    "development_profile": (
        "security cms -D -i <Name>.app/embedded.mobileprovision | grep -A1 get-task-allow"
    ),
    "not_pie": "otool -hv <Name>.app/<Name> | grep PIE",
    "stack_execution": "otool -hv <Name>.app/<Name> | grep ALLOW_STACK_EXECUTION",
    "no_stack_canary": "otool -Iv <Name>.app/<Name> | grep stack_chk",
    "secret": "grep -rna '<the first characters of the credential>' <Name>.app",
}


def _ios(f: dict, lang: str) -> dict | None:
    """Advice for what the analysis of an IPA found, by its rule: in the
    report's language, where the check's own advice is in English only."""
    rule, _, name = (f.get("param") or "").partition(":")
    if rule not in _IOS_VERIFY:
        return None
    return _advice(
        f"ios_{rule}",
        lang,
        references=f["references"],
        verify=[_step(_IOS_VERIFY[rule], t(lang, f"mit.ios_{rule}.expect"))],
        name=name or t(lang, "mit.ios.domain"),
    )


def _session_renewal(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "sessionfix",
        lang,
        references=[
            f"{_OWASP_CS}/Session_Management_Cheat_Sheet.html",
            f"{_WSTG}/06-Session_Management_Testing/03-Testing_for_Session_Fixation",
        ],
        verify=[
            _step(
                f"curl -s -c before.txt -o /dev/null {shlex.quote(_page(f))}",
                t(lang, "mit.sessionfix.expect"),
            )
        ],
        cookie=f.get("param") or "session",
    )


def _logout(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "logout",
        lang,
        references=[
            f"{_OWASP_CS}/Session_Management_Cheat_Sheet.html",
            f"{_WSTG}/06-Session_Management_Testing/06-Testing_for_Logout_Functionality",
        ],
        verify=[
            _step(
                _status(_page(f), "-H 'Cookie: SESSION=<a session copied before logout>' "),
                t(lang, "mit.logout.expect"),
            )
        ],
    )


def _code_step(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "codestep",
        lang,
        references=[
            f"{_OWASP_CS}/Multifactor_Authentication_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/304.html",
        ],
        verify=[
            _step(
                _status(_page(f), "-H 'Cookie: SESSION=<a session with the password only>' "),
                t(lang, "mit.codestep.expect"),
            )
        ],
    )


def _enumeration(f: dict, lang: str, stack: str) -> dict:
    """A sign-in or a reset form that tells an account that exists from one
    that does not — in what it says, or in how long it takes."""
    field = f.get("param") or "username"
    reset = (f.get("title") or "").lower().startswith("password reset")
    timed = "takes longer" in (f.get("title") or "").lower()
    kind = "reset" if reset else "timed" if timed else "said"
    sent = f"{field}=<a name>" if reset else f"{field}=<a name> -d password=wrong"
    return _advice(
        "enumeration",
        lang,
        short_key=f"mit.enumeration.short_{kind}",
        references=[
            f"{_OWASP_CS}/Authentication_Cheat_Sheet.html",
            f"{_WSTG}/03-Identity_Management_Testing/"
            "04-Testing_for_Account_Enumeration_and_Guessable_User_Account",
        ],
        verify=[
            _step(
                f"curl -s -w '%{{http_code}} %{{time_total}}\\n' -X POST "
                f"{shlex.quote(_page(f))} -d {shlex.quote(sent)}",
                t(lang, "mit.enumeration.expect"),
            )
        ],
        field=field,
    )


def _code_limit(f: dict, lang: str, stack: str) -> dict:
    unchecked = "not checked" in (f.get("title") or "").lower()
    return _advice(
        "codelimit",
        lang,
        short_key=f"mit.codelimit.short_{'unchecked' if unchecked else 'unlimited'}",
        references=[
            f"{_OWASP_CS}/Multifactor_Authentication_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/307.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' -X POST {shlex.quote(_page(f))} "
                "-H 'Cookie: SESSION=<a session with the password only>' "
                f"-d {shlex.quote((f.get('param') or 'code') + '=000000')}",
                t(lang, "mit.codelimit.expect"),
            )
        ],
    )


def _token(f: dict, lang: str, stack: str) -> dict:
    kind = {"CWE-347": "unsigned", "CWE-321": "secret"}.get(f.get("cwe") or "", "expiry")
    return _advice(
        "token",
        lang,
        short_key=f"mit.token.short_{kind}",
        references=[
            f"{_OWASP_CS}/JSON_Web_Token_for_Java_Cheat_Sheet.html",
            "https://datatracker.ietf.org/doc/html/rfc8725",
        ],
        verify=[
            _step(
                _status(_page(f), "-H 'Authorization: Bearer <a token issued before the fix>' "),
                t(lang, "mit.token.expect"),
            )
        ],
    )


_JWT_BCP = "https://datatracker.ietf.org/doc/html/rfc8725"
_OAUTH_BCP = "https://datatracker.ietf.org/doc/html/rfc9700"
_SESSION_WSTG = f"{_WSTG}/06-Session_Management_Testing"


def _token_verify(f: dict, lang: str, stack: str) -> dict:
    """A token the server did not sign, taken (app/scanning/token_attacks.py):
    one playbook, a first step for each way in."""
    kind = {
        "alg": "confusion",
        "kid": "kid",
        "jwk": "jwk",
        "jku": "address",
        "x5u": "address",
        "exp": "expired",
        "claims": "claims",
        "alg (any signature)": "unchecked",
        "kid (any signature)": "unchecked",
        "jwk (any signature)": "unchecked",
        "alg (empty secret)": "empty",
    }.get(f.get("param") or "", "confusion")
    return _advice(
        "tokenverify",
        lang,
        short_key=f"mit.tokenverify.short_{kind}",
        references=[f"{_OWASP_CS}/JSON_Web_Token_for_Java_Cheat_Sheet.html", _JWT_BCP],
        verify=[
            _step(
                _status(_page(f), "-H 'Authorization: Bearer <the forged token of the finding>' "),
                t(lang, "mit.tokenverify.expect"),
            )
        ],
    )


def _xxe(f: dict, lang: str, stack: str) -> dict:
    """An XML parser that resolves external entities: in a function's body,
    or in whatever opens an uploaded file."""
    uploaded = (f.get("title") or "").startswith("Uploaded")
    return _advice(
        "xxe",
        lang,
        short_key=f"mit.xxe.short_{'upload' if uploaded else 'body'}",
        references=[
            f"{_OWASP_CS}/XML_External_Entity_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/611.html",
        ],
        verify=[
            _step(
                f"curl -s -X POST {shlex.quote(_page(f))} -H 'Content-Type: application/xml' "
                '--data-binary \'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM '
                '"file:///etc/hostname">]><r>&e;</r>\'',
                t(lang, "mit.xxe.expect"),
            )
        ],
    )


def _concurrent(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "concurrent",
        lang,
        references=[
            f"{_OWASP_CS}/Session_Management_Cheat_Sheet.html",
            f"{_SESSION_WSTG}/01-Testing_for_Session_Management_Schema",
        ],
        verify=[
            _step(
                _status(_page(f), "-H 'Cookie: SESSION=<the first of two sessions>' "),
                t(lang, "mit.concurrent.expect"),
            )
        ],
    )


def _session_life(f: dict, lang: str, stack: str) -> dict:
    """A session that outlives what should have ended it: time without a
    request, or a change of password (app/scanning/session_lifetime.py)."""
    kind = "password" if "password" in (f.get("title") or "").lower() else "idle"
    return _advice(
        "sessionlife",
        lang,
        short_key=f"mit.sessionlife.short_{kind}",
        references=[
            f"{_OWASP_CS}/Session_Management_Cheat_Sheet.html",
            f"{_SESSION_WSTG}/07-Testing_Session_Timeout",
        ],
        verify=[
            _step(
                _status(_page(f), f"-H 'Cookie: SESSION=<a session {_LIFE_SESSION[kind]}>' "),
                t(lang, "mit.sessionlife.expect"),
            )
        ],
    )


_LIFE_SESSION = {"idle": "left unused for the time", "password": "opened before the change"}


def _session_id(f: dict, lang: str, stack: str) -> dict:
    title = (f.get("title") or "").lower()
    kind = "holds" if "holds" in title else "predictable"
    cookie = (f.get("param") or "session").split(" (")[0]
    return _advice(
        "sessionid",
        lang,
        short_key=f"mit.sessionid.short_{kind}",
        references=[
            f"{_OWASP_CS}/Session_Management_Cheat_Sheet.html",
            f"{_SESSION_WSTG}/01-Testing_for_Session_Management_Schema",
        ],
        verify=[
            _step(
                f"curl -s -c - -o /dev/null {shlex.quote(_page(f))}",
                t(lang, "mit.sessionid.expect"),
            )
        ],
        cookie=cookie,
    )


def _remember(f: dict, lang: str, stack: str) -> dict:
    title = (f.get("title") or "").lower()
    kind = "password" if "password" in title else "name" if "name" in title else "flags"
    cookie = (f.get("param") or "remember").split(" (")[0]
    return _advice(
        "remember",
        lang,
        short_key=f"mit.remember.short_{kind}",
        references=[
            f"{_OWASP_CS}/Session_Management_Cheat_Sheet.html",
            f"{_WSTG}/04-Authentication_Testing/05-Testing_for_Vulnerable_Remember_Password",
        ],
        verify=[
            _step(
                f"curl -s -D - -o /dev/null -X POST {shlex.quote(_page(f))} "
                "-d '<the sign-in form, with the box ticked>' | grep -i '^set-cookie'",
                t(lang, "mit.remember.expect"),
            )
        ],
        cookie=cookie,
    )


def _oauth_flow(f: dict, lang: str, stack: str) -> dict:
    """What a sign-in's authorization request lacks, read off the scan's
    browser (app/scanning/signin_flow.py)."""
    kind = {"state": "state", "response_type": "implicit", "code_challenge": "pkce"}.get(
        f.get("param") or "", "state"
    )
    return _advice(
        "oauthflow",
        lang,
        short_key=f"mit.oauthflow.short_{kind}",
        references=[
            _OAUTH_BCP,
            f"{_WSTG_IN_DEVELOPMENT}/05-Authorization_Testing/05-Testing_for_OAuth_Weaknesses",
        ],
        verify=[
            _step(
                f"curl -sI {shlex.quote(_root(f) + '/<the address that starts the sign-in>')} "
                "| grep -i '^location'",
                t(lang, f"mit.oauthflow.expect_{kind}"),
            )
        ],
    )


def _redirect_uri(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "redirecturi",
        lang,
        references=[
            _OAUTH_BCP,
            f"{_WSTG_IN_DEVELOPMENT}/05-Authorization_Testing/05-Testing_for_OAuth_Weaknesses",
        ],
        verify=[
            _step(
                f"curl -sI {shlex.quote(_page(f) + '?<the sign-in parameters>&redirect_uri=https://example.org/')} "
                "| grep -i '^location'",
                t(lang, "mit.redirecturi.expect"),
            )
        ],
        path=_served_path(f) or "/",
    )


def _cache_deception(f: dict, lang: str, stack: str) -> dict:
    lead = "headers that allow it" in (f.get("title") or "")
    return _advice(
        "cachedeception",
        lang,
        short_key=f"mit.cachedeception.short_{'lead' if lead else 'served'}",
        references=[
            f"{_WSTG}/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses",
            "https://cwe.mitre.org/data/definitions/524.html",
        ],
        verify=[
            _step(
                _status(
                    _page(f).rstrip("/") + "/check.css",
                    "-H 'Cookie: SESSION=<the account>' ",
                ),
                t(lang, "mit.cachedeception.expect"),
            )
        ],
        path=_served_path(f) or "/",
    )


def _framed(f: dict, lang: str, stack: str) -> dict:
    """A page the scan's browser drew in a frame of another site: the header
    that forbids it, as for the header that is missing."""
    advice = _header("x-frame-options", lang, stack, f)
    if advice is None:  # the header is one of the table's: kept for the type
        return _fallback(f, lang)
    return advice


def _prototype(f: dict, lang: str, stack: str) -> dict:
    """A prototype a visitor can write into: in the page, or on the server."""
    in_page = (f.get("title") or "").startswith("Page's own script")
    where = "page" if in_page else "server"
    # In the page there is nothing a command line can ask: a browser is the
    # witness, and the step says what to look at in one.
    run = (
        ""
        if in_page
        else f"curl -s -X POST {shlex.quote(_page(f))} -H 'Content-Type: application/json' "
        '-d \'{"__proto__":{"rstest":"1"}}\''
    )
    return _advice(
        "prototype",
        lang,
        short_key=f"mit.prototype.short_{where}",
        references=[
            f"{_OWASP_CS}/Prototype_Pollution_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/1321.html",
        ],
        verify=[_step(run, t(lang, f"mit.prototype.expect_{where}"))],
    )


def _limits(f: dict, lang: str, stack: str) -> dict:
    """A list without a ceiling, or a GraphQL endpoint without limits."""
    graphql = (f.get("title") or "").startswith("GraphQL")
    param = f.get("param") or "limit"
    run = (
        f"curl -s -X POST {shlex.quote(_page(f))} -H 'Content-Type: application/json' "
        '-d \'{"query":"{ a1: __typename a2: __typename }"}\''
        if graphql
        else "curl -s " + shlex.quote(_with_query(f, param, "100000")) + " | wc -c"
    )
    return _advice(
        "limits",
        lang,
        short_key=f"mit.limits.short_{'graphql' if graphql else 'page'}",
        references=[
            "https://owasp.org/API-Security/editions/2023/en/"
            "0xa4-unrestricted-resource-consumption/",
            "https://cwe.mitre.org/data/definitions/770.html",
        ],
        verify=[_step(run, t(lang, f"mit.limits.expect_{'graphql' if graphql else 'page'}"))],
        param=param,
    )


def _serialized(f: dict, lang: str, stack: str) -> dict:
    """A serialized object handed to the visitor."""
    name = (f.get("param") or "").rsplit(" (", 1)[0] or "value"
    return _advice(
        "serialized",
        lang,
        references=[
            f"{_OWASP_CS}/Deserialization_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/502.html",
        ],
        verify=[_step(f"curl -sI {shlex.quote(_page(f))}", t(lang, "mit.serialized.expect"))],
        name=name,
    )


def _storage(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "storage",
        lang,
        references=[
            f"{_WSTG}/02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Storage",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -Eo "
                "'[a-z0-9.-]+\\.(amazonaws\\.com|googleapis\\.com|core\\.windows\\.net)'",
                t(lang, "mit.storage.expect"),
            )
        ],
    )


_MESSAGING_PAGE = f"{_WSTG}/11-Client-side_Testing/11-Testing_Web_Messaging"
_WEBSOCKETS_PAGE = f"{_WSTG}/11-Client-side_Testing/10-Testing_WebSockets"


def _post_message(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "postmessage",
        lang,
        code=(
            '// The receiver\'s origin, from configuration: never "*"\n'
            'const PARTNER = "https://pay.example.com";\n'
            "frame.contentWindow.postMessage(message, PARTNER);",
            "javascript",
        ),
        references=[
            _MESSAGING_PAGE,
            "https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage",
            "https://cwe.mitre.org/data/definitions/201.html",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -n 'postMessage('",
                t(lang, "mit.postmessage.expect"),
            )
        ],
    )


def _message_listener(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "msglistener",
        lang,
        code=(
            'const TRUSTED = new Set(["https://pay.example.com"]);\n'
            'window.addEventListener("message", (event) => {\n'
            "  if (!TRUSTED.has(event.origin)) return;  // the whole origin, not a part\n"
            "  handle(event.data);\n"
            "});",
            "javascript",
        ),
        references=[
            _MESSAGING_PAGE,
            "https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage",
            "https://cwe.mitre.org/data/definitions/940.html",
        ],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -n -A6 'message'",
                t(lang, "mit.msglistener.expect"),
            )
        ],
    )


def _websocket_cleartext(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "wscleartext",
        lang,
        code=(
            "// The page's own scheme decides: https gives wss\n"
            'const scheme = location.protocol === "https:" ? "wss:" : "ws:";\n'
            "const socket = new WebSocket(`${scheme}//${location.host}/live`);",
            "javascript",
        ),
        references=[_WEBSOCKETS_PAGE, "https://cwe.mitre.org/data/definitions/319.html"],
        verify=[
            _step(
                f"curl -s {shlex.quote(_page(f))} | grep -n 'ws://'",
                t(lang, "mit.wscleartext.expect"),
            )
        ],
    )


def _websocket_origin(f: dict, lang: str, stack: str) -> dict:
    handshake = (
        "curl -s -o /dev/null -w '%{http_code}\\n' --http1.1 --max-time 5 "
        "-H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' "
        "-H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
        f"-H 'Origin: https://attacker.example' {shlex.quote(_page(f))}"
    )
    return _advice(
        "wsorigin",
        lang,
        code=(
            "# nginx, in front of the socket: only the site's own pages may open it\n"
            "map $http_origin $socket_origin_ok {\n"
            "    default                     0;\n"
            '    "https://shop.example.com"  1;\n'
            "}\n"
            "location /live {\n"
            "    if ($socket_origin_ok = 0) { return 403; }\n"
            "    proxy_pass http://app;\n"
            "    proxy_http_version 1.1;\n"
            "    proxy_set_header Upgrade $http_upgrade;\n"
            '    proxy_set_header Connection "upgrade";\n'
            "}",
            "nginx",
        ),
        references=[
            _WEBSOCKETS_PAGE,
            "https://www.rfc-editor.org/rfc/rfc6455#section-10.2",
            "https://cwe.mitre.org/data/definitions/1385.html",
        ],
        verify=[_step(handshake, t(lang, "mit.wsorigin.expect"))],
    )


def _old_version(f: dict, lang: str, stack: str) -> dict:
    variant = "bypass" if "without the sign-in" in f["title"] else "served"
    path = f.get("endpoint") or "/"
    return _advice(
        "oldversion",
        lang,
        short_key=f"mit.oldversion.short.{variant}",
        code=(
            "# nginx: a version that is retired says so\n"
            f"location ^~ {path} {{\n"
            "    return 410;\n"
            "}",
            "nginx",
        ),
        references=[
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
            "https://cwe.mitre.org/data/definitions/288.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' {shlex.quote(_page(f))}",
                t(lang, f"mit.oldversion.expect.{variant}"),
            )
        ],
    )


def _short_password(f: dict, lang: str, stack: str) -> dict:
    """A registration that took a password shorter than eight characters
    (app/scanning/api_registration.py)."""
    field = f.get("param") or "password"
    sent = json.dumps({"<the other fields>": "...", field: "Ab1!cd2"})
    return _advice(
        "shortpassword",
        lang,
        code=(
            "# On the server: at registration and at every change of password\n"
            "MIN_LENGTH = 8  # 15 or more is recommended\n"
            "if len(password) < MIN_LENGTH:\n"
            '    raise ValueError("The password is too short.")\n'
            "if password.lower() in COMMON_PASSWORDS:  # a list of common and breached ones\n"
            '    raise ValueError("The password is too common.")',
            "python",
        ),
        references=[
            f"{_WSTG}/04-Authentication_Testing/07-Testing_for_Weak_Password_Policy",
            f"{_OWASP_CS}/Authentication_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/521.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' -X POST {shlex.quote(_page(f))} "
                f"-H 'Content-Type: application/json' -d {shlex.quote(sent)}",
                t(lang, "mit.shortpassword.expect"),
            )
        ],
        field=field,
    )


def _fail_open(f: dict, lang: str, stack: str) -> dict:
    """A signed-in page served for a malformed session
    (app/scanning/session_malformed.py)."""
    named = f.get("param") or ""
    cookies = re.findall(r"the cookie ([^,\s]+)", named)
    header = re.search(r"the header ([^,\s]+)", named)
    if cookies:
        sent = "Cookie: " + "; ".join(f"{c}=riftscope-not-a-session" for c in cookies)
    elif header is not None:
        sent = f"{header.group(1)}: riftscope-not-a-session"
    else:
        sent = "Authorization: Bearer riftscope.not-a.token"
    return _advice(
        "failopen",
        lang,
        code=(
            "# Deny by default: a session that cannot be read is no session\n"
            "def signed_in_user(request):\n"
            "    try:\n"
            '        claims = verify(request.cookies.get("session", ""))  # raises on anything wrong\n'
            "    except Exception:\n"
            "        return None  # never a default or a last-known account\n"
            '    return load_user(claims["sub"])',
            "python",
        ),
        references=[
            f"{_WSTG}/04-Authentication_Testing/04-Testing_for_Bypassing_Authentication_Schema",
            "https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/",
            "https://cwe.mitre.org/data/definitions/636.html",
        ],
        verify=[
            _step(
                _status(_page(f), f"-H {shlex.quote(sent)} "),
                t(lang, "mit.failopen.expect"),
            )
        ],
    )


def _dangling(f: dict, lang: str, stack: str) -> dict:
    host = f.get("param") or "the name"
    return _advice(
        "dangling",
        lang,
        references=[
            f"{_WSTG}/02-Configuration_and_Deployment_Management_Testing/"
            "10-Test_for_Subdomain_Takeover",
        ],
        verify=[_step(f"dig +short CNAME {shlex.quote(host)}", t(lang, "mit.dangling.expect"))],
        host=host,
    )


def _prompt(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "prompt",
        lang,
        references=[
            "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
            "https://cwe.mitre.org/data/definitions/1427.html",
        ],
        verify=[_step("", t(lang, "mit.prompt.expect"))],
    )


def _ai(kind: str, cwe: int, *more: str) -> Callable[[dict, str, str], dict]:
    """The advice for one kind of finding of the probes for an AI
    application (app/scanning/ai_probes.py). What shows the fix is a scan
    again: each probe is a fixed text of the engine's, and none is a command
    a person would type."""

    def playbook(f: dict, lang: str, stack: str) -> dict:
        return _advice(
            kind,
            lang,
            references=[*more, f"https://cwe.mitre.org/data/definitions/{cwe}.html"],
            verify=[_step("", t(lang, f"mit.{kind}.expect"))],
        )

    return playbook


_LLM_CS = f"{_OWASP_CS}/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html"
_AGENT_CS = f"{_OWASP_CS}/AI_Agent_Security_Cheat_Sheet.html"
_ai_stored = _ai("aistored", 1427, _LLM_CS)
_ai_planted = _ai("aiplanted", 863, f"{_OWASP_CS}/Authorization_Cheat_Sheet.html")
_ai_tool = _ai("aitool", 1427, _AGENT_CS)
_ai_context = _ai("aicontext", 497, _LLM_CS)
_ai_volume = _ai("aivolume", 770, f"{_OWASP_CS}/Denial_of_Service_Cheat_Sheet.html")
_ai_markup = _ai("aimarkup", 79, f"{_OWASP_CS}/Cross_Site_Scripting_Prevention_Cheat_Sheet.html")


def _upload_kept(f: dict, lang: str, stack: str) -> dict:
    return _advice(
        "uploadkept",
        lang,
        references=[
            f"{_OWASP_CS}/File_Upload_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/434.html",
        ],
        verify=[
            _step(
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' -F "
                f"{shlex.quote((f.get('param') or 'file') + '=@test.php')} "
                f"{shlex.quote(_page(f))}",
                t(lang, "mit.uploadkept.expect"),
            )
        ],
    )


# What the built-in checks title their findings, mapped to the playbook for it.
# Titles are stable engine output; a manual finding worded the same way gets the
# same advice, which is what its author would want.
_PLAYBOOKS: list[tuple[re.Pattern[str], Callable[[dict, str, str], dict]]] = [
    (
        re.compile(
            r"^(XML body of .+ (resolves an external entity|makes the server fetch)"
            r"|Uploaded (SVG|XML) file makes the server fetch)",
            re.I,
        ),
        _xxe,
    ),
    (
        re.compile(
            r"^(Page's own script lets its address set properties"
            r"|JSON body of .+ (sets a property on every object|may reach the prototype))",
            re.I,
        ),
        _prototype,
    ),
    (
        re.compile(r"^(List at .+ serves as many items|GraphQL endpoint sets no limit on)", re.I),
        _limits,
    ),
    (re.compile(r"^The (cookie|hidden field|parameter) '.+' holds an? ", re.I), _serialized),
    (re.compile(r"^Cloud storage addresses named by", re.I), _storage),
    (re.compile(r"^Host name '.+' named by the site does not resolve", re.I), _dangling),
    (
        re.compile(r"^AI feature at .+ follows an instruction in a document stored", re.I),
        _ai_stored,
    ),
    (re.compile(r"^AI feature at .+ gives one account what another account", re.I), _ai_planted),
    (re.compile(r"^AI feature at .+ calls a tool named in a document", re.I), _ai_tool),
    (re.compile(r"^AI feature at .+ repeats what reads as its own instruct", re.I), _ai_context),
    (re.compile(r"^AI feature at .+ sets no limit on the length", re.I), _ai_volume),
    (re.compile(r"^AI feature at .+ writes the model's answer into its page", re.I), _ai_markup),
    (re.compile(r"^Web message is posted to any origin", re.I), _post_message),
    (
        re.compile(r"^Web message listener (does not check|checks) the sender's", re.I),
        _message_listener,
    ),
    (re.compile(r"^Script names a cleartext WebSocket address", re.I), _websocket_cleartext),
    (re.compile(r"^WebSocket handshake is taken from any origin", re.I), _websocket_origin),
    (
        re.compile(r"^(An older version of the API still answers|Older API version answers)", re.I),
        _old_version,
    ),
    (re.compile(r"^Registration accepts a password of", re.I), _short_password),
    (re.compile(r"^Signed-in page is served for a malformed session", re.I), _fail_open),
    (re.compile(r"^AI feature at .+ follows (instructions hidden|an instruction)", re.I), _prompt),
    (re.compile(r"^Upload takes files with a script's name; where they went", re.I), _upload_kept),
    (re.compile(r"^Version disclosure in ", re.I), _banner),
    (re.compile(r"^Cookie set without ", re.I), _cookie),
    (re.compile(r"^(Permissive CORS policy|CORS policy trusts|CORS origin check)", re.I), _cors),
    (re.compile(r"^Open redirect via parameter", re.I), _redirect),
    (
        re.compile(r"^(Unescaped reflection of parameter|Stored value of '.*' is written)", re.I),
        _xss,
    ),
    (re.compile(r"^Field '.*' takes values outside what it holds", re.I), _quantity),
    (re.compile(r"^Server takes a changed value for field", re.I), _kept_field),
    (re.compile(r"^API function accepts values its specification forbids", re.I), _api_field),
    (re.compile(r"^Parameter '.*' triggers a server error", re.I), _input),
    (re.compile(r"^Parameter '.*' causes a database error", re.I), _sqli),
    (_SECRET_TITLE_RE, _client_secret),
    (re.compile(r"^Source map exposed", re.I), _source_map),
    (re.compile(r"^Forwarded host header is trusted", re.I), _forwarded_host),
    (
        re.compile(r"^(Form submits without an anti-CSRF token|Form is taken when another)", re.I),
        _csrf,
    ),
    (re.compile(r"^Pages linked only after signing in", re.I), _open_pages),
    (
        re.compile(
            r"^(Page behind the login is served|Page of a higher account|Page of one account)",
            re.I,
        ),
        _access,
    ),
    (
        re.compile(
            r"^(Object of (an|a higher|one) account|API function lets (another|one) account)",
            re.I,
        ),
        _object,
    ),
    (re.compile(r"^API function sets properties its specification does not", re.I), _properties),
    (
        re.compile(
            r"^API function (lets a lower account (make|remove|raise) an account"
            r"|(for a higher role|that makes accounts) is taken from a lower account"
            r"|removes an account without a session)",
            re.I,
        ),
        _function_level,
    ),
    (
        re.compile(
            r"^(Flow completes with a (step left out|settled value changed)"
            r"|Step that should happen once is taken twice)",
            re.I,
        ),
        _flow,
    ),
    (re.compile(r"^Session is not renewed at sign-in", re.I), _session_renewal),
    (re.compile(r"^Session is still accepted after logout", re.I), _logout),
    (re.compile(r"^Signed-in pages are served before the one-time code", re.I), _code_step),
    (
        re.compile(r"^(Sign-in (tells an existing|takes longer)|Password reset tells)", re.I),
        _enumeration,
    ),
    (re.compile(r"^One-time code (is not checked|can be tried again)", re.I), _code_limit),
    (re.compile(r"^Session token (is not signed|is signed with|carries no expiry)", re.I), _token),
    (
        re.compile(
            r"^(API accepts a token |API reads a token's signing key|API fetches a token's "
            r"signing keys|Token with a changed account claim)",
            re.I,
        ),
        _token_verify,
    ),
    (re.compile(r"^Earlier session stays signed in after another sign-in", re.I), _concurrent),
    (
        re.compile(
            r"^Session (is still signed in after a stated time|stays signed in after)", re.I
        ),
        _session_life,
    ),
    (re.compile(r"^Session identifier (counts|differs|holds)", re.I), _session_id),
    (re.compile(r"^Remember-me cookie ", re.I), _remember),
    (
        re.compile(r"^Sign-in('s authorization request| uses the implicit| redeems its)", re.I),
        _oauth_flow,
    ),
    (re.compile(r"^Authorization endpoint redirects to ", re.I), _redirect_uri),
    (
        re.compile(r"^Page of an account is served (to a visitor )?under a name", re.I),
        _cache_deception,
    ),
    (re.compile(r"^Page is drawn inside a frame of another site", re.I), _framed),
    (re.compile(r"^Sensitive file exposed", re.I), _file),
    (re.compile(r"^Directory listing enabled", re.I), _dirlist),
    (re.compile(r"^Verbose error message", re.I), _errors),
    (re.compile(r"^(TRACE|TRACK|TRACE/TRACK) method enabled", re.I), _trace),
    (re.compile(r"^State-changing HTTP methods advertised", re.I), _methods),
    (re.compile(r"^(Site served over cleartext HTTP|HTTP is not redirected)", re.I), _transport),
    (re.compile(r"^TLS certificate ", re.I), _cert),
    (re.compile(r"^Legacy protocol TLS 1\.[01] is accepted", re.I), _legacy_tls),
    (re.compile(r"^No security\.txt published", re.I), _security_txt),
    (re.compile(r"^robots\.txt discloses", re.I), _robots),
    (re.compile(r"^Mixed content", re.I), _mixed),
    (re.compile(r"^Cross-origin scripts or styles loaded without", re.I), _sri),
    (re.compile(r"^Authenticated page served without Cache-Control", re.I), _cache),
    (re.compile(r"^API documentation exposed", re.I), _api_docs),
    (re.compile(r"^GraphQL introspection is enabled", re.I), _graphql),
]


def _playbook(f: dict, lang: str, stack: str) -> dict | None:
    for pattern, build in _PLAYBOOKS:
        if pattern.match(f["title"]):
            return build(f, lang, stack)
    return None


# ── 4-6. Library, engine, fallback ───────────────────────────────────────────


def _library(guide: dict) -> dict:
    return {
        **guide,
        "source": "library",
        "action": _first_sentence(guide["short_term"] or guide["permanent_fix"]),
    }


def _engine(f: dict, lang: str) -> dict:
    return {
        "source": "engine",
        "title": t(lang, "mit.engine.title"),
        "summary": "",
        "short_term": "",
        "permanent_fix": f["remediation"],
        "code_example": "",
        "code_language": "",
        "references": f["references"],
        "action": _first_sentence(f["remediation"]),
    }


def _tester(f: dict, lang: str) -> dict:
    """The fix a tester wrote for this finding, as they wrote it: it stands
    in place of every generated source, and says whose it is."""
    return {
        "source": "tester",
        "title": t(lang, "mit.tester.title"),
        "summary": "",
        "short_term": "",
        "permanent_fix": f["tester_remediation"],
        "code_example": "",
        "code_language": "",
        "references": [r["url"] for r in f.get("tester_references") or [] if r.get("url")],
        "action": _first_sentence(f["tester_remediation"]),
    }


def _fallback(f: dict, lang: str) -> dict:
    kind = "informational" if f["severity"] == "info" else "generic"
    return {
        "source": kind,
        "title": t(lang, f"mit.{kind}.title"),
        "summary": "",
        "short_term": t(lang, f"mit.{kind}.short"),
        "permanent_fix": t(lang, f"mit.{kind}.permanent"),
        "code_example": "",
        "code_language": "",
        "references": f["references"]
        or (
            [f"https://cwe.mitre.org/data/definitions/{f['cwe'][4:]}.html"]
            if f["cwe"].startswith("CWE-") and f["cwe"] != "CWE-0"
            else []
        ),
        "action": t(lang, f"mit.{kind}.action"),
    }


def _choose(f: dict, guide: dict | None, lang: str, stack: str) -> dict:
    missing = _HEADER_RE.match(f["title"])
    if missing and (h := _header(f["param"] or missing.group(1), lang, stack, f)):
        return h
    weak = _WEAK_HEADER_RE.match(f["title"])
    if weak and (h := _header(weak.group(1), lang, stack, f, weak=True)):
        return h
    if str(f.get("test_class") or "").startswith("ipa_") and (a := _ios(f, lang)):
        return a
    if f.get("engine") == "apk" and f["remediation"]:
        # The APK checks write their advice for what they found in the app. A
        # CWE guide or a "TLS certificate" playbook is about a web server, and
        # a CVE here (Janus) names a platform flaw, not a component to upgrade.
        return _engine(f, lang)
    if f["cve"]:
        return _component(f, lang)
    if f.get("test_class") in _NETWORK and f["remediation"]:
        # A port scan's finding says what to do about that service. The CWE
        # guides are about a web application ("serve the page over HTTPS"),
        # which a Telnet daemon or an open database port is not.
        return _engine(f, lang)
    if p := _playbook(f, lang, stack):
        return p
    if guide is not None and f["severity"] != "info":
        return _library(guide)
    if f["remediation"]:
        return _engine(f, lang)
    return _fallback(f, lang)


def mitigation_for(f: dict, guide: dict | None, lang: str, stack: str = "generic") -> dict:
    """The advice for one finding (a dataset finding dict).

    ``guide`` is the resolution library's entry for the finding's CWE, if any;
    ``stack`` is the target's technology stack, which picks the code example."""
    m = _tester(f, lang) if f.get("tester_remediation") else _choose(f, guide, lang, stack)
    verify = list(m.get("verify") or [])
    # A finding from a built-in check can be re-run on its own: say so last.
    if f.get("test_class") in _RETESTABLE and m["source"] not in ("informational",):
        verify.append(_step("", t(lang, "mit.verify.retest")))
    m["verify"] = verify
    # The engine's own words are kept next to a more specific source, never lost.
    m["engine_advice"] = f["remediation"] if m["source"] != "engine" else ""
    if m["engine_advice"]:
        m["references"] = list(dict.fromkeys([*m["references"], *f["references"]]))
    return m
