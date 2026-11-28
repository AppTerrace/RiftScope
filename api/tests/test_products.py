"""The product catalogue (review item D8): how a product and its version are
recognised. The built-in table is the file the Update Server ships as
web-rules/products.yaml; an installed catalogue replaces it. The script check
takes its library table from it, the banner check its headers and the
versions a header or a page's generator gives, and the run's notes the
products it recognises. For each thing recognised, the neighbouring thing that
must not be."""

from __future__ import annotations

import json
import shutil

import pytest

from app.config import get_settings
from app.enums import Confidence, TestClass
from app.offline import defs, packages
from app.rbac import Role
from app.scanning import jslibs, products
from app.scanning.checks import CheckContext, run_check
from app.scanning.cve_feed import CveFeed
from tests import defpack

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}/"


def _seen(headers: dict[str, str], body: str = "", catalogue=products.BUILTIN):
    return {(s.product.id, s.version) for s in products.recognise(catalogue, headers, body)}


# ── The built-in table ───────────────────────────────────────────────────────


def test_the_built_in_table_is_a_catalogue_the_install_reads(tmp_path) -> None:
    shutil.copy(products.__file__.replace(".py", ".yaml"), tmp_path / "products.yaml")
    read = defs.parse_dir("web-rules", str(tmp_path))
    assert read.products == products.BUILTIN.products
    assert read.unused_kinds("web-rules") == []
    assert len(products.BUILTIN.products) >= 30


def test_its_library_table_is_the_script_checks_own() -> None:
    """The same names, files and folders, in the same order, and every banner
    read the same way: the table moved into the catalogue loses nothing."""
    built_in = products.BUILTIN.libraries
    assert [(k.name, k.shown, k.files, k.folders) for k in built_in] == [
        (k.name, k.shown, k.files, k.folders) for k in jslibs._LIBRARIES
    ]
    banners = [
        "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */",
        "/*!\n * jQuery JavaScript Library v1.12.4\n * http://jquery.com/\n",
        "/*! jQuery UI - v1.12.1 - 2016-09-14\n* http://jqueryui.com",
        "/*!\n  * Bootstrap v4.3.1 (https://getbootstrap.com/)\n",
        "/*\n AngularJS v1.6.9\n (c) 2010-2018 Google, Inc. http://angularjs.org",
        "/** Used as the semantic version number. */\n  var VERSION = '4.17.15';",
        "/**\n * @license\n * lodash 4.17.11 <https://lodash.com/>",
        "//! moment.js\n//! version : 2.24.0\n//! authors",
        "/**!\n\n @license\n handlebars v4.0.5\n\nCopyright (C) 2011-2015",
        "/*! handlebars v4.7.6\n\nCopyright (C) 2011-2019",
        "//     Underscore.js 1.8.3\n//     http://underscorejs.org\n",
        "/*!\n * Knockout JavaScript library v3.4.2\n",
        "/* myplugin: requires jQuery v1.7 or later, tested with Bootstrap v3 */",
    ]
    for text in banners:
        ours = [(x.name, x.version) for x in jslibs.from_banner("x;" * 400 + text, built_in)]
        assert ours == [(x.name, x.version) for x in jslibs.from_banner("x;" * 400 + text)], text
    for url in (
        "https://code.jquery.com/jquery-3.4.1.min.js",
        "/js/jquery-ui-1.11.4.min.js",
        "https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.slim.min.js",
        "https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.7.8/angular.min.js",
        "/js/jquery.validate-1.19.0.min.js",
    ):
        mine, theirs = jslibs.from_url(url, built_in), jslibs.from_url(url)
        assert (mine and (mine.name, mine.version)) == (theirs and (theirs.name, theirs.version))


# ── Recognising ──────────────────────────────────────────────────────────────


def test_products_are_recognised_by_header_cookie_path_and_page() -> None:
    assert _seen(
        {
            "Server": "Apache/2.4.49 (Unix) OpenSSL/1.0.2k-fips PHP/5.4.16",
            "Set-Cookie": "PHPSESSID=0123abcd; path=/\ncsrftoken=x; Path=/",
        },
        '<link href="/wp-content/themes/x.css"><meta name="generator" content="WordPress 6.4.2" />',
    ) == {
        ("prod.apache-httpd", "2.4.49"),
        ("prod.openssl", "1.0.2k"),
        ("prod.php", "5.4.16"),
        ("prod.django", ""),
        ("prod.wordpress", "6.4.2"),
    }
    assert _seen({"X-AspNet-Version": "4.0.30319", "X-Powered-By": "ASP.NET"}) == {
        ("prod.aspnet", "4.0.30319")
    }
    assert _seen({"x-powered-by": "Express"}) == {("prod.express", "")}
    assert _seen({"server": "nginx"}) == {("prod.nginx", "")}


def test_a_name_that_only_looks_like_a_product_is_not_it() -> None:
    # The benchmark's own application: "Kestrel/1.4" is not ASP.NET Core's
    # Kestrel, which says its name and nothing else; its Python is.
    assert _seen({"server": "Kestrel/1.4 Python/3.12.3"}) == {("prod.python", "3.12.3")}
    assert _seen({"server": "Kestrel"}) == {("prod.kestrel", "")}
    # Tomcat's connector is not the Apache HTTP Server, and its number is the
    # protocol's.
    assert _seen({"server": "Apache-Coyote/1.1"}) == {("prod.tomcat", "")}
    assert _seen({"server": "nginx-plus-r28"}) == set()
    assert _seen({}, '<meta name="generator" content="WordPress">') == {("prod.wordpress", "")}
    # A header longer than any banner is read no further than its start.
    assert _seen({"server": "x" * 600 + " OpenSSL/1.0.1e"}) == set()
    assert _seen({"server": "x" * 400 + " OpenSSL/1.0.1e"}) == {("prod.openssl", "1.0.1e")}


# ── What the banner check makes of it ────────────────────────────────────────

ASPNET = {
    "cve": "CVE-2099-1000",
    "product": "microsoft asp.net",
    "severity": "high",
    "cwe": "CWE-79",
    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "summary": "ASP.NET 4.0.30319 lets a request through its validation.",
    "affected": ["4.0.30319"],
}
WORDPRESS = {
    "cve": "CVE-2099-2000",
    "product": "wordpress",
    "severity": "medium",
    "cwe": "CWE-79",
    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "summary": "WordPress before 6.4.3 lets a contributor store script.",
    "version_start_including": "6.4.0",
    "version_end_excluding": "6.4.3",
}


def _banner(headers: dict[str, str], body: str = "<html>ok</html>", feed=None):
    def site(m, u, h):
        return 200, {"Content-Type": "text/html", **headers}, body

    ctx = CheckContext(cve_feed=feed, cve_matcher=feed.match if feed is not None else None)
    return run_check(TestClass.BANNER_DISCLOSURE, _client(site), BASE, ctx)


def test_a_version_the_banners_cannot_place_is_matched_by_the_products_names() -> None:
    feed = CveFeed([ASPNET])
    found = {f.param: f for f in _banner({"X-AspNet-Version": "4.0.30319"}, feed=feed)}
    f = found["product:aspnet"]
    assert f.title == "Known-vulnerable version: ASP.NET 4.0.30319 (CVE-2099-1000)"
    assert (f.cve, f.cwe, f.confidence) == ("CVE-2099-1000", "CWE-1395", Confidence.MEDIUM)
    assert f.evidence.startswith("x-aspnet-version: 4.0.30319")
    # The version is disclosed whatever the feed says (as before).
    assert "x-aspnet-version" in found
    # No record of it in the feed: no finding of a known vulnerability.
    assert "product:aspnet" not in {f.param for f in _banner({"X-AspNet-Version": "4.0.30319"})}


def test_a_generator_in_the_page_is_matched_and_a_patched_or_vague_one_is_not() -> None:
    feed = CveFeed([WORDPRESS])

    def page(version: str) -> str:
        return f'<html><head><meta name="generator" content="WordPress {version}" /></head></html>'

    found = {f.param: f for f in _banner({}, page("6.4.2"), feed)}
    assert found["product:wordpress"].cve == "CVE-2099-2000"
    assert 'content="WordPress 6.4.2"' in found["product:wordpress"].evidence
    for version in ("6.4.3", "6.4"):  # patched; and too vague to place in the range
        assert "product:wordpress" not in {f.param for f in _banner({}, page(version), feed)}


def test_a_cve_the_banner_already_gave_is_not_reported_twice() -> None:
    feed = CveFeed([{"cve": "CVE-2099-3000", "product": "apache httpd", "affected": ["2.4.49"]}])
    found = _banner({"Server": "Apache/2.4.49 (Unix)"}, feed=feed)
    reported = [f for f in found if "CVE-2099-3000" in f.cve]
    assert len(reported) == 1 and reported[0].param == "banner:apache"


# ── An installed catalogue ───────────────────────────────────────────────────

INSTALLED = """\
apiVersion: defs.riftscope/v1
kind: ProductCatalog
metadata:
  id: web-rules/products
spec:
  products:
    - id: prod.mylib
      name: MyLib
      category: library
      cve_names: [acme mylib]
      marks:
        - script: mylib
          folders: [mylib]
        - banner: 'MyLib v([0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})'
    - id: prod.acme-server
      name: Acme Server
      category: server
      cve_names: [acme server]
      marks:
        - header: server
          match: '^AcmeServer/([0-9]{1,3}\\.[0-9]{1,3})'
"""


@pytest.fixture
def admin(tmp_path, monkeypatch, client, make_user, login):
    from tests.test_definitions import _license

    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()
    login(make_user(Role.ADMIN))
    _license(client)
    return client


def _install(client, files: dict[str, str], sequence: int = 1) -> dict:
    from tests.test_definitions import _import, _results

    return _results(_import(client, defpack.package("web-rules", files, sequence=sequence)))


def test_an_installed_catalogue_replaces_the_built_in_table(admin, db) -> None:
    assert products.load(db) is products.BUILTIN  # nothing installed
    got = _install(admin, {"products.yaml": INSTALLED})
    assert got["web-rules"]["outcome"] == "installed", got
    catalogue = products.load(db)
    assert catalogue.source == "web-rules 2026.11.01.1"
    assert [p.id for p in catalogue.products] == ["prod.mylib", "prod.acme-server"]
    # The script check reads the installed library table, and matches a
    # library by the names the catalogue gives it.
    lib = jslibs.from_url("/static/mylib-1.2.3.min.js", catalogue.libraries)
    assert (lib.name, lib.shown, lib.version, lib.aliases) == (
        "mylib",
        "MyLib",
        "1.2.3",
        ("acme mylib",),
    )
    assert jslibs.from_url("/static/mylib-1.2.3.min.js") is None  # not in the built-in table
    feed = CveFeed(
        [{"cve": "CVE-2099-4000", "product": "acme mylib", "version_end_excluding": "2.0.0"}]
    )

    def site(m, u, h):
        if u.endswith("/"):
            return 200, {"Content-Type": "text/html"}, '<script src="/static/mylib-1.2.3.min.js">'
        return 200, {"Content-Type": "application/javascript"}, "var a;"

    found = run_check(
        TestClass.CLIENT_SCRIPTS,
        _client(site),
        BASE,
        CheckContext(cve_feed=feed, products=catalogue),
    )
    assert [(f.param, f.cve) for f in found] == [("js-library:mylib", "CVE-2099-4000")]
    # The banner check reads the headers the installed catalogue names.
    assert catalogue.headers == ("server",)
    assert _seen({"server": "AcmeServer/2.1"}, catalogue=catalogue) == {("prod.acme-server", "2.1")}


def test_a_catalogue_out_of_form_is_refused_and_the_table_in_use_stays(admin, db) -> None:
    for bad in (
        INSTALLED.replace("^AcmeServer/([0-9]{1,3}\\.[0-9]{1,3})", "^(a+)+$"),
        INSTALLED.replace("cve_names: [acme server]", "cve_names: [Acme Server]"),
        INSTALLED.replace(
            "        - script: mylib\n", "        - script: mylib\n          match: x\n"
        ),
        INSTALLED + INSTALLED.split("  products:\n", 1)[1],  # each id twice
    ):
        got = _install(admin, {"products.yaml": bad})
        assert got["web-rules"]["outcome"] == "refused", bad
        assert got["web-rules"]["code"] == "validation"
        assert products.load(db) is products.BUILTIN


def test_a_run_notes_the_products_its_base_page_shows() -> None:
    """The run's notes take what the catalogue recognises (the runner reads
    ``recognise`` on the base page's answer): the product and its version."""
    labels = [
        s.label
        for s in products.recognise(
            products.BUILTIN, {"Server": "nginx/1.18.0", "Set-Cookie": "laravel_session=x"}
        )
    ]
    assert labels == ["nginx 1.18.0", "Laravel"]


def test_patterns_that_could_run_away_are_refused_when_read() -> None:
    for pattern in ("(a+)+", "(?:x\\d+){2,}", "(?:(?:ab)*)*"):
        with pytest.raises(ValueError, match="nests an unbounded repeat"):
            products.compile_pattern(pattern, "match", groups=(0, 1))
    with pytest.raises(ValueError, match="capturing group"):
        products.compile_pattern("(a)(b)", "match", groups=(0, 1))
    with pytest.raises(ValueError, match="does not compile"):
        products.compile_pattern("(", "banner", groups=(1,))
    assert products.compile_pattern(
        "^nginx(?:/([0-9]{1,4}(?:\\.[0-9]{1,4}){1,3}))?", "m", groups=(1,)
    )
    assert json.dumps([m.kind for m in products.BUILTIN.products[0].marks]) == '["header"]'
