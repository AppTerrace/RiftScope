"""Where a site keeps its things (app/scanning/storage_names.py): the storage
addresses its pages and scripts name, reported once as information, and the
names of its own domain that lead nowhere, reported as leads — with nothing
asked of any host but the target."""

from __future__ import annotations

from datetime import timedelta

from app.enums import Confidence, Severity, TestClass
from app.scanning import facts, storage_names
from app.scanning.checks import CheckContext, run_check
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

from .test_scan_checks import NOW

HOST = "shop.example.test"
BASE = f"https://{HOST}"

PAGE = """<!doctype html><html><head><title>Shop</title>
<script src="/static/app.js"></script>
<script src="https://cdn.example.test/lib.js"></script>
<script src="https://old-campaign.example.test/widget.js"></script>
</head><body>
<img src="https://acme-shop-assets.s3.eu-west-1.amazonaws.com/logo.png">
<a href="https://status.example.test/">Status</a>
<a href="https://help.example.test/faq">Help</a>
<a href="https://partner.example.org/">A partner</a>
<a href="/orders">Orders</a>
</body></html>"""
SCRIPT = """const uploads = "https://storage.googleapis.com/acme-shop-uploads/";
const archive = "https://acmearchive.blob.core.windows.net/invoices/2024.pdf";
const again = "https://acme-shop-assets.s3.amazonaws.com/banner.png";"""
PLAIN = """<!doctype html><html><head><script src="/static/plain.js"></script></head>
<body><a href="https://status.example.test/">Status</a><a href="/orders">Orders</a></body></html>"""

# Which names of the target's domain have an address.
RESOLVES = {HOST, "cdn.example.test", "status.example.test"}


def _client(pages: dict[str, tuple[str, str]], asked: list, looked_up: list) -> ScopedHttpClient:
    def sender(method, url, timeout, headers=None, body=None):
        asked.append((method, url))
        ctype, text = pages.get(url, ("text/html", ""))
        return (200 if url in pages else 404), {"Content-Type": ctype}, text

    def resolver(host: str) -> list[str]:
        looked_up.append(host)
        return ["93.184.216.34"] if host in RESOLVES else []

    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=resolver,
        sender=sender,
        now=lambda: NOW,
    )


def _run(pages: dict, url: str = f"{BASE}/", ctx: CheckContext | None = None):
    asked: list = []
    looked_up: list = []
    found = run_check(TestClass.CLIENT_SCRIPTS, _client(pages, asked, looked_up), url, ctx)
    return found, asked, looked_up


SITE = {
    f"{BASE}/": ("text/html", PAGE),
    f"{BASE}/static/app.js": ("application/javascript", SCRIPT),
    f"{BASE}/orders": ("text/html", PAGE),
}


def test_storage_addresses_are_known_by_the_shape_of_their_hosts() -> None:
    found = storage_names.addresses(PAGE + SCRIPT)
    assert found == [
        ("Amazon S3", "acme-shop-assets.s3.amazonaws.com"),
        ("Google Cloud Storage", "storage.googleapis.com/acme-shop-uploads"),
        ("Azure Blob Storage", "acmearchive.blob.core.windows.net/invoices"),
    ]
    assert storage_names.addresses("https://s3.us-east-2.amazonaws.com/acme-logs/x") == [
        ("Amazon S3", "s3.amazonaws.com/acme-logs")
    ]
    assert storage_names.addresses(
        "https://firebasestorage.googleapis.com/v0/b/acme.appspot.com/o/a.png"
    ) == [("Google Cloud Storage", "storage.googleapis.com/acme.appspot.com")]
    # Not a bucket: the services' own pages, another service of the provider.
    for text in (
        "https://aws.amazon.com/s3/",
        "https://console.cloud.google.com/storage",
        "https://ec2.eu-west-1.amazonaws.com/",
        "https://portal.azure.com/",
        "https://example.test/storage.googleapis.com",
    ):
        assert storage_names.addresses(text) == [], text


def test_the_domain_a_host_is_registered_under() -> None:
    of = storage_names.registered_domain
    assert of("shop.example.test") == "example.test"
    assert of("www.toko.co.id") == "toko.co.id" and of("a.b.example.co.uk") == "example.co.uk"
    # A customer's name at a shared host has no siblings of its own.
    assert of("acme.herokuapp.com") == "acme.herokuapp.com"
    assert of("acme.github.io") == "acme.github.io"
    assert of("127.0.0.1") == "" and of("localhost") == "" and of("co.id") == ""


def test_the_addresses_are_reported_once_as_information() -> None:
    ctx = CheckContext()
    found, asked, _looked_up = _run(SITE, ctx=ctx)
    listed = [f for f in found if f.param == "storage-addresses"]
    assert len(listed) == 1
    f = listed[0]
    assert (f.severity, f.confidence, f.endpoint) == (Severity.INFO, Confidence.HIGH, "/")
    assert f.cvss_vector.endswith("C:N/I:N/A:N") and f.remediation
    assert "Amazon S3: acme-shop-assets.s3.amazonaws.com — named in /" in f.evidence
    assert (
        "Google Cloud Storage: storage.googleapis.com/acme-shop-uploads — named in "
        "/static/app.js" in f.evidence
    )
    assert "acmearchive.blob.core.windows.net/invoices" in f.evidence
    # Nothing was asked of a bucket, a container, or any host but the target.
    assert {url.split("/")[2] for _m, url in asked} == {HOST}
    # Kept for the run's facts: the service, the address, where it was named.
    assert ctx.storage["storage.googleapis.com/acme-shop-uploads"] == (
        "Google Cloud Storage",
        "/static/app.js",
    )
    assert facts.STORAGE in facts.KINDS
    # A later page that names the same ones says nothing new.
    again, _asked, _ = _run(SITE, f"{BASE}/orders", ctx)
    assert [f for f in again if f.param == "storage-addresses"] == []


def test_a_name_of_the_targets_own_domain_that_does_not_resolve_is_a_lead() -> None:
    found, asked, looked_up = _run(SITE)
    leads = [f for f in found if "does not resolve" in f.title]
    assert sorted(f.param for f in leads) == ["help.example.test", "old-campaign.example.test"]
    for f in leads:
        assert (f.severity, f.confidence) == (Severity.LOW, Confidence.MEDIUM)
        assert "This is a lead" in f.description and f"dig CNAME {f.param}" in f.description
    # Looked up: names under the target's registered domain, and no other.
    assert "partner.example.org" not in looked_up
    assert not any("amazonaws" in h or "googleapis" in h for h in looked_up)
    # Asked twice before it is called gone; one that resolves, once.
    assert looked_up.count("help.example.test") == 2
    assert looked_up.count("cdn.example.test") == 1
    # A lookup, and never a request: no host but the target was sent anything.
    assert {url.split("/")[2] for _m, url in asked} == {HOST}


def test_a_page_whose_names_all_resolve_and_that_names_no_storage_reports_nothing() -> None:
    site = {
        f"{BASE}/": ("text/html", PLAIN),
        f"{BASE}/static/plain.js": ("application/javascript", "console.log('hello');"),
    }
    found, _asked, looked_up = _run(site)
    assert [f for f in found if f.param == "storage-addresses" or "resolve" in f.title] == []
    assert "status.example.test" in looked_up


def test_a_resolver_that_does_not_answer_for_the_target_says_nothing_of_other_names() -> None:
    RESOLVES.discard(HOST)
    try:
        ctx = CheckContext(pages={})
        asked: list = []
        looked_up: list = []
        client = _client(SITE, asked, looked_up)
        doc_names = storage_names.own_names(f"{BASE}/", ["https://help.example.test/"])
        assert doc_names == ["help.example.test"]
        assert storage_names._lookups(client, f"{BASE}/", doc_names, ctx) == ([], [])
        assert "help.example.test" not in looked_up
    finally:
        RESOLVES.add(HOST)


def test_the_names_looked_up_in_one_run_are_bounded() -> None:
    ctx = CheckContext()
    looked_up: list = []
    client = _client(SITE, [], looked_up)
    many = [f"h{i}.example.test" for i in range(40)]
    dangling, _aliases = storage_names._lookups(client, f"{BASE}/", many, ctx)
    assert len(dangling) == storage_names.MAX_LOOKUPS == 20
    assert any("were not looked up" in gap for gap in ctx.gaps)
    # Each name once a run: asked again, nothing is looked up.
    before = len(looked_up)
    assert storage_names._lookups(client, f"{BASE}/", many[:5], ctx) == ([], [])
    assert len(looked_up) == before


def test_a_name_that_is_an_alias_of_a_bucket_is_listed_with_the_storage(monkeypatch) -> None:
    """What the system's resolver says a name is an alias of is read for a
    storage address: asked of the resolver, and of no other server."""
    import socket

    from app.scanning import transport

    asked: list[tuple[str, int]] = []

    def getaddrinfo(host, port, *args, flags=0, **kwargs):
        asked.append((host, flags))
        if host == "media.example.test":
            name = "acme-media.s3.eu-west-1.amazonaws.com." if flags else ""
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, name, ("93.184.216.34", 0))]
        if host == HOST:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        raise socket.gaierror("no such name")

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    client = _client(SITE, [], [])
    client.resolver = transport._resolve  # the system's own, as in a real scan
    ctx = CheckContext()
    names = ["media.example.test", "gone.example.test"]
    dangling, aliases = storage_names._lookups(client, f"{BASE}/", names, ctx)
    assert dangling == ["gone.example.test"]
    assert aliases == [
        (
            "Amazon S3",
            "acme-media.s3.amazonaws.com (what media.example.test is an alias of)",
        )
    ]
    # Only names of the target's own domain were ever put to the resolver.
    assert {host for host, _flags in asked} == {HOST, "media.example.test", "gone.example.test"}
    # With a stand-in resolver nothing is asked of the system's.
    assert storage_names._canonical(_client(SITE, [], []), "media.example.test") == ""
