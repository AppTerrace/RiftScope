"""Where a site keeps its things: what its pages give away about that.

A page and its scripts name the places an application keeps what it serves:
a bucket for its pictures, a storage account for its uploads, a host of its
own for an old campaign. Two things are read off those names, and nothing is
asked of any host but the target for either:

**Storage addresses** — Amazon S3, Google Cloud Storage and Azure Blob
Storage, recognised by the shape of their host names (:func:`addresses`) in
the page, in the target's own scripts, and in what a name of the target's
turns out to be an alias of. They are kept as facts of the run
(``storage``) and reported once, as information: where the application's
files live is what a tester looks at next — whether a bucket lists its
contents, takes a write, or still exists is a question for the bucket, which
is another party's server and outside this scan. It is listed as a next step
for a person.

**Names that lead nowhere** — a host under the target's own registered
domain that a page links to or loads a script from, and that does not
resolve. The record may simply be gone. Or the name is an alias of something
that no longer exists — a site at a hosting provider, a bucket — and whoever
registers that something again serves the name: a subdomain takeover. Which
of the two cannot be told from here, so it is a **lead** for a person, with
the command that tells.

Looking a name up is not a request to the name's server: it is a question to
the resolver the scan already asks before every request
(``ScopedHttpClient.resolver``). The egress policy (app/scanning/policy.py)
decides *connections* — scope, port, window, address — and the client looks
a name up before it asks the policy at all. So a lookup stays within the
rules as they are written; it is still held to less than they would allow:
only names under the target's own registered domain, each once, a bounded
number a run, and never a connection to any of them.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

from app.enums import Confidence, Severity
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext
    from app.scanning.transport import ScopedHttpClient

S3 = "Amazon S3"
GCS = "Google Cloud Storage"
AZURE = "Azure Blob Storage"

# Names of the target's own domain looked up in one run, and storage
# addresses one finding lists.
MAX_LOOKUPS = 20
MAX_LISTED = 30
MAX_TEXT = 2 * 1024 * 1024
_NO_IMPACT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
_CVSS_LEAD = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"

_BUCKET = r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]"
_REGION = r"(?:[a-z0-9-]+\.)?"
# (provider, pattern, how the address is written): the host shapes each
# service gives a bucket or a container.
_SHAPES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        S3,
        re.compile(rf"\b({_BUCKET})\.s3[.-](?:website[.-])?{_REGION}amazonaws\.com(?:\.cn)?\b"),
        "{0}.s3.amazonaws.com",
    ),
    (
        S3,
        # The service's own host with the bucket in the path — not the end
        # of a bucket's own host, which the shape above has read.
        re.compile(
            rf"(?<![\w.-])s3[.-]{_REGION}amazonaws\.com(?:\.cn)?/({_BUCKET})(?=[/?\"'\s]|$)"
        ),
        "s3.amazonaws.com/{0}",
    ),
    (
        GCS,
        re.compile(
            rf"(?<![\w.-])storage\.(?:googleapis|cloud\.google)\.com/({_BUCKET})(?=[/?\"'\s]|$)"
        ),
        "storage.googleapis.com/{0}",
    ),
    (
        GCS,
        re.compile(rf"\b({_BUCKET})\.storage\.googleapis\.com\b"),
        "storage.googleapis.com/{0}",
    ),
    (
        GCS,
        re.compile(rf"\bfirebasestorage\.googleapis\.com/v0/b/({_BUCKET})(?=[/?\"'\s]|$)"),
        "storage.googleapis.com/{0}",
    ),
    (
        AZURE,
        re.compile(r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/(\$?[a-z0-9-]{1,63}))?"),
        "{0}.blob.core.windows.net",
    ),
)
_HOST = re.compile(r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+$")
# Second labels a country's registry sells names under: example.co.id.
_SECOND_LEVEL = frozenset(
    {"ac", "biz", "co", "com", "desa", "edu", "go", "gob", "gov", "info", "ltd", "me", "mil"}
    | {"my", "ne", "net", "nom", "or", "org", "plc", "sch", "web"}
)
# Hosts whose first label is a customer's: a name beside the target's there
# is somebody else's, not the target's.
_SHARED = (
    "amazonaws.com", "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net",
    "core.windows.net", "firebaseapp.com", "fly.dev", "github.io", "gitlab.io",
    "herokuapp.com", "netlify.app", "onrender.com", "pages.dev", "trafficmanager.net",
    "vercel.app", "web.app", "workers.dev",
)  # fmt: skip


def addresses(text: str) -> list[tuple[str, str]]:
    """(the service, the address) of each bucket or container ``text``
    names, each once, in the order they stand."""
    found: dict[tuple[str, str], None] = {}
    lowered = (text or "")[:MAX_TEXT].lower()
    for provider, pattern, written in _SHAPES:
        for match in pattern.finditer(lowered):
            address = written.format(match.group(1))
            if provider == AZURE and match.lastindex == 2 and match.group(2):
                address += f"/{match.group(2)}"
            found.setdefault((provider, address), None)
    return list(found)


def registered_domain(host: str) -> str:
    """The domain a host is registered under ("" for an address, a single
    label, or a host that is itself a customer's name at a shared one)."""
    host = (host or "").strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return ""
    except ValueError:
        pass
    labels = [part for part in host.split(".") if part]
    if len(labels) < 2 or not _HOST.match(host):
        return ""
    for shared in _SHARED:
        if host == shared or host.endswith("." + shared):
            own = len(shared.split(".")) + 1
            return ".".join(labels[-own:]) if len(labels) >= own else ""
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:]) if len(labels) >= 3 else ""
    return ".".join(labels[-2:])


def own_names(page_url: str, references: list[str]) -> list[str]:
    """The hosts under the target's registered domain that a page's links
    and script sources name, other than the page's own host."""
    own = (urlsplit(page_url).hostname or "").lower()
    domain = registered_domain(own)
    if not domain:
        return []
    found: dict[str, None] = {}
    for reference in references[:2000]:
        try:
            host = (urlsplit(urljoin(page_url, reference)).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if host and host != own and _HOST.match(host) and host.endswith("." + domain):
            found.setdefault(host, None)
    return list(found)


def _canonical(client: ScopedHttpClient, host: str) -> str:
    """The name a host is an alias of, where the scan's resolver is the
    system's and says one ("" otherwise)."""
    from app.scanning import transport

    if client.resolver is not transport._resolve:
        return ""
    try:
        infos = socket.getaddrinfo(host, None, flags=socket.AI_CANONNAME)
    except OSError:
        return ""
    name = next((info[3] for info in infos if info[3]), "")
    name = name.lower().rstrip(".")
    return name if name and name != host else ""


def _lookups(
    client: ScopedHttpClient, page_url: str, hosts: list[str], ctx: CheckContext
) -> tuple[list[str], list[tuple[str, str]]]:
    """(the names that do not resolve, the storage addresses names are
    aliases of) for the hosts of the target's own domain not yet looked up
    in this run, within the run's allowance."""
    dangling: list[str] = []
    aliases: list[tuple[str, str]] = []
    new = [h for h in hosts if f"name:{h}" not in ctx.once]
    if not new:
        return dangling, aliases
    own = (urlsplit(page_url).hostname or "").lower()
    if "names-resolver" not in ctx.once:
        ctx.once.add("names-resolver")
        if not client.resolver(own):
            # The resolver does not answer for the target itself: what it
            # says of other names means nothing.
            ctx.once.add("names-resolver-silent")
    if "names-resolver-silent" in ctx.once:
        return dangling, aliases
    for host in new:
        if ctx.spent.get("names", 0) >= MAX_LOOKUPS:
            if "names-cut" not in ctx.once:
                ctx.once.add("names-cut")
                ctx.gaps.append(
                    f"more than {MAX_LOOKUPS} host names of the target's own domain are named "
                    "by its pages: the rest were not looked up"
                )
            break
        ctx.once.add(f"name:{host}")
        ctx.spent["names"] = ctx.spent.get("names", 0) + 1
        # Asked twice: a resolver that failed once has said nothing.
        if not client.resolver(host) and not client.resolver(host):
            dangling.append(host)
            continue
        alias = _canonical(client, host)
        for provider, address in addresses(alias):
            aliases.append((provider, f"{address} (what {host} is an alias of)"))
    return dangling, aliases


def check(
    client: ScopedHttpClient,
    page_url: str,
    endpoint: str,
    body: str,
    doc: Any,
    scripts: list[tuple[str, str]],
    ctx: CheckContext,
) -> Iterator[RawFinding]:
    """What one page gives away about where the site keeps its things.
    ``scripts``: (path, text) of the target's own scripts the page loads, as
    this run read them."""
    named: list[tuple[str, str, str]] = [(p, a, endpoint) for p, a in addresses(body)]
    for path, text in scripts:
        named += [(p, a, path) for p, a in addresses(text)]
    references = [*doc.links, *(res.url for res in doc.resources)]
    dangling, aliases = _lookups(client, page_url, own_names(page_url, references), ctx)
    named += [(p, a, endpoint) for p, a in aliases]
    new = [(p, a, where) for p, a, where in named if f"storage:{a}" not in ctx.once]
    listed: dict[str, tuple[str, str]] = {}
    for provider, address, where in new:
        ctx.once.add(f"storage:{address}")
        listed.setdefault(address, (provider, where))
        ctx.storage.setdefault(address, (provider, where))
    if listed:
        shown = list(listed.items())[:MAX_LISTED]
        yield RawFinding(
            title="Cloud storage addresses named by the site's pages and scripts",
            description=(
                f"The page at {endpoint} and the scripts it loads name {len(listed)} "
                "address(es) of cloud storage — buckets and containers the application "
                "keeps files in. That is information, not a weakness: the addresses are "
                "there for browsers to use. They say where to look next. Whether a bucket "
                "lists its contents to anyone, takes a write from anyone, or no longer "
                "exists (and could be registered by someone else) is asked of the storage "
                "service, which is not this target: nothing was asked of it. A person "
                "should check each one with the owner's agreement."
            ),
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            cwe="CWE-200",
            owasp_category="A05:2021",
            cvss_vector=_NO_IMPACT,
            endpoint=endpoint,
            param="storage-addresses",
            evidence="\n".join(
                f"{provider}: {address} — named in {where}" for address, (provider, where) in shown
            )
            + (f"\n… and {len(listed) - len(shown)} more" if len(listed) > len(shown) else ""),
            remediation=(
                "For each address: confirm the bucket or container still exists and is "
                "yours, that it does not list its contents and takes no write from an "
                "anonymous caller (block public access; a policy that grants read to the "
                "objects that need it and nothing else), and remove from pages and scripts "
                "the addresses that are no longer used."
            ),
            check="client_scripts.cloud_storage_named",
        )
    for host in dangling:
        yield RawFinding(
            title=f"Host name '{host}' named by the site does not resolve "
            "(possible subdomain takeover)",
            description=(
                f"The page at {endpoint} links to or loads from {host}, a name under the "
                "target's own domain, and that name does not resolve from where the scan "
                "runs. Either its record is gone, and the page has a dead reference; or it "
                "is a name of an internal network only — or the name is an alias (CNAME) "
                "of something that no longer exists: a site at a hosting provider, a "
                "bucket, a storage account. Whoever registers that something again then "
                "serves this name, with the target's domain in the address bar, its "
                "cookies in reach and — where the page loads a script from it — its code "
                "in the target's pages. This is a lead: which of these it is cannot be "
                "told by resolving the name, and nothing was asked of any other host. A "
                f"person should look at the record itself (dig CNAME {host})."
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            # A reference that leads to a resource someone else may control.
            cwe="CWE-610",
            owasp_category="A05:2021",
            cvss_vector=_CVSS_LEAD,
            endpoint=endpoint,
            param=host,
            evidence=(
                f"{endpoint} names {host}; the scan's resolver was asked twice and gave no "
                "address for it. The target's own host resolves."
            ),
            remediation=(
                "Look up the name's record. Where it is an alias of a resource that is "
                "gone, remove the record (or claim the resource again before someone else "
                "does); where it is simply gone, remove the reference from the page. Keep "
                "an inventory of DNS records that point outside, and remove a record "
                "before the thing it points at is deleted — not after."
            ),
            check="client_scripts.dangling_host_name",
        )
