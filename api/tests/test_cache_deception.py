"""A page of an account asked for under a name a cache would keep
(app/scanning/cache_deception.py, inside the access matrix): against the shop
of tests/roles_app.py with a cache in front that keeps what looks static,
with headers that only allow one, and as it should be."""

from app.enums import Confidence, Severity
from app.scanning import access_matrix, cache_deception
from tests.roles_app import Shop, serving
from tests.test_access_matrix import _accounts, _client
from tests.test_session_checks import _consistent

SERVED = "Page of an account is served to a visitor under a name a cache keeps"
KEPT = "Page of an account is served under a name a cache keeps, with headers that allow it"


def _run(shop: Shop):
    client = _client(shop)
    accounts = _accounts(shop, client, ("alice", 10))
    found = list(access_matrix.check(client, shop.url + "/", accounts))
    return [f for f in found if f.param == "cache-deception"], found, client


def test_a_page_a_cache_hands_to_the_next_visitor_is_found() -> None:
    with serving(Shop(path_suffix=True, cache_front=True)) as shop:
        mine, _all, _client_ = _run(shop)
        assert {f.title for f in mine} == {SERVED}
        by_path = {f.endpoint: f for f in mine}
        f = by_path["/account"]
        assert (f.cwe, f.severity, f.confidence) == ("CWE-524", Severity.MEDIUM, Confidence.HIGH)
        # Judged by the page's own content reaching a visitor with no session.
        assert "with no session -> HTTP 200, the page's own content" in f.evidence
        assert "GET /account with no session -> not the page" in f.evidence
        assert "x-cache: HIT" in f.evidence or "age: 1" in f.evidence
        # What the page held is not in what is said of it.
        assert "Signed in as" not in f.evidence + f.description
        roles = [(p.role, p.exchange.who) for p in f.proof]
        assert roles == [("proof", "anonymous"), ("compared", "")]
        _consistent(mine)
        # Under a random name of the scan's own, and as nobody only after it
        # was the owner's: nothing of another account was asked this way.
        under = [(path, who) for _m, path, who in shop.requests if path.endswith(".css")]
        assert under and all("riftscope-" in path or path.endswith(";.css") for path, _w in under)
        assert {who for _path, who in under} == {"admin", "nobody"}


def test_a_page_served_under_such_a_name_with_headers_that_keep_it_is_a_lead() -> None:
    with serving(Shop(path_suffix=True, cache_control="public, max-age=600")) as shop:
        mine, _all, _client_ = _run(shop)
        assert {f.title for f in mine} == {KEPT}
        f = next(f for f in mine if f.endpoint == "/dashboard")
        # No cache answered: a lead, for a person.
        assert (f.severity, f.confidence) == (Severity.LOW, Confidence.MEDIUM)
        assert "Cache-Control: public, max-age=600" in f.evidence
        assert "with no session -> not the page" in f.evidence
        _consistent(mine)


def test_a_page_marked_private_or_a_router_that_answers_404_reports_nothing() -> None:
    # Served under the name, and marked as an account's page should be.
    with serving(Shop(path_suffix=True, cache_control="private, no-store")) as shop:
        mine, _all, _client_ = _run(shop)
        assert mine == []
        # Not kept by its headers: nobody was asked under the name at all.
        assert not [p for p in shop.asked_as("nobody") if p.endswith(".css")]
    # Served under the name with no word on caching: no cache kept it, and
    # nothing says one may — not a finding, not a lead.
    with serving(Shop(path_suffix=True)) as shop:
        mine, _all, _client_ = _run(shop)
        assert mine == []
    # The shop as it is: an address it does not have is not the page.
    with serving() as shop:
        mine, _all, client = _run(shop)
        assert mine == []
        assert client.request_count <= access_matrix.request_bound(
            2
        ) + cache_deception.request_bound(2)
    # A cache in front of a shop that answers such a name with 404 keeps nothing.
    with serving(Shop(cache_front=True)) as shop:
        mine, _all, _client_ = _run(shop)
        assert mine == [] and shop.cached == {}


def test_what_an_answer_says_of_caching_is_read() -> None:
    class Answer:
        def __init__(self, **headers: str) -> None:
            self.headers = headers

    lets, says = cache_deception.lets_a_cache_keep, cache_deception.says_keep
    assert lets(Answer()) and not says(Answer())
    assert lets(Answer(**{"cache-control": "public, max-age=60"}))
    assert says(Answer(**{"cache-control": "public, max-age=60"}))
    assert says(Answer(**{"cache-control": "s-maxage=30"})) and says(Answer(age="12"))
    for forbids in ("no-store", "private, max-age=600", "no-cache", "max-age=0"):
        assert not lets(Answer(**{"cache-control": forbids})), forbids
    assert not lets(Answer(**{"set-cookie": "sid=1"}))
    assert not lets(Answer(vary="Accept-Encoding, Cookie")) and lets(Answer(vary="Accept-Encoding"))
    assert not says(Answer(**{"cache-control": "max-age=0"}))
    # The two names, with the page's own query kept.
    first, second = cache_deception.names_for("https://t.example/account/export?user=ada")
    assert first[0].startswith("https://t.example/account/export/riftscope-")
    assert first[0].endswith(".css?user=ada")
    assert second[0] == "https://t.example/account/export;.css?user=ada"
    assert cache_deception.request_bound(0) == 0
