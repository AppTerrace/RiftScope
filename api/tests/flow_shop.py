"""A shop with a checkout in several steps, for the tests of
``app/scanning/flows.py``: each weakness a flow test looks for, and beside it
a shop that does not have it.

A shopper signs in, puts a lamp in the basket, redeems a coupon, says where
it goes, pays and confirms. Every form carries a token that is made anew
with each page, and the order's reference is made when the address is given:
a request cannot be repeated from what an earlier run was answered.

How an instance behaves:

  ``skips_payment``   confirming does not ask whether the order was paid
                      (a step left out goes unnoticed);
  ``coupon_reusable`` the coupon is taken as often as it is sent;
  ``trusts_price``    the basket takes the price the form states;
  ``coupon_races``    the coupon is refused the second time, but "was it
                      used?" and "it is used now" are two moments.

All off, the shop is sound. The server keeps what it received.
"""

from __future__ import annotations

import html
import http.server
import json
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

USER, PASSWORD = "shopper", "shopper-pass-1"
PRICE, COUPON, CARD = 40, "WELCOME10", "4111111111111111"
THANKS = "Thank you — your order is placed"


@dataclass
class Shop:
    skips_payment: bool = False
    coupon_reusable: bool = False
    trusts_price: bool = False
    coupon_races: bool = False
    port: int = 0
    # sid -> what a visitor's session holds.
    sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    orders: list[dict[str, Any]] = field(default_factory=list)
    received: list[tuple[str, str]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    redeem: threading.Lock = field(default_factory=threading.Lock)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def writes(self) -> list[tuple[str, str]]:
        return [r for r in self.received if r[0] != "GET" and r[1] != "/login"]


def _fresh_basket() -> dict[str, Any]:
    return {"items": 0, "price": 0, "discount": 0, "coupon_used": False}


def _handler(shop: Shop) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: object) -> None:
            pass

        def _sid(self) -> str:
            cookie = self.headers.get("Cookie") or ""
            pairs = (p.strip().split("=", 1) for p in cookie.split(";") if "=" in p)
            return dict(pairs).get("sid", "")

        def _session(self) -> dict[str, Any] | None:
            return shop.sessions.get(self._sid())

        def _send(self, status: int, body: str = "", headers: dict[str, str] | None = None) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _page(self, title: str, body: str, status: int = 200) -> None:
            self._send(
                status,
                f"<!doctype html><html><head><title>{html.escape(title)}</title></head>"
                f"<body><h1>{html.escape(title)}</h1>{body}</body></html>",
            )

        def _token(self, session: dict[str, Any]) -> str:
            session["token"] = secrets.token_hex(12)
            return f'<input type="hidden" name="csrf" value="{session["token"]}">'

        def _to(self, where: str) -> None:
            self._send(302, "", {"Location": where})

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            shop.received.append(("GET", path))
            session = self._session()
            if path == "/login":
                return self._page(
                    "Sign in",
                    '<form action="/login" method="post"><input name="username">'
                    '<input type="password" name="password"><button>Sign in</button></form>',
                )
            if session is None:
                return self._to("/login")
            basket = session["basket"]
            total = basket["items"] * basket["price"] - basket["discount"]
            if path in ("/", "/shop"):
                return self._page(
                    "Shop",
                    f"<p>Signed in as {USER}.</p><p>Lamp, {PRICE} each.</p>"
                    f'<form id="add" action="/cart/add" method="post">{self._token(session)}'
                    '<input type="hidden" name="product" value="lamp">'
                    f'<input type="hidden" name="price" value="{PRICE}">'
                    '<input id="qty" name="qty" value="1">'
                    '<button id="add-button">Add to basket</button></form>',
                )
            if path == "/cart":
                said = session.pop("said", "")
                return self._page(
                    "Basket",
                    (f"<p>{html.escape(said)}</p>" if said else "")
                    + f"<p>Lamps: {basket['items']}. Discount: {basket['discount']}. "
                    f"Total: {total}.</p>"
                    f'<form id="coupon" action="/coupon" method="post">{self._token(session)}'
                    '<input id="code" name="code"><button id="redeem">Redeem</button></form>'
                    f'<form id="address" action="/checkout/address" method="post">'
                    f'<input type="hidden" name="csrf" value="{session["token"]}">'
                    '<input id="street" name="street"><button id="to-pay">Continue</button></form>',
                )
            if path == "/checkout/pay":
                return self._page(
                    "Pay",
                    f"<p>To pay: {total}.</p>"
                    f'<form id="pay" action="/checkout/pay" method="post">{self._token(session)}'
                    f'<input type="hidden" name="order_ref" value="{session.get("ref", "")}">'
                    '<input id="card" name="card"><button id="pay-button">Pay</button></form>',
                )
            if path == "/checkout/confirm":
                return self._page(
                    "Confirm",
                    f"<p>Total: {total}.</p>"
                    f'<form id="confirm" action="/checkout/confirm" method="post">'
                    f"{self._token(session)}"
                    f'<input type="hidden" name="order_ref" value="{session.get("ref", "")}">'
                    '<button id="confirm-button">Place the order</button></form>',
                )
            if path.startswith("/orders/"):
                order = next((o for o in shop.orders if o["ref"] == path.rsplit("/", 1)[1]), None)
                if order is None:
                    return self._page("Not found", "<p>No such order.</p>", 404)
                return self._page(
                    "Order",
                    f"<p>{THANKS}.</p><p>Lamps: {order['items']}. Paid: {order['paid']}. "
                    f"Total: {order['total']}.</p>",
                )
            return self._page("Not found", "<p>No such page.</p>", 404)

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode()
            form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            shop.received.append(("POST", path))
            if path == "/login":
                if (form.get("username"), form.get("password")) != (USER, PASSWORD):
                    return self._page("Sign in", "<p>Wrong user name or password.</p>", 200)
                sid = secrets.token_hex(12)
                shop.sessions[sid] = {"basket": _fresh_basket(), "paid": False}
                return self._send(
                    302, "", {"Location": "/shop", "Set-Cookie": f"sid={sid}; Path=/; HttpOnly"}
                )
            session = self._session()
            if session is None:
                return self._to("/login")
            if not form.get("csrf") or form.get("csrf") != session.get("token"):
                return self._page("Refused", "<p>The form has expired.</p>", 403)
            basket = session["basket"]
            if path == "/cart/add":
                try:
                    qty = int(form.get("qty") or "0")
                    price = int(float(form.get("price") or "0"))
                except ValueError:
                    return self._page("Refused", "<p>Not a number.</p>", 400)
                if qty < 1:
                    return self._page("Refused", "<p>At least one.</p>", 400)
                basket["items"] += qty
                basket["price"] = price if shop.trusts_price else PRICE
                return self._to("/cart")
            if path == "/coupon":
                if form.get("code") != COUPON:
                    session["said"] = "No such coupon."
                    return self._to("/cart")
                if shop.coupon_reusable:
                    basket["discount"] += 10
                elif shop.coupon_races:
                    # Asked, and then written down: two moments.
                    if basket["coupon_used"]:
                        session["said"] = "This coupon was used already."
                        return self._to("/cart")
                    time.sleep(0.4)
                    basket["coupon_used"] = True
                    basket["discount"] += 10
                else:
                    with shop.redeem:
                        if basket["coupon_used"]:
                            session["said"] = "This coupon was used already."
                            return self._to("/cart")
                        basket["coupon_used"] = True
                        basket["discount"] += 10
                return self._to("/cart")
            if path == "/checkout/address":
                if not basket["items"] or not form.get("street"):
                    return self._page("Refused", "<p>Nothing to send, or nowhere.</p>", 400)
                session["ref"] = secrets.token_hex(6)
                session["paid"] = False
                return self._to("/checkout/pay")
            if path == "/checkout/pay":
                if form.get("order_ref") != session.get("ref") or not form.get("card"):
                    return self._page("Refused", "<p>No such order.</p>", 400)
                session["paid"] = True
                return self._to("/checkout/confirm")
            if path == "/checkout/confirm":
                if not session.get("ref") or form.get("order_ref") != session.get("ref"):
                    return self._page("Refused", "<p>No such order.</p>", 400)
                if not session["paid"] and not shop.skips_payment:
                    return self._page("Refused", "<p>This order is not paid.</p>", 402)
                total = basket["items"] * basket["price"] - basket["discount"]
                with shop.lock:
                    shop.orders.append(
                        {
                            "ref": session["ref"],
                            "items": basket["items"],
                            "total": total,
                            "discount": basket["discount"],
                            "paid": session["paid"],
                        }
                    )
                ref = session.pop("ref")
                session["basket"], session["paid"] = _fresh_basket(), False
                return self._to(f"/orders/{ref}")
            return self._page("Not found", "<p>No such page.</p>", 404)

    return Handler


@contextmanager
def serving(shop: Shop | None = None) -> Iterator[Shop]:
    shop = shop or Shop()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(shop))
    shop.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield shop
    finally:
        server.shutdown()
        server.server_close()


def recording(shop: Shop) -> str:
    """The checkout as a person records it in Chrome's Recorder."""

    def on(selector: str) -> dict[str, Any]:
        return {"selectors": [[selector]], "target": "main", "offsetX": 5, "offsetY": 5}

    steps: list[dict[str, Any]] = [
        {"type": "setViewport", "width": 1280, "height": 800},
        {"type": "navigate", "url": f"{shop.url}/shop"},
        {"type": "change", "value": "2", **on("#qty")},
        {"type": "click", **on("#add-button")},
        {"type": "change", "value": COUPON, **on("#code")},
        {"type": "click", **on("#redeem")},
        {"type": "change", "value": "1 Loopback Lane", **on("#street")},
        {"type": "click", **on("#to-pay")},
        {"type": "change", "value": CARD, **on("#card")},
        {"type": "click", **on("#pay-button")},
        {"type": "click", **on("#confirm-button")},
    ]
    return json.dumps({"title": "Checkout", "steps": steps})
