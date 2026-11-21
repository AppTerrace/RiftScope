"""A small single-page shop: its forms have no address, and a script sends
what is typed into them as JSON — the target of the tests of forms a page's
script sends (test_script_forms.py), and of the browser smoke check.

  - ``/signup``: e-mail, age (the page says 18 to 120), a nickname (20
    characters at most) and a plan chosen from a list; a box to tick. Its
    script sends ``POST /api/signup`` with the age as a number and the
    e-mail and nickname nested under ``user``, and a header the server asks
    for. The server checks the e-mail and that the plan is one it offers —
    not the age, and not how long the nickname is.
  - ``/order``: a quantity (1 to 10) and a note (50 characters). Its script
    sends ``PATCH /api/order`` as a form body. The server checks both: the
    sound twin.
  - ``/feedback``: a form whose script sends nothing at all.
  - ``/profile``: an ordinary form, sent by POST, whose markup states no
    rule at all — its script does: a display name of 3 to 30 characters, a
    bio of 100 at most, and both said beside the field when the form is
    submitted. The server checks the bio, and not the name.
  - ``/booking``: a form its script sends as JSON, with the script's own
    rules: a name must be given, and 1 to 8 seats. The server asks for the
    name, and takes any number of seats.
  - ``/find``: a form that names no address and that no script handles: the
    browser sends it, by GET, to its own page, and the server reads it — a
    search of at most 40 characters, which the server checks.

:class:`Spa` keeps what the server was sent. :func:`script_of` is the page's
script as Python — what a browser running the page would send for a form
holding the given values — for the tests that run without a browser.
"""

from __future__ import annotations

import html
import http.server
import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit

PLANS = ("basic", "plus")

SIGNUP = """<!doctype html><html><head><title>Sign up</title></head><body>
<h1>Sign up</h1>
<form id="signup">
  <label for="email">E-mail</label><input id="email" name="email" type="email" required>
  <label for="age">Age</label><input id="age" name="age" type="number" min="18" max="120" required>
  <label for="nickname">Nickname</label><input id="nickname" name="nickname" maxlength="20">
  <label for="plan">Plan</label>
  <select id="plan" name="plan">
    <option value="basic">Basic</option><option value="plus">Plus</option>
  </select>
  <label><input type="checkbox" name="news" value="yes" checked> News</label>
  <button type="submit">Create account</button>
</form>
<p id="said"></p>
<script>
document.getElementById("signup").addEventListener("submit", async (event) => {
  event.preventDefault();
  const f = event.target;
  const body = {
    user: { email: f.email.value, nickname: f.nickname.value },
    age: Number(f.age.value),
    plan: f.plan.value,
    news: f.news.checked,
  };
  const r = await fetch("/api/signup", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "fetch" },
    body: JSON.stringify(body),
  });
  document.getElementById("said").textContent = (await r.json()).message;
});
</script>
</body></html>"""

ORDER = """<!doctype html><html><head><title>Order</title></head><body>
<h1>Order</h1>
<form id="order">
  <label for="qty">Quantity</label>
  <input id="qty" name="qty" type="number" min="1" max="10" value="1" required>
  <label for="note">Note</label><input id="note" name="note" maxlength="50">
  <button type="submit">Update</button>
</form>
<script>
document.getElementById("order").addEventListener("submit", (event) => {
  event.preventDefault();
  const f = event.target;
  fetch("/api/order", {
    method: "PATCH",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ qty: f.qty.value, note: f.note.value }).toString(),
  });
});
</script>
</body></html>"""

FEEDBACK = """<!doctype html><html><head><title>Feedback</title></head><body>
<form id="feedback"><input name="words" maxlength="30"><button type="submit">Send</button></form>
<script>
document.getElementById("feedback").addEventListener("submit", (event) => event.preventDefault());
</script>
</body></html>"""

PROFILE = """<!doctype html><html><head><title>Profile</title></head><body>
<h1>Profile</h1>
<form id="profile" method="post" action="/profile">
  <div><label for="display">Display name</label><input id="display" name="display">
    <span class="error" id="display-error"></span></div>
  <div><label for="bio">Bio</label><textarea id="bio" name="bio"></textarea>
    <span class="error" id="bio-error"></span></div>
  <button type="submit">Save</button>
</form>
<script>
document.getElementById("profile").addEventListener("submit", (event) => {
  const f = event.target;
  const name = f.display.value.trim();
  const said = {
    display: name.length < 3 || name.length > 30 ? "Name must be 3 to 30 characters" : "",
    bio: f.bio.value.length > 100 ? "Bio must be 100 characters or fewer" : "",
  };
  for (const [field, text] of Object.entries(said)) {
    document.getElementById(field + "-error").textContent = text;
  }
  if (said.display || said.bio) event.preventDefault();
});
</script>
</body></html>"""

BOOKING = """<!doctype html><html><head><title>Booking</title></head><body>
<h1>Book a table</h1>
<form id="booking">
  <div><label for="guest">Name</label><input id="guest" name="guest" aria-describedby="guest-said">
    <p id="guest-said"></p></div>
  <div><label for="seats">Seats</label><input id="seats" name="seats" value="2">
    <p id="seats-said" role="alert"></p></div>
  <button type="submit">Book</button>
</form>
<script>
document.getElementById("booking").addEventListener("submit", (event) => {
  event.preventDefault();
  const f = event.target;
  const seats = Number(f.seats.value);
  const bad = {
    guest: f.guest.value.trim() === "" ? "Please give a name" : "",
    seats: !Number.isInteger(seats) || seats < 1 || seats > 8 ? "Between 1 and 8 seats" : "",
  };
  for (const [field, text] of Object.entries(bad)) {
    f[field].setAttribute("aria-invalid", text ? "true" : "false");
    document.getElementById(field + "-said").textContent = text;
  }
  if (bad.guest || bad.seats) return;
  fetch("/api/booking", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guest: f.guest.value, seats: seats }),
  }).catch(() => {});
});
</script>
</body></html>"""

FIND = """<!doctype html><html><head><title>Find</title></head><body>
<h1>Find</h1>
<form id="find"><label for="q">Search</label><input id="q" name="q" maxlength="40">
<button type="submit">Find</button></form>
<!--results-->
</body></html>"""

HOME = """<!doctype html><html><head><title>Shop</title></head><body>
<a href="/signup">Sign up</a> <a href="/order">Order</a> <a href="/feedback">Feedback</a>
<a href="/profile">Profile</a> <a href="/booking">Booking</a> <a href="/find">Find</a>
</body></html>"""

PAGES = {
    "/": HOME,
    "/signup": SIGNUP,
    "/order": ORDER,
    "/feedback": FEEDBACK,
    "/profile": PROFILE,
    "/booking": BOOKING,
    "/find": FIND,
}


@dataclass
class Spa:
    port: int = 0
    # What the API was sent, each time: method, path, the body as it was read.
    calls: list[tuple[str, str, object]] = field(default_factory=list)
    accounts: list[dict] = field(default_factory=list)
    orders: list[dict] = field(default_factory=list)
    profiles: list[dict] = field(default_factory=list)
    bookings: list[dict] = field(default_factory=list)
    searches: list[str] = field(default_factory=list)
    # Requests refused for lacking the header the page's script sends.
    unmarked: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def script_of(path: str, typed: dict[str, str], origin: str) -> dict | None:
    """What the page's script sends when its form, holding ``typed``, is
    submitted: the request a browser would hand back."""
    if path == "/signup":
        body = {
            "user": {"email": typed.get("email", ""), "nickname": typed.get("nickname", "")},
            "age": _number(typed.get("age", "")),
            "plan": typed.get("plan", "basic"),
            "news": typed.get("news") is not None,
        }
        return {
            "method": "POST",
            "url": f"{origin}/api/signup",
            "headers": {"content-type": "application/json", "x-requested-with": "fetch"},
            "body": json.dumps(body),
        }
    if path == "/order":
        return {
            "method": "PATCH",
            "url": f"{origin}/api/order",
            "headers": {"content-type": "application/x-www-form-urlencoded"},
            "body": urlencode({"qty": typed.get("qty", ""), "note": typed.get("note", "")}),
        }
    if path == "/booking":
        return {
            "method": "POST",
            "url": f"{origin}/api/booking",
            "headers": {"content-type": "application/json"},
            "body": json.dumps(
                {"guest": typed.get("guest", ""), "seats": _number(typed.get("seats", ""))}
            ),
        }
    return None


def refuses(path: str, name: str, value: str) -> str | None:
    """What the page's script says in refusing ``value`` for its field
    ``name`` when the form is submitted — None where it takes it."""
    if path == "/profile":
        if name == "display" and not 3 <= len(value.strip()) <= 30:
            return "Name must be 3 to 30 characters"
        if name == "bio" and len(value) > 100:
            return "Bio must be 100 characters or fewer"
    if path == "/booking":
        if name == "guest" and not value.strip():
            return "Please give a name"
        seats = _number(value) if value.strip() else 0
        if name == "seats" and (not isinstance(seats, int) or not 1 <= seats <= 8):
            return "Between 1 and 8 seats"
    return None


def _number(text: str) -> float | int | None:
    """``Number(text)`` as far as a form's values go."""
    try:
        value = float(text)
    except ValueError:
        return None
    return int(value) if value.is_integer() else value


def _handler(spa: Spa) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status: int, **body: object) -> None:
            self._send(status, json.dumps(body), "application/json")

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            page = PAGES.get(parts.path)
            if page is None:
                return self._send(404, "<html><body><p>Not found</p></body></html>")
            query = dict(parse_qsl(parts.query, keep_blank_values=True))
            if parts.path == "/find" and "q" in query:
                spa.searches.append(query["q"])
                if len(query["q"]) > 40:
                    return self._send(
                        422, "<html><body><p>Invalid search: too long</p></body></html>"
                    )
                found = f"<p>Nothing found for {html.escape(query['q'])}</p>"
                return self._send(200, page.replace("<!--results-->", found))
            # Every other page is the page, whatever is put after its address.
            return self._send(200, page)

        def _body(self) -> str:
            return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            raw = self._body()
            if path == "/profile":
                form = dict(parse_qsl(raw, keep_blank_values=True))
                spa.calls.append(("POST", path, form))
                if len(form.get("bio", "")) > 100:
                    return self._send(422, "<html><body><p>Invalid bio: too long</p></body></html>")
                # The name is kept as it came.
                spa.profiles.append(form)
                return self._send(200, "<html><body><p>Profile saved</p></body></html>")
            if path == "/api/booking":
                try:
                    doc = json.loads(raw)
                except ValueError:
                    return self._json(400, message="Invalid request: not JSON")
                spa.calls.append(("POST", path, doc))
                guest = doc.get("guest") if isinstance(doc, dict) else None
                if not isinstance(guest, str) or not guest.strip():
                    return self._json(422, message="Invalid booking: a name is required")
                # Any number of seats is taken.
                spa.bookings.append(doc)
                return self._json(201, message="Booked", id=len(spa.bookings))
            if path != "/api/signup":
                return self._json(404, message="Not found")
            if self.headers.get("X-Requested-With") != "fetch":
                spa.unmarked += 1
                return self._json(403, message="Forbidden")
            try:
                doc = json.loads(raw)
            except ValueError:
                return self._json(400, message="Invalid request: not JSON")
            spa.calls.append(("POST", path, doc))
            user = doc.get("user") if isinstance(doc, dict) else None
            email = user.get("email") if isinstance(user, dict) else None
            if not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                return self._json(422, message="Invalid e-mail address")
            if doc.get("plan") not in PLANS:
                return self._json(422, message="Invalid plan: choose one that is offered")
            # The age and the nickname are taken as they come.
            spa.accounts.append(doc)
            return self._json(201, message="Account created", id=len(spa.accounts))

        def do_PATCH(self) -> None:
            path = urlsplit(self.path).path
            raw = self._body()
            if path != "/api/order":
                return self._json(404, message="Not found")
            form = dict(parse_qsl(raw, keep_blank_values=True))
            spa.calls.append(("PATCH", path, form))
            qty = form.get("qty", "")
            if not qty.isdigit() or not 1 <= int(qty) <= 10:
                return self._json(422, message="Invalid quantity: must be 1 to 10")
            if len(form.get("note", "")) > 50:
                return self._json(422, message="Invalid note: too long")
            spa.orders.append(form)
            return self._json(200, message="Order updated")

    return Handler


@contextmanager
def serving(spa: Spa | None = None) -> Iterator[Spa]:
    spa = spa or Spa()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(spa))
    spa.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield spa
    finally:
        server.shutdown()
        server.server_close()


# ── without a browser ────────────────────────────────────────────────────────

DEFAULTS: dict[str, dict[str, str]] = {
    "/signup": {"email": "", "age": "", "nickname": "", "plan": "basic", "news": "yes"},
    "/order": {"qty": "1", "note": ""},
    "/feedback": {"words": ""},
    "/profile": {"display": "", "bio": ""},
    "/booking": {"guest": "", "seats": "2"},
    "/find": {"q": ""},
}


def form_html(path: str, typed: dict[str, str]) -> str:
    """The page's form written out with the values it holds: what the scan's
    browser hands back for it (render_page.cjs, ``readForm``)."""
    page = PAGES[path]
    form = page[page.index("<form") : page.index("</form>") + len("</form>")]

    def with_value(match: re.Match[str]) -> str:
        tag, name = match.group(0), match.group(1)
        tag = re.sub(r'\s(?:value="[^"]*"|checked)(?=[\s>])', "", tag) if name != "news" else tag
        if 'type="checkbox"' in tag:
            tag = tag.replace(" checked", "")
            return tag[:-1] + (" checked>" if name in typed else ">")
        return tag[:-1] + f' value="{typed.get(name, "")}">'

    form = re.sub(r'<input\b[^>]*\bname="([^"]+)"[^>]*>', with_value, form)
    form = re.sub(
        r'(<textarea\b[^>]*\bname="([^"]+)"[^>]*>)[^<]*',
        lambda m: m.group(1) + typed.get(m.group(2), ""),
        form,
    )
    chosen = typed.get("plan", "")
    return re.sub(
        r'<option value="([^"]+)">',
        lambda m: f'<option value="{m.group(1)}"' + (" selected>" if m.group(1) == chosen else ">"),
        form,
    )


class FakeBrowser:
    """Stands in for the scan's browser (app/scanning/render.py, ``capture``)
    by running the pages' scripts as Python. It sends nothing, as the real
    one sends nothing: it says what the page's script would send."""

    alive = True

    def __init__(self, origin: str) -> None:
        self.origin = origin
        # Each load: (path, the values typed in, whether the form was submitted).
        self.loads: list[tuple[str, dict[str, str], bool]] = []
        # Each time a page was asked what its script says: (path, the cases).
        self.asked: list[tuple[str, list[tuple[str, str]]]] = []

    def capture(self, url, fields, values=None, *, submit=False):
        path = urlsplit(url).path
        self.loads.append((path, dict(values or {}), submit))
        if path not in DEFAULTS:
            return None
        typed = {
            **DEFAULTS[path],
            **{k: v for k, v in (values or {}).items() if k in DEFAULTS[path]},
        }
        if path == "/signup" and (values or {}).get("news") == "":
            typed.pop("news", None)
        # A script that refuses a value sends nothing.
        held = any(refuses(path, name, value) is not None for name, value in typed.items())
        if path == "/find" and submit:
            # No script handles it: the browser sets off for its page, by GET.
            return {
                "found": 1,
                "html": form_html(path, typed),
                "typed": typed,
                "request": None,
                "navigated": f"{self.origin}/find?{urlencode(typed)}",
            }
        return {
            "found": len([f for f in fields if f in DEFAULTS[path]]),
            "html": form_html(path, typed),
            "typed": typed,
            "request": script_of(path, typed, self.origin) if submit and not held else None,
        }

    def probe(self, url, fields, values, cases):
        """What the page's script refuses of ``cases``, the form otherwise
        holding ``values`` (app/scanning/render.py, ``probe``)."""
        path = urlsplit(url).path
        self.asked.append((path, list(cases)))
        if path not in DEFAULTS:
            return None
        return {
            (name, value): said
            for name, value in cases
            if (said := refuses(path, name, value)) is not None
        }
