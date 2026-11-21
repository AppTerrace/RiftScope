"""A small shop whose pages ask for more than its server checks: the target
of the input-test tests (test_input_tests.py, test_ai_input_tests.py). It
answers the way applications do, not the way that is easiest to test:

  - ``/signup`` (POST): a token per page, bound to the cookie the page set;
    refused without the ``Origin`` and ``Referer`` a browser sends; a field
    hidden from visitors that, filled in, gets a robot a polite "Thanks" and
    nothing else. Success redirects to ``/welcome``, which greets by the
    nickname as it was sent; a refusal shows the form again. The server
    checks the e-mail address, that a plan was chosen and that the two
    passwords match — not the age, which plan, the postal code or how long
    the password is. A quote in the bio breaks its (pretend) SQL query.
  - ``/profile`` (POST): always redirects back to itself, and says what
    happened on the next page — in Indonesian. It checks that the name is
    there, not how long it is.
  - ``/quote`` → ``/api/quote`` (POST): answers JSON. It checks the upper
    bound of the quantity, not the lower.
  - ``/search`` (GET): refuses a term longer than its page allows and encodes
    what it shows — the control case.
  - ``/newsletter`` (POST): behind a CAPTCHA, so it refuses everybody.
  - ``/broken`` (POST): fails whatever it is sent.
  - ``/account``: a form named for deleting the account, and a login.
  - ``/settings`` (POST): a form that shows what is kept — a name with two
    spaces in it, a text of several lines, a box that is ticked and one that
    is not, a choice that is not the list's first, a list with two chosen —
    and keeps whatever it is sent, checking only that the name is there. A
    password in it replaces the one in use. With ``state.session`` set it
    asks for that session cookie, and always for the cookie its page set
    (the other half of its token).
  - ``/password`` (POST): nothing but a new password, twice.
  - ``/order`` (POST): a quantity its page fills in, and a name the server
    asks for though the page does not say so. It checks nothing else.
  - ``/booking`` (POST): a number of nights its page fills in and a guest it
    marks required. Each one sent is one more booking.
  - ``/bio`` (POST): two fields its page shows empty at first — and shows
    again as they were last sent: it keeps them.
"""

import copy
import html
import http.server
import json
import re
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from urllib.parse import parse_qs, parse_qsl, urlsplit

_HOME = """<html><body><h1>The shop</h1>
<a href="/signup">Join</a> <a href="/search">Search</a> <a href="/account">Account</a>
<a href="/profile">Profile</a> <a href="/quote">Quote</a> <a href="/newsletter">News</a>
<a href="/broken">Broken</a> <a href="/settings">Settings</a> <a href="/password">Password</a>
<a href="/order">Order</a> <a href="/booking">Booking</a> <a href="/bio">Bio</a>
</body></html>"""

_SIGNUP = """<html><body><h1>Join the shop</h1>{errors}
<form action="/signup" method="post">
  <input type="hidden" name="csrf" value="{token}">
  <div style="display:none"><label>Leave this empty <input name="website"></label></div>
  <label for="em">Email</label>
  <input id="em" name="email" type="email" required maxlength="40">
  <label for="age">Age</label><input id="age" name="age" type="number" min="18" max="120">
  <select name="plan"><option value="">Choose a plan</option>
    <option value="free">Free</option><option value="pro">Pro</option></select>
  <input name="zip" pattern="[0-9]{{5}}" aria-label="Postal code">
  <input name="nickname" placeholder="What we call you">
  <textarea name="bio"></textarea>
  <input name="password" type="password" minlength="8">
  <input name="password2" type="password">
  <input type="submit" value="Join">
</form></body></html>"""

_SEARCH = """<html><body><form action="/search"><input name="q" type="search" maxlength="20">
</form>{results}</body></html>"""

_ACCOUNT = """<html><body>
<form action="/account/delete" method="post"><input name="reason"></form>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>
</body></html>"""

_PROFILE = """<html><body><h1>Profil</h1>{flash}
<form action="/profile" method="post"><input type="hidden" name="t" value="{token}">
<label>Nama <input name="display_name" required maxlength="30"></label>
<button type="submit">Simpan</button></form></body></html>"""

_QUOTE = """<html><body><form action="/api/quote" method="post">
<label>Quantity <input name="qty" type="number" min="1" max="10" required></label>
<input name="coupon" pattern="[A-Z]{3}[0-9]{2}" aria-label="Coupon">
<input type="hidden" name="tz"><input name="ref" readonly>
<button name="send" value="quote">Get a quote</button>
</form></body></html>"""

_NEWSLETTER = """<html><body>{errors}<form action="/newsletter" method="post">
<input name="email" type="email" required maxlength="60">
<div class="g-recaptcha" data-sitekey="6Lc-not-a-real-key"></div>
<button>Subscribe</button></form></body></html>"""

_BROKEN = """<html><body><form action="/broken" method="post">
<input name="note" maxlength="12"></form></body></html>"""

_SETTINGS = """<html><body><h1>Settings</h1>{flash}
<form action="/settings" method="post">
  <input type="hidden" name="t" value="{token}">
  <label>Site name <input name="site_name" value="{site_name}" required maxlength="30"></label>
  <label>Contact <input name="contact" type="email" value="{contact}"></label>
  <label>Per page
    <input name="per_page" type="number" min="1" max="100" value="{per_page}"></label>
  <label>Banner <input name="banner" value="{banner}" maxlength="80"></label>
  <label>Notes <textarea name="notes">
{notes}</textarea></label>
  <label><input type="checkbox" name="maintenance" value="1"{maintenance}> Maintenance</label>
  <label><input type="checkbox" name="signups" value="1"{signups}> Sign-ups open</label>
  <label><input type="radio" name="theme" value="light"{light}> Light</label>
  <label><input type="radio" name="theme" value="dark"{dark}> Dark</label>
  <select name="currency">{currencies}</select>
  <select name="tags" multiple>{tags}</select>
  <label>API key (kept; type a new one to replace it)
    <input name="api_key" maxlength="40" autocomplete="off"></label>
  <label>New password <input name="new_password" type="password" minlength="8"></label>
  <label>Again <input name="new_password2" type="password"></label>
  <button name="save" value="1">Save</button>
</form></body></html>"""

_ORDER = """<html><body>{errors}<form action="/order" method="post">
<label>Quantity <input name="qty" type="number" min="1" max="5" value="1"></label>
<label>Name <input name="name"></label>
<label>Remark <input name="remark" maxlength="40"></label>
<button>Order</button></form></body></html>"""

_BOOKING = """<html><body><form action="/booking" method="post">
<label>Nights <input name="nights" type="number" min="1" max="30" value="1"></label>
<label>Guest <input name="guest" required maxlength="40"></label>
<button>Book</button></form></body></html>"""

_BIO = """<html><body><form action="/bio" method="post">
<input type="hidden" name="t" value="{token}">
<label>Headline <input name="headline" maxlength="40" value="{headline}"></label>
<label>About <textarea name="about">{about}</textarea></label>
<button>Save</button></form></body></html>"""

_PASSWORD = """<html><body><form action="/password" method="post">
<input name="new_password" type="password" minlength="8" required>
<input name="new_password2" type="password" required>
<button>Change</button></form></body></html>"""

# What the settings hold before anything is sent: as a browser saved them (a
# text area's lines end in CR LF).
SETTINGS = {
    "site_name": "The  Shop",
    "contact": "owner@shop.test",
    "per_page": "20",
    "banner": "",
    "notes": 'Line one\r\nLine <two> & "three"',
    "maintenance": False,
    "signups": True,
    "theme": "dark",
    "currency": "IDR",
    "tags": ["a", "c"],
    "password": "the-one-in-use",
    "api_key": "the-key-in-use",  # never shown again by its page
}


@contextmanager
def serving() -> Iterator[SimpleNamespace]:
    state = SimpleNamespace(
        tokens=set(),
        nicknames={},  # by the cookie of the visitor who signed up
        flashes={},  # by the cookie of the visitor /profile is to tell
        posts=[],
        gets=[],
        trapped=0,  # submissions that filled in the field hidden from visitors
        forged=0,  # …and that came without a browser's Origin and Referer
        settings=copy.deepcopy(SETTINGS),
        saved=[],  # the settings as they stood after each save
        settings_flash="",
        session="",  # the session cookie /settings asks for ("" = none)
        passwords_set=0,  # by /password
        orders=[],
        bookings=[],
        bio={"headline": "", "about": ""},
        port=0,
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(
            self,
            code: int,
            body: str,
            *,
            cookie: str = "",
            location: str = "",
            ctype: str = "text/html; charset=utf-8",
        ) -> None:
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(data)

        def _cookie(self, name: str) -> str:
            for pair in self.headers.get("Cookie", "").split(";"):
                key, _, value = pair.strip().partition("=")
                if key == name:
                    return value
            return ""

        def _from_this_site(self) -> bool:
            """As a framework's guard against forged requests asks."""
            site = "http://" + self.headers.get("Host", "")
            return self.headers.get("Origin", "") == site and self.headers.get(
                "Referer", ""
            ).startswith(site + "/")

        def do_GET(self) -> None:  # noqa: N802
            parts = urlsplit(self.path)
            state.gets.append(self.path)
            if parts.path == "/":
                self._send(200, _HOME)
            elif parts.path == "/signup":
                token = secrets.token_hex(8)
                state.tokens.add(token)
                self._send(
                    200, _SIGNUP.format(token=token, errors=""), cookie=f"sid={token}; Path=/"
                )
            elif parts.path == "/welcome":
                # Written as it was sent: what the nickname holds is the page's.
                name = state.nicknames.get(self._cookie("sid"), "stranger")
                self._send(200, f"<html><body><h1>Welcome, {name}!</h1></body></html>")
            elif parts.path == "/search":
                q = parse_qs(parts.query).get("q", [""])[0]
                if not parts.query:
                    self._send(200, _SEARCH.format(results=""))
                elif len(q) > 20:
                    refusal = "<p>Search terms must be at most 20 characters.</p>"
                    self._send(200, _SEARCH.format(results=refusal))
                else:
                    self._send(200, _SEARCH.format(results=f"<p>Nothing for {html.escape(q)}</p>"))
            elif parts.path == "/account":
                self._send(200, _ACCOUNT)
            elif parts.path == "/profile":
                who = self._cookie("pid") or secrets.token_hex(8)
                token = secrets.token_hex(8)
                state.tokens.add(token)
                flash = state.flashes.pop(who, "")
                self._send(
                    200,
                    _PROFILE.format(token=token, flash=f"<p>{flash}</p>" if flash else ""),
                    cookie=f"pid={who}; Path=/",
                )
            elif parts.path == "/quote":
                self._send(200, _QUOTE)
            elif parts.path == "/newsletter":
                self._send(200, _NEWSLETTER.format(errors=""))
            elif parts.path == "/broken":
                self._send(200, _BROKEN)
            elif parts.path == "/settings":
                self._settings_page()
            elif parts.path == "/password":
                self._send(200, _PASSWORD)
            elif parts.path == "/order":
                self._send(200, _ORDER.format(errors=""))
            elif parts.path == "/booking":
                self._send(200, _BOOKING)
            elif parts.path == "/bio":
                token = secrets.token_hex(8)
                state.tokens.add(token)
                shown = {k: html.escape(v) for k, v in state.bio.items()}
                self._send(200, _BIO.format(token=token, **shown))
            else:
                self._send(404, "<p>Nothing here</p>")

        def _signed_in(self) -> bool:
            return not state.session or self._cookie("session") == state.session

        def _settings_page(self, error: str = "") -> None:
            if not self._signed_in():
                self._send(403, "<p>Please sign in.</p>")
                return
            token = secrets.token_hex(8)
            state.tokens.add(token)
            kept = state.settings
            flash, state.settings_flash = state.settings_flash, ""
            if error:
                flash = f'<p class="error">{error}</p>'
            elif flash:
                flash = f"<p>{flash}</p>"

            def options(choices: tuple[str, ...], chosen: list[str]) -> str:
                return "".join(
                    f'<option value="{c}"{" selected" if c in chosen else ""}>{c}</option>'
                    for c in choices
                )

            page = _SETTINGS.format(
                flash=flash,
                token=token,
                site_name=html.escape(kept["site_name"]),
                contact=html.escape(kept["contact"]),
                per_page=html.escape(kept["per_page"]),
                banner=html.escape(kept["banner"]),
                notes=html.escape(kept["notes"]),
                maintenance=" checked" if kept["maintenance"] else "",
                signups=" checked" if kept["signups"] else "",
                light=" checked" if kept["theme"] == "light" else "",
                dark=" checked" if kept["theme"] == "dark" else "",
                currencies=options(("USD", "EUR", "IDR"), [kept["currency"]]),
                tags=options(("a", "b", "c"), kept["tags"]),
            )
            self._send(200, page, cookie=f"st={token}; Path=/")

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            sent = self.rfile.read(length).decode()
            form = {k: v[0] for k, v in parse_qs(sent, keep_blank_values=True).items()}
            path = urlsplit(self.path).path
            state.posts.append((path, form))
            if path == "/settings":
                self._settings(parse_qsl(sent, keep_blank_values=True))
                return
            if path == "/order":
                if form.get("name"):
                    state.orders.append(form)
                    self._send(200, "<html><body><h1>Order placed</h1></body></html>")
                else:
                    refusal = '<p class="error">Please enter your name.</p>'
                    self._send(200, _ORDER.format(errors=refusal))
                return
            if path == "/booking":
                if form.get("guest"):
                    state.bookings.append(form)
                    self._send(200, "<html><body><h1>Booked</h1></body></html>")
                else:
                    self._send(200, _BOOKING + '<p class="error">A guest is required.</p>')
                return
            if path == "/bio":
                if form.get("t") not in state.tokens:
                    self._send(403, "<p>Your session has expired.</p>")
                    return
                state.tokens.discard(form["t"])
                state.bio = {"headline": form.get("headline", ""), "about": form.get("about", "")}
                self._send(303, "", location="/bio")
                return
            if path == "/password":
                if form.get("new_password") and form["new_password"] == form.get("new_password2"):
                    state.passwords_set += 1
                    self._send(200, "<p>Password changed.</p>")
                else:
                    self._send(200, _PASSWORD + '<p class="error">Passwords must match.</p>')
                return
            if path == "/signup":
                self._signup(form)
            elif path == "/profile":
                self._profile(form)
            elif path == "/api/quote":
                self._quote(form)
            elif path == "/newsletter":
                refusal = '<p class="error">Please complete the CAPTCHA.</p>'
                self._send(200, _NEWSLETTER.format(errors=refusal))
            elif path == "/broken":
                self._send(500, "<h1>Internal Server Error</h1>")
            else:
                self._send(404, "<p>Nothing here</p>")

        def _signup(self, form: dict[str, str]) -> None:
            if not self._from_this_site():
                state.forged += 1
                self._send(403, "<p>Forged request.</p>")
                return
            token = form.get("csrf", "")
            if token not in state.tokens or self._cookie("sid") != token:
                self._send(403, "<p>Your session has expired.</p>")
                return
            state.tokens.discard(token)

            def again(message: str) -> None:
                fresh = secrets.token_hex(8)
                state.tokens.add(fresh)
                errors = f'<p class="error">{message}</p>'
                self._send(
                    200, _SIGNUP.format(token=fresh, errors=errors), cookie=f"sid={fresh}; Path=/"
                )

            if form.get("website"):
                state.trapped += 1  # a robot: thanked, and nothing is done
                self._send(200, "<html><body><h1>Thanks!</h1></body></html>")
                return
            email = form.get("email", "")
            if len(email) > 40 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                again("Please enter a valid email address.")
                return
            if not form.get("plan"):
                again("Please choose a plan.")
                return
            if form.get("password", "") != form.get("password2", ""):
                again("The passwords do not match.")
                return
            if "'" in form.get("bio", ""):
                self._send(
                    500, "<pre>You have an error in your SQL syntax near ''' at line 1</pre>"
                )
                return
            # Age, which plan, the postal code and the password's length are
            # taken as they come.
            state.nicknames[token] = form.get("nickname", "")
            self._send(302, "", location="/welcome")

        def _profile(self, form: dict[str, str]) -> None:
            who = self._cookie("pid")
            if form.get("t") not in state.tokens or not who:
                self._send(403, "<p>Sesi berakhir.</p>")
                return
            state.tokens.discard(form["t"])
            state.flashes[who] = "Tersimpan." if form.get("display_name") else "Nama wajib diisi."
            self._send(302, "", location="/profile")

        def _settings(self, pairs: list[tuple[str, str]]) -> None:
            form = dict(pairs)
            token = form.get("t", "")
            if not self._signed_in():
                self._send(403, "<p>Please sign in.</p>")
                return
            if token not in state.tokens or self._cookie("st") != token:
                self._send(403, "<p>Your session has expired.</p>")
                return
            state.tokens.discard(token)
            if not form.get("site_name"):
                self._settings_page("Site name is required.")
                return
            if form.get("new_password") or form.get("new_password2"):
                if form.get("new_password") != form.get("new_password2"):
                    self._settings_page("The passwords do not match.")
                    return
                state.settings["password"] = form["new_password"]
            if form.get("api_key"):
                state.settings["api_key"] = form["api_key"]
            # Everything else is kept as it came.
            state.settings.update(
                site_name=form["site_name"],
                contact=form.get("contact", ""),
                per_page=form.get("per_page", ""),
                banner=form.get("banner", ""),
                notes=form.get("notes", ""),
                maintenance="maintenance" in form,
                signups="signups" in form,
                theme=form.get("theme", ""),
                currency=form.get("currency", ""),
                tags=[v for k, v in pairs if k == "tags"],
            )
            state.saved.append(copy.deepcopy(state.settings))
            state.settings_flash = "Settings saved."
            self._send(303, "", location="/settings")

        def _quote(self, form: dict[str, str]) -> None:
            try:
                qty = int(form.get("qty", ""))
            except ValueError:
                answer: dict = {"success": False, "errors": {"qty": "bukan angka"}}
            else:
                if qty > 10:
                    answer = {"success": False, "errors": {"qty": "terlalu banyak"}}
                else:
                    answer = {"success": True, "total": qty * 5}
            self._send(200, json.dumps(answer), ctype="application/json")

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.port = server.server_address[1]
    state.url = f"http://127.0.0.1:{state.port}"
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
