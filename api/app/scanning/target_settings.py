"""Per-target scan settings — what one target needs every scan of it to respect.

Engine settings (:mod:`app.scanning.settings`) say how *every* scan behaves;
these say how scans of *this* target behave, because targets differ: one has an
admin area that must not be touched, one falls over above two requests a second,
one sits behind a WAF that needs a marker header, one serves a certificate from
an internal CA.

  ``excluded_paths``              path prefixes the scanner never requests. The
                                  transport refuses them and logs the refusal.
  ``max_rate_per_second``         a ceiling on any plan's request rate.
  ``extra_headers``               non-secret headers sent on every request.
                                  Credentials belong in the target's login
                                  settings, which are encrypted; they always win
                                  over a header set here.
  ``action_words``                words that mark a link of this target as
                                  doing something when it is merely asked for
                                  (``/keranjang/tambah``, ``?verwijder=1``),
                                  beside the built-in list (scanning/
                                  actions.py). Such a link is not requested by
                                  a scan that may not change anything.
  ``accept_invalid_certificate``  let the scanner's requests to this target skip
                                  certificate verification, so a target with a
                                  self-signed or internal-CA certificate can be
                                  scanned at all. The TLS check still verifies
                                  the certificate and reports what is wrong.
  ``reset_url`` … ``reset_json``  the one password-reset test (scanning/
                                  signin_tests.py): the path of the reset form,
                                  the field the account goes in, and an account
                                  of the target whose mailbox the tester owns.
                                  Unset, no scan sends a reset form: a reset
                                  sends mail. Set, the form is sent twice by a
                                  scan that holds both keys and has the class
                                  *brute force* — once for a name that does not
                                  exist, once for that account.
  ``idle_session_minutes``        the idle-session test (scanning/
                                  session_lifetime.py): after how many minutes
                                  without a request a session of this target
                                  should have ended (60 at most). Unset, no
                                  session is left idle. Set, a scan with the
                                  session check signs one account in once more
                                  when it begins, sends nothing with that
                                  session, and asks it the logged-in check when
                                  it has done everything else — if that many
                                  minutes have passed by then. A run never
                                  waits for it.
  ``ai_application``              a person's word that this target is an
                                  application built on a language model (a
                                  chat, an assistant, an agent). Unset, a
                                  function marked as taking a prompt is asked
                                  the prompt canary and no more. Set, a scan
                                  that holds both keys also asks such a
                                  function the probes for an AI application
                                  (scanning/ai_probes.py): two of them store a
                                  text through an approved function of the
                                  target, and each request is a call of the
                                  feature. A plan says what it will send, or
                                  why it sends none. Nothing is guessed from
                                  the target: an application is an AI
                                  application because a person said so.

Stored on ``Target.scan_settings`` as JSON holding only the values that differ
from the defaults. The rate cap is applied when a scan is planned (and shown to
the reviewer); the rest is enforced by the scoped transport on every request,
whoever sends it — a scan, a retest or a test login.
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from app.scanning.auth import validate_header_name
from app.scanning.settings import MAX_RATE

if TYPE_CHECKING:
    from app.models import Target

MAX_EXCLUDED_PATHS = 50
MAX_ACTION_WORDS = 50
MAX_ACTION_WORD_LENGTH = 40
MAX_PATH_LENGTH = 512
MAX_EXTRA_HEADERS = 20
MAX_HEADER_VALUE = 1000
MAX_RESET_FIELD = 64
MAX_RESET_ACCOUNT = 254
# The longest a session is left alone by the idle-session test, in minutes.
MAX_IDLE_MINUTES = 60

# Headers that must not be set here: these two carry credentials (which are
# stored encrypted, under the target's login settings, never in this plain JSON),
# and the User-Agent is one engine-wide setting so traffic stays recognisable.
_RESERVED_HEADERS = {
    "authorization": "credentials belong in the target's login settings, where they are encrypted",
    "cookie": "credentials belong in the target's login settings, where they are encrypted",
    "user-agent": "the User-Agent is set for all scans in Scan configuration",
}


class TargetScanSettings(BaseModel):
    """One target's scan settings. Field defaults mean "nothing special"."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    excluded_paths: tuple[str, ...] = Field(default=(), max_length=MAX_EXCLUDED_PATHS)
    max_rate_per_second: float | None = Field(default=None, ge=0.1, le=MAX_RATE)
    extra_headers: dict[str, str] = Field(default_factory=dict, max_length=MAX_EXTRA_HEADERS)
    action_words: tuple[str, ...] = Field(default=(), max_length=MAX_ACTION_WORDS)
    accept_invalid_certificate: bool = False
    # The reset test: all three, or none.
    reset_url: str = Field(default="", max_length=MAX_PATH_LENGTH)
    reset_field: str = Field(default="", max_length=MAX_RESET_FIELD)
    reset_account: str = Field(default="", max_length=MAX_RESET_ACCOUNT)
    reset_json: bool = False
    # The idle-session test: minutes after which a session nobody uses should
    # have ended (0 = the test is off).
    idle_session_minutes: int = Field(default=0, ge=0, le=MAX_IDLE_MINUTES)
    # A person's word that the target is an AI application: what turns on the
    # probes for one (scanning/ai_probes.py) at its functions marked as taking
    # a prompt, in a scan that holds both keys.
    ai_application: bool = False

    @field_validator("reset_url", "reset_field", "reset_account", mode="before")
    @classmethod
    def _trimmed(cls, v: Any) -> Any:
        return v.strip() if isinstance(v, str) else v

    @field_validator("reset_url")
    @classmethod
    def _reset_path(cls, v: str) -> str:
        if not v:
            return v
        if not v.startswith("/") or v.startswith("//"):
            raise ValueError("the reset form is a path of the target (e.g. /forgot-password)")
        if any(c in v for c in " #\\") or any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("a path cannot contain spaces, '#', backslashes or control characters")
        return v

    @field_validator("reset_field", "reset_account")
    @classmethod
    def _one_line(cls, v: str) -> str:
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("one line, without control characters")
        return v

    @model_validator(mode="after")
    def _reset_whole(self) -> TargetScanSettings:
        given = [bool(self.reset_url), bool(self.reset_field), bool(self.reset_account)]
        if any(given) and not all(given):
            raise ValueError(
                "the reset test needs all three: the form's path, the field the account "
                "goes in, and the account"
            )
        if self.reset_json and not any(given):
            raise ValueError("reset_json says how the reset form is sent: name the form first")
        return self

    @property
    def has_reset_test(self) -> bool:
        return bool(self.reset_url and self.reset_field and self.reset_account)

    @field_validator("excluded_paths", mode="before")
    @classmethod
    def _paths(cls, v: Any) -> Any:
        if not isinstance(v, list | tuple):
            return v
        out: list[str] = []
        for raw in v:
            if not isinstance(raw, str):
                raise ValueError("Excluded paths must be text")
            path = raw.strip()
            if not path:
                continue
            if not path.startswith("/") or path.startswith("//"):
                raise ValueError(f"{path!r}: a path prefix starts with a single '/' (e.g. /admin/)")
            if path == "/":
                raise ValueError("'/' would exclude the whole site; list the paths to leave alone")
            if len(path) > MAX_PATH_LENGTH:
                raise ValueError(f"A path prefix is at most {MAX_PATH_LENGTH} characters")
            if any(c in path for c in " ?#\\") or any(ord(c) < 32 or ord(c) == 127 for c in path):
                raise ValueError(
                    f"{path!r}: a path prefix cannot contain spaces, '?', '#', backslashes "
                    "or control characters"
                )
            if path not in out:
                out.append(path)
        return tuple(out)

    @field_validator("action_words", mode="before")
    @classmethod
    def _action_words(cls, v: Any) -> Any:
        """Lower-cased, each once. A word is letters and digits: it is matched
        against the words of a path segment or a parameter name, which are
        what is left when everything else is taken as a separator."""
        if not isinstance(v, list | tuple):
            return v
        out: list[str] = []
        for raw in v:
            if not isinstance(raw, str):
                raise ValueError("A word is text")
            word = raw.strip().lower()
            if not word:
                continue
            if not (2 <= len(word) <= MAX_ACTION_WORD_LENGTH) or not (
                word.isascii() and word.isalnum()
            ):
                raise ValueError(
                    f"{raw.strip()!r}: a word is 2 to {MAX_ACTION_WORD_LENGTH} letters or "
                    "digits (a-z, 0-9), with nothing between them"
                )
            if word not in out:
                out.append(word)
        return tuple(out)

    @field_validator("extra_headers")
    @classmethod
    def _headers(cls, v: dict[str, str]) -> dict[str, str]:
        seen: set[str] = set()
        out: dict[str, str] = {}
        for raw_name, raw_value in v.items():
            name = validate_header_name(raw_name.strip())
            low = name.lower()
            if low in _RESERVED_HEADERS:
                raise ValueError(f"'{name}' cannot be set here: {_RESERVED_HEADERS[low]}")
            if low in seen:
                raise ValueError(f"'{name}' is listed twice")
            seen.add(low)
            value = raw_value.strip()
            if not value or len(value) > MAX_HEADER_VALUE:
                raise ValueError(f"'{name}' needs a value of 1 to {MAX_HEADER_VALUE} characters")
            if any(not (32 <= ord(c) < 127) for c in value):
                raise ValueError(
                    f"'{name}': a header value is printable ASCII, with no line breaks"
                )
            out[name] = value
        return out

    def cap_rate(self, rate: float) -> float:
        """``rate`` lowered to this target's ceiling, when it has one."""
        if self.max_rate_per_second is None:
            return rate
        return min(rate, self.max_rate_per_second)

    def cap_engine_rate(self, rate: int) -> int:
        """The same ceiling for an external engine, which takes whole requests
        per second (at least one)."""
        if self.max_rate_per_second is None:
            return rate
        return max(1, min(rate, math.floor(self.max_rate_per_second)))

    def client_options(self) -> dict[str, Any]:
        """Keyword arguments for :class:`~app.scanning.transport.ScopedHttpClient`."""
        return {
            "excluded_paths": self.excluded_paths,
            "extra_headers": dict(self.extra_headers),
            "verify_tls": not self.accept_invalid_certificate,
            "action_words": self.action_words,
        }


DEFAULTS = TargetScanSettings()


def validation_message(e: ValidationError) -> str:
    """Field errors as one readable line (for a 422 response)."""
    parts = []
    for err in e.errors():
        loc = ".".join(str(p) for p in err.get("loc", ()))
        msg = str(err.get("msg", "invalid")).removeprefix("Value error, ")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts)[:1000]


def changed_values(settings: TargetScanSettings) -> dict:
    """Only the fields that differ from the defaults (what is stored)."""
    current = settings.model_dump(mode="json")
    base = DEFAULTS.model_dump(mode="json")
    return {k: v for k, v in current.items() if v != base[k]}


def parse(stored: dict | None) -> TargetScanSettings:
    """Stored JSON -> settings. A stored value that no longer validates (a bound
    that was tightened) is dropped rather than breaking every scan of the target."""
    if not stored:
        return DEFAULTS
    try:
        return TargetScanSettings(**stored)
    except ValidationError as e:
        bad = {str(err["loc"][0]) for err in e.errors() if err.get("loc")}
        if any(not err.get("loc") for err in e.errors()):
            # A rule of the settings as a whole: the reset test is the one
            # there is, and half of one is none.
            bad |= {"reset_url", "reset_field", "reset_account", "reset_json"}
        return TargetScanSettings(**{k: v for k, v in stored.items() if k not in bad})


def own(target: Target) -> TargetScanSettings:
    """The settings stored on the target itself: what its settings page
    shows and saves."""
    return parse(getattr(target, "scan_settings", None))


def record_rate_ceiling(target: Target) -> int | None:
    """The most requests a second the project's authorization on record
    allows, where the version in force names one."""
    project = getattr(target, "project", None)
    record = getattr(project, "authorization", None) if project is not None else None
    ceiling = getattr(record, "rate_ceiling", None)
    return int(ceiling) if ceiling else None


def load(target: Target) -> TargetScanSettings:
    """The settings everything that sends to the target goes by: its own,
    with the rate ceiling lowered to the one the project's authorization on
    record names. A target's own ceiling can be lower than the record's and
    never higher: the record is what the client agreed to."""
    settings = own(target)
    ceiling = record_rate_ceiling(target)
    if ceiling is None:
        return settings
    held = settings.max_rate_per_second
    if held is not None and held <= ceiling:
        return settings
    return settings.model_copy(update={"max_rate_per_second": float(min(ceiling, MAX_RATE))})


def rate_cap_source(target: Target) -> str:
    """What holds the target's rate down, in the words a plan uses."""
    ceiling = record_rate_ceiling(target)
    held = own(target).max_rate_per_second
    if ceiling is not None and (held is None or held > ceiling):
        version = getattr(target.project.authorization, "version", None)
        return "the project's authorization on record" + (
            f" (version {version})" if version else ""
        )
    return "this target's scan settings"
