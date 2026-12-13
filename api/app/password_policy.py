"""Whether a password someone chooses is one that is easily guessed.

Length is checked where the request is read (``MIN_PASSWORD_LENGTH``). This
module refuses a password that is long enough and still weak:

- it is on the list that ships with the product (app/common_passwords.txt),
  or built from nothing but that list's words, digits and punctuation;
- it is a pattern: one character or a short block repeated, or a run along
  the alphabet, the digits or the keyboard;
- it is built from words anyone who knows the person could guess: the
  product's name, the installation's host name, the account's address and
  name, and the words the operator names in ``RS_PASSWORD_CONTEXT_WORDS``;
- it is on a list the operator installed (``RS_PASSWORD_LIST_DIR``): a list
  of common passwords, one a line, or a list of breached passwords as SHA-1
  hashes in order.

Nothing here reaches the network: an installation with no way out checks
the same passwords as any other. There is no rule about which kinds of
character a password must hold. A password is compared without regard to
case when it is looked up; when someone signs in it is compared exactly.
"""

from __future__ import annotations

import hashlib
import os
import re
import unicodedata
from array import array
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from app.config import get_settings

COMMON = "That password is on a list of common passwords. Choose another."
PATTERN = "That password is a simple pattern, repeated or in a row. Choose another."
CONTEXT = (
    "That password is built from words that are easy to guess here: a name, "
    "the address or the product. Choose another."
)
BREACHED = "That password is on a list of passwords known from breaches. Choose another."

_BUILT_IN = Path(__file__).with_name("common_passwords.txt")
# A word of the list or of the context counts as a building block from this
# length; a shorter one is too often part of an honest phrase.
_MIN_WORD = 4
# What is left of a password once a context word is taken out of it must be
# at least this long to count for anything.
_MIN_REST = 6
_MAX_PIECES = 4
_MAX_LIST_LINE = 1024
_SEPARATORS = " -_.,"
_UNFOLD = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"}
)
_HASH_LINE = re.compile(rb"^[0-9A-Fa-f]{40}(:\d+)?\r?$")

# Neighbours in the rows people run a finger along, each way.
_RUNS = (
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890",
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "qwertzuiop",
    "azertyuiop",
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
    "8ik",
    "9ol",
)
_NEIGHBOURS = frozenset(
    pair for run in _RUNS for a, b in zip(run, run[1:], strict=False) for pair in ((a, b), (b, a))
)


def _normal(password: str) -> str:
    return unicodedata.normalize("NFKC", password).casefold().strip()


def _letters(text: str) -> str:
    return "".join(c for c in text if c.isalpha())


def _cores(normal: str) -> set[str]:
    """The password with its padding taken off: its letters alone, and its
    letters once the digits and signs that stand in for letters inside it
    are read as those letters (p4ssw0rd!! is password)."""
    inner = normal.strip("0123456789" + "".join(c for c in normal if not c.isalnum()))
    return {_letters(normal), _letters(inner.translate(_UNFOLD))} - {""}


@lru_cache(maxsize=1)
def _built_in() -> tuple[frozenset[str], frozenset[str]]:
    """The shipped list: every entry, and those that are words."""
    entries = {
        _normal(line)
        for line in _BUILT_IN.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    words = frozenset(e for e in entries if e.isalpha() and len(e) >= _MIN_WORD)
    return frozenset(entries), words


def _made_of(core: str, words: frozenset[str] | set[str], pieces: int = _MAX_PIECES) -> bool:
    """Whether the text is a few of these words in a row and nothing else."""
    if not core:
        return True
    if pieces == 0:
        return False
    return any(
        core.startswith(word) and _made_of(core[len(word) :], words, pieces - 1)
        for word in words
        if core[0] == word[0]
    )


def _is_pattern(normal: str) -> bool:
    text = "".join(c for c in normal if c not in _SEPARATORS)
    if len(text) < 4:
        return True
    # One character, or a block of up to a third of it, over and over.
    for period in range(1, len(text) // 3 + 1):
        if all(text[i] == text[i % period] for i in range(len(text))):
            return True
    # A run: all but a few steps go to a neighbour or stay on the key.
    breaks = sum(
        1 for a, b in zip(text, text[1:], strict=False) if a != b and (a, b) not in _NEIGHBOURS
    )
    return breaks <= len(text) // 5


def context_words(email: str = "", name: str = "", extra: Iterable[str] = ()) -> frozenset[str]:
    """The words an attacker would try first for this account here: the
    product, the installation's host name, what the operator listed, and
    the account's own address and name."""
    settings = get_settings()
    found: set[str] = {"riftscope", "appterrace"}
    host = urlsplit(settings.public_url).hostname or ""
    sources = [*settings.password_context_words.split(","), *host.split("."), *extra]
    local, _, domain = _normal(email).partition("@")
    sources += [local, *re.split(r"[^a-z0-9]+", local), *domain.split(".")[:-1]]
    sources += [name, *name.split()]
    for source in sources:
        word = _letters(_normal(source))
        if len(word) >= _MIN_WORD:
            found.add(word)
    return frozenset(found)


# ---------------------------------------------------------------- installed lists


@dataclass(frozen=True)
class _List:
    path: str
    hashed: bool
    # A list of passwords: the first eight bytes of each one's SHA-256, in
    # order (a million passwords in eight megabytes). Empty for a hash list,
    # which is searched where it lies.
    digests: array[int]


def _digest(normal: str) -> int:
    return int.from_bytes(hashlib.sha256(normal.encode("utf-8")).digest()[:8], "big")


def _read_list(path: str) -> _List:
    with open(path, "rb") as f:
        first = f.readline()
        while first and not first.strip():
            first = f.readline()
        if _HASH_LINE.match(first.strip()):
            return _List(path, True, array("Q"))
        f.seek(0)
        digests = sorted(
            {
                _digest(_normal(line.decode("utf-8")))
                for line in f
                if line.strip() and len(line) <= _MAX_LIST_LINE
            }
        )
    return _List(path, False, array("Q", digests))


@lru_cache(maxsize=4)
def _lists(directory: str, stamp: tuple[tuple[str, int, int], ...]) -> tuple[_List, ...]:
    return tuple(_read_list(os.path.join(directory, name)) for name, _size, _mtime in stamp)


def _installed() -> tuple[_List, ...]:
    directory = get_settings().password_list_dir.strip()
    if not directory or not os.path.isdir(directory):
        return ()
    stamp = []
    for name in sorted(os.listdir(directory)):
        full = os.path.join(directory, name)
        if name.startswith(".") or not os.path.isfile(full):
            continue
        info = os.stat(full)
        stamp.append((name, info.st_size, int(info.st_mtime)))
    return _lists(directory, tuple(stamp))


def _in_hash_file(path: str, password: str) -> bool:
    """Whether the password's SHA-1 is a line of a file of hashes in order
    (the format breach collections are published in: forty hexadecimal
    digits, then optionally a colon and a count). The file is searched
    where it lies, by halving, and never read whole."""
    want = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    target = want.encode("ascii")
    with open(path, "rb") as f:
        low, high = 0, os.fstat(f.fileno()).st_size
        while low < high:
            middle = (low + high) // 2
            # To the start of the line that begins at or after the middle.
            f.seek(max(middle - 1, 0))
            if middle:
                f.readline()
            start = f.tell()
            line = f.readline()
            if not line or start >= high:
                high = middle
                continue
            key = line[:40].upper()
            if key == target:
                return True
            if key < target:
                low = f.tell()
            else:
                high = start
    return False


def lists_problem() -> str | None:
    """Why the installed lists cannot be used (None = they can, or there are
    none). Asked when the API starts: a list that cannot be read would be a
    check left out silently."""
    directory = get_settings().password_list_dir.strip()
    if not directory or not os.path.isdir(directory):
        # No directory is no list: the default path is there only once the
        # operator has put a file in it.
        return None
    try:
        for found in _installed():
            if found.hashed:
                _in_hash_file(found.path, "")
    except (OSError, UnicodeDecodeError) as e:
        return (
            f"RS_PASSWORD_LIST_DIR ({directory}) holds a file that cannot be read as a list "
            f"of passwords: {e}. A list is text, one password a line, in UTF-8; or SHA-1 "
            "hashes in order, one a line"
        )
    return None


def installed_lists() -> list[dict[str, object]]:
    """What is installed, for the system check: each file's name, its kind
    and, for a list of passwords, how many it holds."""
    return [
        {
            "file": os.path.basename(found.path),
            "kind": "hashes" if found.hashed else "passwords",
            "entries": None if found.hashed else len(found.digests),
        }
        for found in _installed()
    ]


# ---------------------------------------------------------------- the check


def problem(password: str, *, email: str = "", name: str = "") -> str | None:
    """Why this password may not be chosen, in words for the person choosing
    it; None when it may."""
    normal = _normal(password)
    joined = "".join(c for c in normal if c not in _SEPARATORS)
    entries, words = _built_in()
    if normal in entries or joined in entries:
        return COMMON
    if _is_pattern(normal):
        return PATTERN
    cores = _cores(normal)
    if any(_made_of(core, words) for core in cores):
        return COMMON
    context = context_words(email, name)
    both = words | context
    for core in cores:
        if _made_of(core, both):
            return CONTEXT
        if any(word in core and len(core) - len(word) < _MIN_REST for word in context):
            return CONTEXT
    for found in _installed():
        if found.hashed:
            if _in_hash_file(found.path, password):
                return BREACHED
        else:
            digest = _digest(normal)
            at = bisect_left(found.digests, digest)
            if at < len(found.digests) and found.digests[at] == digest:
                return COMMON
    return None
