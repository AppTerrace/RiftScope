"""A page's ``pattern`` is the target's text, and Python's ``re`` has no
timeout: what app/scanning/pattern_safety.py lets through must be quick to
match, whatever it is matched against — and the patterns real forms use must
be let through."""

import itertools
import random
import time

import pytest

from app.scanning import pattern_safety as ps

# What forms actually ask for.
COMMON = [
    r"[0-9]{5}",
    r"\d{3}-\d{4}",
    r"[A-Za-z ]+",
    r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    r"(\+62|0)[0-9]{9,12}",
    r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}",
    r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\w\s]).{8,64}",
    r"([01]?\d|2[0-3]):[0-5]\d",
    r"[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}",
    r"(\d{1,3}\.){3}\d{1,3}",
    r"[A-Za-z]+( [A-Za-z]+)*",
    r"\d+(\.\d+)*",
    r"[a-z0-9]+(-[a-z0-9]+)*",
    r"https?://.+",
    r"\+?\d{1,3}[-\s]?\(?\d{1,4}\)?[-\s]?\d{1,4}[-\s]?\d{1,9}",
    r"[A-Z]{3}[0-9]{2}",
    r".{6,}",
    r"^\d{16}$",
    r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}",
    r"\d{4}-\d{2}-\d{2}",
    r"[^@\s]+@[^@\s]+",
    r"#[0-9a-fA-F]{6}",
    r"\w+",
    r"[A-Za-z0-9_]{3,16}",
    r"\d{1,2}/\d{1,2}/\d{4}",
    r"([a-z]+,)*[a-z]+",
    r"\d+(,\s*\d+)*",
    r"-?\d+(\.\d{1,2})?",
]
# What takes longer than a scan has, on a value of a few dozen characters.
BACKTRACKING = [
    r"(a+)+b",
    r"(a*)*b",
    r"(a|aa)+b",
    r"(\w+\s?)+!",
    r"((a+)+)+b",
    r"(.*)*x",
    r"(a?){30}a{30}",
    r".*.*.*.*.*.*.*.*.*.*x",
    r"(a+){10}b",
    r"([a-z]+)*\d",
    r"(\d+|\d+\.)+x",
    r"(a{1,10}){1,10}b",
    r"((a{1,4}){1,4}){1,4}b",
    r"(.+)+x",
    r"(\1a)+",
    r"(a)\1+",
    r"a?" * 30 + "b",
    r"(x+x+)+y",
    r"([a-zA-Z]+)*$",
    r"(([a-z])+.)+[A-Z]([a-z])+",
    r"(a|a?)+b",
    r"(.|\s)+x",
]


@pytest.mark.parametrize("pattern", COMMON)
def test_the_patterns_forms_use_are_read(pattern: str) -> None:
    assert ps.compiled(pattern) is not None


@pytest.mark.parametrize("pattern", BACKTRACKING)
def test_a_pattern_that_backtracks_is_not_used(pattern: str) -> None:
    assert ps.compiled(pattern) is None
    assert ps.example(pattern) is None


def test_what_is_not_a_pattern_python_reads_is_not_used() -> None:
    assert ps.compiled("") is None
    assert ps.compiled("[a-") is None  # not a pattern at all
    assert ps.compiled(r"\p{L}+") is None  # another dialect's
    assert ps.compiled("a" * (ps.MAX_PATTERN_CHARS + 1)) is None


def _hostile(rng: random.Random):
    longest = ps.MAX_VALUE_CHARS
    for ch in "a1 .-,xA_@:/":
        yield ch * longest
        yield ch * (longest - 1) + "!"
        yield (ch + " ") * (longest // 2)
        yield (ch + ".") * (longest // 2 - 1) + "!!"
    for _ in range(20):
        yield "".join(rng.choice("aA1 .,-_@/:x!") for _ in range(longest))


def test_whatever_is_let_through_is_quick_on_the_worst_value() -> None:
    """Not only the patterns above: every pattern of a family built from the
    pieces that make backtracking — repeats in repeats, optional parts,
    alternatives, delimited runs — that the estimate accepts is timed."""
    pieces = [
        "a", "a+", "a*", "a?", r"\w+", r"\d{1,3}", ".*", "(a|b)", "(a+)", "(a?)",
        r"(\.a+)", "( a+)*", "(a+,)*", "(a{1,3}){2}", "(ab?)+", "[a-z]+",
    ]  # fmt: skip
    accepted = [p for p in COMMON if ps.compiled(p) is not None]
    refused = 0
    for combo in itertools.product(pieces, repeat=2):
        for wrap in ("{}", "({})+", "({})*", "({}){{2}}", "(({})+)?"):
            pattern = wrap.format("".join(combo)) + "!"
            if ps.compiled(pattern) is not None:
                accepted.append(pattern)
            else:
                refused += 1
    # The family is neither all let through nor all refused.
    assert len(accepted) > 200 and refused > 200
    rng = random.Random(7)  # noqa: S311 — a fixed seed for made-up values, not a secret
    values = list(_hostile(rng))
    slowest = 0.0
    for pattern in accepted:
        regex = ps.compiled(pattern)
        assert regex is not None
        for value in values:
            began = time.perf_counter()
            ps.matches(regex, value)
            slowest = max(slowest, time.perf_counter() - began)
    # Far below what a backtracking pattern takes (seconds, then centuries);
    # generous enough for a slow machine.
    assert slowest < 1.0, slowest


def test_only_a_short_ascii_value_is_matched() -> None:
    regex = ps.compiled(r"[a-z]+")
    assert regex is not None
    assert ps.matches(regex, "abc") and not ps.matches(regex, "ABC")
    assert not ps.matches(regex, "a" * (ps.MAX_VALUE_CHARS + 1))
    assert not ps.matches(regex, "é")


def test_an_example_is_made_from_the_pattern_and_is_one_it_takes() -> None:
    for pattern, length, expected in (
        (r"[A-Z]{3}[0-9]{2}", 0, "AAA11"),
        (r"(\+62|0)[0-9]{9,12}", 0, "+62111111111"),
        (r"\d{3}-\d{4}", 0, "111-1111"),
        (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", 0, "a@a.aa"),
        (r"https?://.+", 0, "http://a"),
        (r"[0-9]+", 6, "111111"),  # as long as the page's minlength asks
        (r"[^a-z]{4}", 0, "1111"),
    ):
        made = ps.example(pattern, length)
        assert made == expected
        regex = ps.compiled(pattern)
        assert regex is not None and ps.matches(regex, made)
    # A lookahead's conditions are not worked out: no example, and none claimed.
    assert ps.example(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}") is None
    # No example longer than the pattern allows, or than is ever matched.
    assert ps.example(r"[0-9]{2}", 6) is None
    assert ps.example(r"[0-9]+", ps.MAX_VALUE_CHARS + 1) is None
