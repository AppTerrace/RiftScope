"""What a model call costs, in money.

A month's cap in tokens meant something while one model answered everything.
With a model for each kind of work it does not: a token of the smallest
hosted model costs a fortieth of a token of the default one. So what the
layer spent is said in money, from a price for each model.

A price is four numbers, US dollars a million tokens: what goes in, what
comes out, what is read from the provider's cache and what is written to it.
The ones below are the hosted models' list prices as they stood when this was
written. They are a starting point, not a bill: an administrator can set
their own for any model (Admin → AI settings; ``RS_AI_PRICES``), and a model
that is not listed costs nothing here until somebody says what it costs — the
screen says "no price" beside it, so a zero is never mistaken for free.

A self-hosted model's tokens are the installation's own hardware: priced at
zero unless an administrator sets a price to account for it.

Nothing here calls a model. It turns stored usage into a sum.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# What a stored usage block may hold (app/ai/providers): tokens in that were
# not read from a cache, tokens out, and the two cache counts.
IN, OUT = "input_tokens", "output_tokens"
CACHE_READ, CACHE_WRITE = "cache_read_input_tokens", "cache_creation_input_tokens"
TOKEN_KEYS = (IN, OUT, CACHE_READ, CACHE_WRITE)

MAX_PRICE = 10_000.0  # dollars a million tokens: nothing costs more


@dataclass(frozen=True)
class Price:
    """US dollars a million tokens."""

    input: float
    output: float
    cache_read: float = 0.0
    cache_write: float = 0.0
    known: bool = True

    def document(self) -> dict[str, float]:
        return {
            "input": self.input,
            "output": self.output,
            "cache_read": self.cache_read,
            "cache_write": self.cache_write,
        }


NO_PRICE = Price(0.0, 0.0, 0.0, 0.0, known=False)

# List prices, US dollars a million tokens: in, out, a cache read, a cache
# write (the five-minute kind, 1.25 times the input price).
BUILT_IN: dict[str, Price] = {
    "claude-fable-5-2": Price(8.0, 40.0, 0.20, 10.0),
    "claude-mythos-5-2": Price(8.0, 40.0, 0.20, 10.0),
    "claude-opus-5-5": Price(4.0, 20.0, 0.20, 5.0),
    "claude-opus-5": Price(5.0, 25.0, 0.50, 6.25),
    "claude-opus-4-8": Price(5.0, 25.0, 0.50, 6.25),
    "claude-sonnet-5-5": Price(2.0, 10.0, 0.10, 2.5),
    "claude-sonnet-5": Price(2.0, 10.0, 0.20, 2.5),
    "claude-haiku-5-5": Price(0.10, 0.50, 0.01, 0.125),
}


class BadPrice(ValueError):
    """A price that is not four numbers a model could cost."""


def _number(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise BadPrice(f"A price's {what} is a number of dollars a million tokens")
    if not 0 <= float(value) <= MAX_PRICE:
        raise BadPrice(f"A price's {what} is between 0 and {MAX_PRICE:,.0f} dollars")
    return round(float(value), 6)


def clean(raw: object) -> dict[str, dict[str, float]]:
    """An administrator's prices, checked: ``{model: {input, output,
    cache_read, cache_write}}``. A cache price left out follows the input
    price (a tenth to read, one and a quarter to write). Raises BadPrice."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise BadPrice("Prices are given for each model by its name")
    out: dict[str, dict[str, float]] = {}
    for model, value in raw.items():
        name = str(model).strip()
        if not name or len(name) > 120:
            raise BadPrice("A price is for a model, named in at most 120 characters")
        if not isinstance(value, dict):
            raise BadPrice(f"The price of {name} is its input and output price")
        given_in = _number(value.get("input"), "input")
        given_out = _number(value.get("output"), "output")
        read = value.get("cache_read")
        write = value.get("cache_write")
        out[name] = {
            "input": given_in,
            "output": given_out,
            "cache_read": _number(read, "cache read")
            if read is not None
            else round(given_in / 10, 6),
            "cache_write": _number(write, "cache write")
            if write is not None
            else round(given_in * 1.25, 6),
        }
    if len(out) > 60:
        raise BadPrice("Prices for sixty models at most")
    return out


def _own(settings: Any) -> dict[str, Any]:
    own = getattr(settings, "ai_prices", None)
    return own if isinstance(own, dict) else {}


def price_of(settings: Any, model: str) -> Price:
    """The price in force for ``model``: an administrator's, else the built-in
    list's, else none."""
    own = _own(settings).get(model)
    if isinstance(own, dict):
        try:
            cleaned = clean({model: own})[model]
        except BadPrice:
            cleaned = None
        if cleaned is not None:
            return Price(
                cleaned["input"], cleaned["output"], cleaned["cache_read"], cleaned["cache_write"]
            )
    return BUILT_IN.get(model, NO_PRICE)


def tokens(usage: object) -> int:
    """Every token a usage block counts: in, out, and both cache counts."""
    if not isinstance(usage, dict):
        return 0
    return sum(_count(usage.get(key)) for key in TOKEN_KEYS)


def cost(settings: Any, model: str, usage: object) -> float:
    """What a usage block cost on ``model``, in US dollars."""
    if not isinstance(usage, dict) or not model:
        return 0.0
    price = price_of(settings, model)
    return (
        _count(usage.get(IN)) * price.input
        + _count(usage.get(OUT)) * price.output
        + _count(usage.get(CACHE_READ)) * price.cache_read
        + _count(usage.get(CACHE_WRITE)) * price.cache_write
    ) / 1_000_000


def table(settings: Any, models: list[str]) -> list[dict[str, Any]]:
    """The prices the screen shows: every built-in model, every one an
    administrator priced, and every model in use, each with where its price
    comes from."""
    own = _own(settings)
    names: list[str] = []
    for name in [*models, *own, *BUILT_IN]:
        if name and name not in names:
            names.append(name)
    rows = []
    for name in names:
        price = price_of(settings, name)
        rows.append(
            {
                "model": name,
                **price.document(),
                "source": "saved" if name in own else ("built-in" if price.known else "none"),
                "in_use": name in models,
            }
        )
    return rows


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0
