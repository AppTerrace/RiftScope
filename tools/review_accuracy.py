"""Compare two saved sets of binary labels offline and print aggregate JSON.

    python tools/review_accuracy.py expected.json observed.json
    python tools/review_accuracy.py --self-check

Each UTF-8 file contains a nonempty JSON array. Pair rows by an opaque,
case-sensitive string ID. Each ID must occur exactly once on each side.

    [{"case_id":"A","expected":"yes"}, {"case_id":"B","expected":"no"}]
    [{"case_id":"B","observed":"inconclusive"}, {"case_id":"A","observed":"yes"}]

"yes" is positive. Only coverage and abstention use all cases. Other rates
describe the decided cases and have a null value for a zero denominator.
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import TypedDict


class Report(TypedDict):
    counts: dict[str, int]
    rates: dict[str, dict[str, float | None]]


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate JSON key")
    return row


def _read(path: Path, side: str) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_keys)
    except OSError as exc:
        raise ValueError(f"cannot read {side} file") from exc
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid {side} JSON or duplicate key") from exc


def _index(rows: object, side: str) -> dict[str, str]:
    labels = ("yes", "no") if side == "expected" else ("yes", "no", "inconclusive")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{side} must be a nonempty array")
    index: dict[str, str] = {}
    for number, row in enumerate(rows, 1):
        where = f"{side} row {number}"
        if not isinstance(row, dict) or row.keys() != {"case_id", side}:
            raise ValueError(f"{where} must contain only case_id and {side}")
        case_id = row["case_id"]
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"{where} requires a nonblank string case_id")
        if case_id in index:
            raise ValueError(f"{where} has a duplicate case_id")
        if row[side] not in labels:
            raise ValueError(f"{where} requires one of {', '.join(labels)}")
        index[case_id] = row[side]
    return index


def _rate(numerator: int, denominator: int) -> dict[str, float | None]:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def evaluate(expected: object, observed: object) -> Report:
    truth = _index(expected, "expected")
    outputs = _index(observed, "observed")
    if truth.keys() != outputs.keys():
        missing = len(truth.keys() - outputs.keys())
        extra = len(outputs.keys() - truth.keys())
        raise ValueError(f"observed case IDs do not match ({missing} missing, {extra} extra)")

    pairs = Counter((label, outputs[key]) for key, label in truth.items())
    tp, fn = pairs["yes", "yes"], pairs["yes", "no"]
    fp, tn = pairs["no", "yes"], pairs["no", "no"]
    decided = tp + fn + fp + tn
    total = len(truth)
    return {
        "counts": {
            "total": total,
            "decided": decided,
            "inconclusive": total - decided,
            "inconclusive_expected_yes": pairs["yes", "inconclusive"],
            "inconclusive_expected_no": pairs["no", "inconclusive"],
            "true_positive": tp,
            "false_negative": fn,
            "false_positive": fp,
            "true_negative": tn,
        },
        "rates": {
            "coverage": _rate(decided, total),
            "abstention": _rate(total - decided, total),
            "accuracy": _rate(tp + tn, decided),
            "precision": _rate(tp, tp + fp),
            "recall": _rate(tp, tp + fn),
            "false_positive_rate": _rate(fp, fp + tn),
            "false_negative_rate": _rate(fn, tp + fn),
        },
    }


def _self_check() -> Report:
    # Different class sizes and error counts make swapped denominators visible.
    expected = [
        {"case_id": key, "expected": "yes" if key in "ABCDEF" else "no"} for key in "ABCDEFGHIJKLM"
    ]
    groups = {"yes": "ABCGH", "no": "DIJKL", "inconclusive": "EFM"}
    observed = [
        {"case_id": key, "observed": label} for label, members in groups.items() for key in members
    ]
    result = evaluate(expected, observed)
    ratios = {
        "coverage": (10, 13),
        "abstention": (3, 13),
        "accuracy": (7, 10),
        "precision": (3, 5),
        "recall": (3, 4),
        "false_positive_rate": (2, 6),
        "false_negative_rate": (1, 4),
    }
    if result["rates"] != {
        name: {"numerator": n, "denominator": d, "value": n / d} for name, (n, d) in ratios.items()
    }:
        sys.exit("review accuracy self-check failed")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("expected", type=Path, nargs="?")
    parser.add_argument("observed", type=Path, nargs="?")
    parser.add_argument("--self-check", action="store_true", help="use 13 synthetic labels")
    args = parser.parse_args()
    if args.self_check:
        if args.expected or args.observed:
            parser.error("--self-check takes no files")
        result = _self_check()
    else:
        if not args.expected or not args.observed:
            parser.error("provide both expected and observed files")
        try:
            result = evaluate(_read(args.expected, "expected"), _read(args.observed, "observed"))
        except ValueError as exc:
            parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
