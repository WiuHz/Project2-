"""Command-line interface: python -m scanner adaptive|baseline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .adaptive import adaptive_scan
from .baseline import baseline_scan


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _non_negative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be greater than or equal to 0")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def _non_negative_float(value: str) -> float:
    number = float(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be greater than or equal to 0")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan only systems you own or are authorized to test."
    )
    subparsers = parser.add_subparsers(dest="mode", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--url", required=True, help="Starting URL, e.g. http://127.0.0.1:8000/")
    common.add_argument("--max-requests", type=_positive_int, default=300)
    common.add_argument("--timeout", type=_positive_float, default=10.0)
    common.add_argument("--delay", type=_non_negative_float, default=0.0)
    common.add_argument("--output", type=Path, help="Optional JSON result file")

    adaptive = subparsers.add_parser(
        "adaptive",
        parents=[common],
        help="Discover new URLs from each response",
    )
    adaptive.add_argument("--max-depth", type=_non_negative_int, default=6)

    baseline = subparsers.add_parser(
        "baseline",
        parents=[common],
        help="Scan a fixed wordlist without discovering links",
    )
    baseline.add_argument("--wordlist", required=True, help="Path to the wordlist file")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.mode == "adaptive":
            result = adaptive_scan(
                args.url,
                max_requests=args.max_requests,
                max_depth=args.max_depth,
                timeout=args.timeout,
                delay=args.delay,
            )
        else:
            result = baseline_scan(
                args.url,
                args.wordlist,
                max_requests=args.max_requests,
                timeout=args.timeout,
                delay=args.delay,
            )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    output = json.dumps(result.to_dict(), ensure_ascii=False, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(f"{output}\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
