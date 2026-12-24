"""Command-line interface."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from .core import Config, InputError, build_report, render_text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline, pseudonymized security log triage")
    parser.add_argument("input", help="Path to a JSON Lines log file")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--failure-threshold", type=int, default=5)
    parser.add_argument("--spray-threshold", type=int, default=4)
    parser.add_argument("--denial-threshold", type=int, default=3)
    args = parser.parse_args(argv)
    try:
        config = Config(args.window_minutes, args.failure_threshold, args.spray_threshold, args.denial_threshold)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        with Path(args.input).open("rb") as stream:
            report = build_report(stream, config)
    except (OSError, InputError) as exc:
        # Never echo potentially sensitive input paths or log payloads.
        msg = str(exc) if isinstance(exc, InputError) else "unable_to_read_input"
        print(f"LogSentinel: {msg}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.format == "json" else render_text(report), end="\n" if args.format == "json" else "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
