"""Replay a prepared demo log into a live file for Cyber Vis log watcher."""

from __future__ import annotations

import argparse
import time
from pathlib import Path


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Append demo log lines into a live file with a delay.")
    parser.add_argument("--source", required=True, help="Path to the prepared source log file.")
    parser.add_argument("--target", required=True, help="Path to the live log file that watcher tails.")
    parser.add_argument("--delay-ms", type=int, default=900, help="Delay between appended lines in milliseconds.")
    parser.add_argument("--encoding", default="utf-8", help="Encoding for both source and target files.")
    parser.add_argument("--reset-target", action="store_true", help="Truncate the target file before replay.")
    return parser


def replay_log(source: Path, target: Path, delay_ms: int, encoding: str, reset_target: bool) -> int:
    if not source.exists():
        raise FileNotFoundError(f"Source log not found: {source}")

    target.parent.mkdir(parents=True, exist_ok=True)
    if reset_target:
        target.write_text("", encoding=encoding)
    else:
        target.touch()

    appended = 0
    with source.open("r", encoding=encoding, errors="replace") as source_handle:
        with target.open("a", encoding=encoding, errors="replace") as target_handle:
            for raw_line in source_handle:
                line = raw_line.rstrip("\r\n")
                if not line.strip():
                    continue
                target_handle.write(f"{line}\n")
                target_handle.flush()
                appended += 1
                print(f"[APPENDED] {line}")
                time.sleep(max(delay_ms, 0) / 1000)
    return appended


def main() -> int:
    parser = build_argument_parser()
    args = parser.parse_args()

    appended = replay_log(
        source=Path(args.source),
        target=Path(args.target),
        delay_ms=args.delay_ms,
        encoding=args.encoding,
        reset_target=args.reset_target,
    )
    print(f"Replay completed: appended {appended} lines.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
