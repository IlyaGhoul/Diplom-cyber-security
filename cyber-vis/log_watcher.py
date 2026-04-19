"""Simple log tailer that forwards new security log lines to the Cyber Vis API."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from pathlib import Path

import requests


DEFAULT_API_BASE = "https://api.cybattack.ru"


def load_env_file(path: Path):
    if not path.exists():
        return

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def configure_environment():
    script_dir = Path(__file__).resolve().parent
    load_env_file(script_dir / ".env")
    load_env_file(script_dir.parent / ".env")


def get_api_base() -> str:
    return os.environ.get("CYBER_VIS_API_BASE", DEFAULT_API_BASE).rstrip("/")


def load_state(state_file: Path) -> dict:
    if not state_file.exists():
        return {}
    try:
        return json.loads(state_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_state(state_file: Path, state: dict):
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def send_log_line(api_base: str, payload: dict, timeout: float = 5.0):
    response = requests.post(f"{api_base}/api/events/ingest", json=payload, timeout=timeout)
    response.raise_for_status()
    return response.json()


def process_file(log_file: Path, state_file: Path, api_base: str, args) -> tuple[int, int]:
    state = load_state(state_file)
    state_key = str(log_file.resolve())
    previous_offset = int(state.get(state_key, 0))

    if not log_file.exists():
        raise FileNotFoundError(f"Лог-файл не найден: {log_file}")

    file_size = log_file.stat().st_size
    if args.start_from_end and state_key not in state and not args.once:
        previous_offset = file_size

    if previous_offset > file_size:
        previous_offset = 0

    sent_count = 0
    skipped_count = 0

    with log_file.open("r", encoding=args.encoding, errors="replace") as handle:
        handle.seek(previous_offset)
        for raw_line in handle:
            line = raw_line.rstrip("\r\n")
            if not line.strip():
                continue

            payload = {
                "raw_message": line,
                "log_source": args.log_source,
                "source_host": args.source_host or socket.gethostname(),
                "service_name": args.service_name,
                "ingest_method": "log_watcher",
            }

            try:
                result = send_log_line(api_base, payload, timeout=args.request_timeout)
                sent_count += 1
                print(f"[INGESTED] {result.get('data', {}).get('attack_type', 'unknown')} :: {line}")
            except requests.HTTPError as exc:
                skipped_count += 1
                body = exc.response.text if exc.response is not None else str(exc)
                print(f"[SKIPPED] {body}", file=sys.stderr)
            except requests.RequestException as exc:
                print(f"[ERROR] Не удалось отправить строку лога: {exc}", file=sys.stderr)
                break

        state[state_key] = handle.tell()

    save_state(state_file, state)
    return sent_count, skipped_count


def build_argument_parser():
    parser = argparse.ArgumentParser(description="Tail a security log and forward lines to Cyber Vis.")
    parser.add_argument("--file", required=True, help="Путь к лог-файлу для мониторинга")
    parser.add_argument("--api-base", default=None, help="Базовый URL API, например https://api.cybattack.ru")
    parser.add_argument("--log-source", default="linux_auth", help="Код источника журнала")
    parser.add_argument("--source-host", default=None, help="Имя хоста-источника")
    parser.add_argument("--service-name", default=None, help="Имя сервиса, если его нет в строке лога")
    parser.add_argument("--state-file", default=".runtime/log_watcher_state.json", help="Файл с позициями чтения")
    parser.add_argument("--poll-interval", type=float, default=2.0, help="Пауза между проверками файла в tail-режиме")
    parser.add_argument("--request-timeout", type=float, default=5.0, help="Таймаут отправки строки лога")
    parser.add_argument("--encoding", default="utf-8", help="Кодировка лог-файла")
    parser.add_argument("--once", action="store_true", help="Прочитать новые строки один раз и завершиться")
    parser.add_argument("--start-from-end", action="store_true", help="При первом запуске tail-режима начать с конца файла")
    return parser


def main():
    configure_environment()
    parser = build_argument_parser()
    args = parser.parse_args()

    log_file = Path(args.file)
    state_file = Path(args.state_file)
    api_base = (args.api_base or get_api_base()).rstrip("/")

    if args.once:
        sent, skipped = process_file(log_file, state_file, api_base, args)
        print(f"Завершено: отправлено {sent}, пропущено {skipped}")
        return

    print(f"Старт мониторинга: {log_file} -> {api_base}")
    while True:
        try:
            sent, skipped = process_file(log_file, state_file, api_base, args)
            if sent or skipped:
                print(f"Цикл завершён: отправлено {sent}, пропущено {skipped}")
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
        except KeyboardInterrupt:
            print("Мониторинг остановлен пользователем.")
            return
        time.sleep(args.poll_interval)


if __name__ == "__main__":
    main()
