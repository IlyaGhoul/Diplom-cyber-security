"""Parsers for security event log lines from common auth sources."""

from __future__ import annotations

import json
import re
from datetime import datetime


SYSLOG_FAILED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>\w+)(?:\[\d+\])?:\s+Failed password for "
    r"(?:(?P<invalid>invalid user)\s+)?(?P<username>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:\.]+)"
)

SYSLOG_ACCEPTED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>\w+)(?:\[\d+\])?:\s+Accepted\s+"
    r"(?P<method>\w+)\s+for\s+(?P<username>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:\.]+)"
)

PAM_FAILURE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>\w+)(?:\[\d+\])?:\s+pam_unix\([^)]+\):\s+authentication failure;.*"
    r"rhost=(?P<ip>\S+).*user=(?P<username>\S*)"
)

WINDOWS_EVENT_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:Z)?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<channel>Security|Microsoft-Windows-Security-Auditing)\s+"
    r"(?P<event_id>\d{4})\s+"
    r"(?P<message>.+)$"
)

ACCESS_LOG_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<username>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r"\"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+(?P<protocol>HTTP/\d(?:\.\d)?))?\"\s+"
    r"(?P<status>\d{3})\s+(?P<size>\S+)"
    r"(?:\s+\"(?P<referer>[^\"]*)\"\s+\"(?P<user_agent>[^\"]*)\")?$"
)


def _parse_syslog_timestamp(month: str, day: str, clock: str) -> str:
    current_year = datetime.now().year
    parsed = datetime.strptime(f"{current_year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    return parsed.isoformat()


def _parse_access_log_timestamp(value: str) -> str:
    normalized = (value or "").strip()
    for pattern in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            return datetime.strptime(normalized, pattern).isoformat()
        except ValueError:
            continue
    return datetime.now().isoformat()


def _extract_value(message: str, patterns: list[re.Pattern[str]]) -> str | None:
    for pattern in patterns:
        match = pattern.search(message)
        if match:
            value = match.group("value")
            if value:
                return value.strip()
    return None


def _parse_json_log(raw_message: str, log_source: str | None, source_host: str | None):
    try:
        payload = json.loads(raw_message)
    except json.JSONDecodeError:
        return None

    if not isinstance(payload, dict):
        return None

    username = payload.get("username") or payload.get("user") or payload.get("account_name") or "unknown"
    ip_address = (
        payload.get("ip_address")
        or payload.get("source_ip")
        or payload.get("src_ip")
        or payload.get("client_ip")
        or payload.get("source_network_address")
    )
    success = payload.get("success")
    if success is None:
        event_id = str(payload.get("event_id") or payload.get("id") or "")
        if event_id == "4624":
            success = True
        elif event_id in {"4625", "4771", "4776", "4740"}:
            success = False

    if success is None:
        return None

    return {
        "username": str(username or "unknown"),
        "ip_address": str(ip_address) if ip_address else None,
        "success": bool(success),
        "reason": payload.get("reason") or payload.get("message") or "Событие безопасности из JSON-журнала",
        "attempt_time": payload.get("timestamp") or payload.get("occurred_at") or datetime.now().isoformat(),
        "log_source": log_source or payload.get("log_source") or payload.get("channel") or "json_log",
        "source_host": source_host or payload.get("source_host") or payload.get("host") or payload.get("hostname"),
        "service_name": payload.get("service_name") or payload.get("service"),
        "event_category": payload.get("event_category") or "authentication",
        "attack_type": payload.get("attack_type") or payload.get("event_type"),
        "threat_level": payload.get("threat_level") or payload.get("severity"),
        "event_id": str(payload.get("event_id") or payload.get("id") or "") or None,
        "raw_message": raw_message,
        "metadata": payload,
    }


def parse_security_event(raw_message: str, log_source: str | None = None, source_host: str | None = None):
    raw_message = raw_message.strip()
    if not raw_message:
        return None

    parsed_json = _parse_json_log(raw_message, log_source, source_host)
    if parsed_json:
        return parsed_json

    syslog_failed = SYSLOG_FAILED_RE.match(raw_message)
    if syslog_failed:
        username = syslog_failed.group("username")
        invalid_user = bool(syslog_failed.group("invalid"))
        return {
            "username": username,
            "ip_address": syslog_failed.group("ip"),
            "success": False,
            "reason": "Пользователь не найден" if invalid_user else "Неверный пароль",
            "attempt_time": _parse_syslog_timestamp(
                syslog_failed.group("month"),
                syslog_failed.group("day"),
                syslog_failed.group("clock"),
            ),
            "log_source": log_source or "linux_auth",
            "source_host": source_host or syslog_failed.group("host"),
            "service_name": syslog_failed.group("service"),
            "event_category": "authentication",
            "event_id": None,
            "raw_message": raw_message,
            "metadata": {
                "parser": "linux_syslog_failed_password",
                "invalid_user": invalid_user,
            },
        }

    syslog_accepted = SYSLOG_ACCEPTED_RE.match(raw_message)
    if syslog_accepted:
        return {
            "username": syslog_accepted.group("username"),
            "ip_address": syslog_accepted.group("ip"),
            "success": True,
            "reason": f"Успешный вход через {syslog_accepted.group('method')}",
            "attempt_time": _parse_syslog_timestamp(
                syslog_accepted.group("month"),
                syslog_accepted.group("day"),
                syslog_accepted.group("clock"),
            ),
            "log_source": log_source or "linux_auth",
            "source_host": source_host or syslog_accepted.group("host"),
            "service_name": syslog_accepted.group("service"),
            "event_category": "authentication",
            "event_id": None,
            "raw_message": raw_message,
            "metadata": {
                "parser": "linux_syslog_accepted_password",
                "method": syslog_accepted.group("method"),
            },
        }

    pam_failure = PAM_FAILURE_RE.match(raw_message)
    if pam_failure:
        username = pam_failure.group("username") or "unknown"
        return {
            "username": username,
            "ip_address": pam_failure.group("ip"),
            "success": False,
            "reason": "Сбой аутентификации PAM",
            "attempt_time": _parse_syslog_timestamp(
                pam_failure.group("month"),
                pam_failure.group("day"),
                pam_failure.group("clock"),
            ),
            "log_source": log_source or "linux_auth",
            "source_host": source_host or pam_failure.group("host"),
            "service_name": pam_failure.group("service"),
            "event_category": "authentication",
            "event_id": None,
            "raw_message": raw_message,
            "metadata": {"parser": "linux_pam_auth_failure"},
        }

    windows_event = WINDOWS_EVENT_RE.match(raw_message)
    if windows_event:
        message = windows_event.group("message")
        event_id = windows_event.group("event_id")
        username = _extract_value(
            message,
            [
                re.compile(r"Account Name:\s*(?P<value>[^;,\r\n]+)"),
                re.compile(r"TargetUserName=(?P<value>[^;,\r\n]+)"),
                re.compile(r"AccountName=(?P<value>[^;,\r\n]+)"),
            ],
        ) or "unknown"
        ip_address = _extract_value(
            message,
            [
                re.compile(r"Source Network Address:\s*(?P<value>[^;,\r\n]+)"),
                re.compile(r"IpAddress=(?P<value>[^;,\r\n]+)"),
                re.compile(r"SourceIp=(?P<value>[^;,\r\n]+)"),
            ],
        )

        success = event_id == "4624"
        if event_id == "4740":
            success = False

        reason_map = {
            "4624": "Успешный вход из Windows Security",
            "4625": "Неудачный вход из Windows Security",
            "4771": "Ошибка Kerberos-аутентификации",
            "4776": "Ошибка проверки учетных данных",
            "4740": "Учетная запись заблокирована",
        }

        return {
            "username": username,
            "ip_address": ip_address,
            "success": success,
            "reason": reason_map.get(event_id, "Событие Windows Security"),
            "attempt_time": windows_event.group("timestamp").replace(" ", "T").replace("Z", ""),
            "log_source": log_source or "windows_security",
            "source_host": source_host or windows_event.group("host"),
            "service_name": "windows_security",
            "event_category": "authentication",
            "event_id": event_id,
            "raw_message": raw_message,
            "metadata": {"parser": "windows_security_line"},
        }

    access_log = ACCESS_LOG_RE.match(raw_message)
    if access_log:
        raw_username = access_log.group("username")
        username = raw_username if raw_username and raw_username != "-" else "anonymous"
        request_path = access_log.group("path")
        status_code = int(access_log.group("status"))
        method = access_log.group("method")
        protocol = access_log.group("protocol") or "HTTP/1.1"
        referer = access_log.group("referer") or None
        request_user_agent = access_log.group("user_agent") or None

        return {
            "username": username,
            "ip_address": access_log.group("ip"),
            "success": status_code < 400,
            "reason": f"HTTP {method} {request_path} -> {status_code}",
            "attempt_time": _parse_access_log_timestamp(access_log.group("timestamp")),
            "log_source": log_source or "web_access",
            "source_host": source_host,
            "service_name": "web_access",
            "event_category": "web_security",
            "attack_type": None,
            "threat_level": None,
            "event_id": None,
            "request_path": request_path,
            "http_method": method,
            "http_status": status_code,
            "user_agent": request_user_agent,
            "raw_message": raw_message,
            "metadata": {
                "parser": "web_access_log",
                "protocol": protocol,
                "bytes_sent": access_log.group("size"),
                "referer": referer,
                "http_method": method,
                "http_status": status_code,
                "request_path": request_path,
                "user_agent": request_user_agent,
            },
        }

    return None
