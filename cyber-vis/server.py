"""FastAPI-сервер для визуализации событий безопасности в реальном времени."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import sqlite3
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Optional

import requests
import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from database import ATTACK_TYPE_LABELS, db
from log_parser import parse_security_event


for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


app = FastAPI(title="API мониторинга событий безопасности Cyber Vis", version="2.0")

logger = logging.getLogger("cyber_vis")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


RAW_USERS = {
    "ilya": "1111",
    "admin": "admin123",
    "test": "test123",
    "user": "password",
}
USERS = {username: hashlib.sha256(password.encode()).hexdigest() for username, password in RAW_USERS.items()}

WEB_PROTECTION_RULES = {
    "suspicious_404_burst": {
        "threshold": 4,
        "minutes": 10,
        "duration_minutes": 15,
        "reason": "Автоматическая защита: всплеск 404 и обращений к несуществующим ресурсам",
        "message": "Защита сработала: источник временно заблокирован после серии 404-запросов.",
    },
    "path_scanning": {
        "threshold": 4,
        "minutes": 10,
        "duration_minutes": 30,
        "reason": "Автоматическая защита: сканирование служебных и чувствительных путей",
        "message": "Защита сработала: источник заблокирован за сканирование чувствительных путей.",
    },
    "high_request_rate": {
        "threshold": 1,
        "minutes": 5,
        "duration_minutes": 10,
        "reason": "Автоматическая защита: аномально высокий поток запросов",
        "message": "Защита сработала: источник временно ограничен из-за всплеска запросов.",
    },
    "service_probe": {
        "threshold": 4,
        "minutes": 15,
        "duration_minutes": 20,
        "reason": "Автоматическая защита: разведка интерфейсов и сервисов",
        "message": "Защита сработала: источник заблокирован после проверки служебных интерфейсов.",
    },
}

PATH_SCANNING_MARKERS = (
    "/.git",
    "/.env",
    "/wp-login.php",
    "/phpmyadmin",
    "/server-status",
    "/actuator",
    "/config.php",
    "/backup",
    "/admin/panel",
)

SERVICE_PROBE_MARKERS = (
    "/remote/login",
    "/owa/auth/logon.aspx",
    "/vpn/",
    "/admin/api",
    "/manager/html",
    "/webmail",
)

WEB_RATE_THRESHOLD = 6


class LoginRequest(BaseModel):
    username: str
    password: str
    client_type: str = "desktop"
    user_agent: Optional[str] = "unknown"
    ip_address: Optional[str] = None


class LoginResponse(BaseModel):
    success: bool
    message: str


class SecurityLogIngestRequest(BaseModel):
    raw_message: str
    log_source: Optional[str] = None
    source_host: Optional[str] = None
    service_name: Optional[str] = None
    client_type: str = "log_agent"
    user_agent: Optional[str] = "log_watcher/1.0"
    ingest_method: str = "log_watcher"


def extract_client_ip(headers: dict[str, str], fallback: str) -> str:
    return (
        headers.get("cf-connecting-ip")
        or headers.get("x-forwarded-for", "").split(",")[0].strip()
        or headers.get("x-real-ip")
        or fallback
    )


def get_client_ip(request: Request) -> str:
    headers = {key.lower(): value for key, value in request.headers.items()}
    fallback = request.client.host if request.client else "127.0.0.1"
    return extract_client_ip(headers, fallback) or "127.0.0.1"


def get_country_hint(request: Request) -> str | None:
    headers = {key.lower(): value for key, value in request.headers.items()}
    return normalize_country_code(headers.get("cf-ipcountry"))


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def _to_float(value):
    try:
        if value is None or value == "":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def is_local_ip(ip_address: str) -> bool:
    try:
        parsed_ip = ipaddress.ip_address(ip_address)
        if parsed_ip.version == 4:
            local_networks = (
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"),
                ipaddress.ip_network("127.0.0.0/8"),
                ipaddress.ip_network("169.254.0.0/16"),
            )
        else:
            local_networks = (
                ipaddress.ip_network("::1/128"),
                ipaddress.ip_network("fc00::/7"),
                ipaddress.ip_network("fe80::/10"),
            )
        return any(parsed_ip in network for network in local_networks)
    except ValueError:
        return not ip_address or ip_address.lower() == "localhost"


def is_public_ip(ip_address: str) -> bool:
    try:
        return ipaddress.ip_address(ip_address).is_global
    except ValueError:
        return False


def build_geo_fallback(ip_address: str) -> dict[str, object]:
    return {
        "country": "Локальное" if is_local_ip(ip_address or "") else "Неизвестно",
        "city": None,
        "latitude": None,
        "longitude": None,
        "country_code": None,
        "confidence": "fallback",
        "verification": {
            "status": "fallback",
            "sources_checked": 0,
            "matched_sources": 0,
            "providers": [],
        },
    }


COUNTRY_NAME_ALIASES = {
    "Russian Federation": "Russia",
    "United States of America": "United States",
    "The Netherlands": "Netherlands",
    "Republic of Lithuania": "Lithuania",
    "Korea, Republic of": "South Korea",
}

COUNTRY_CODE_TO_NAME = {
    "BR": "Brazil",
    "CA": "Canada",
    "CN": "China",
    "DE": "Germany",
    "FI": "Finland",
    "FR": "France",
    "GB": "United Kingdom",
    "IN": "India",
    "JP": "Japan",
    "KZ": "Kazakhstan",
    "LT": "Lithuania",
    "LV": "Latvia",
    "NL": "Netherlands",
    "PL": "Poland",
    "RU": "Russia",
    "SE": "Sweden",
    "TR": "Turkey",
    "UA": "Ukraine",
    "US": "United States",
}

GEO_TIMEOUT = float(os.environ.get("CYBER_VIS_GEO_TIMEOUT", "1.6"))


def normalize_country_code(country_code: str | None) -> str | None:
    code = (country_code or "").strip().upper()
    if not code or code in {"XX", "T1", "A1", "A2"}:
        return None
    return code


def normalize_country_name(country_name: str | None, country_code: str | None = None) -> str | None:
    text = (country_name or "").strip()
    if text:
        return COUNTRY_NAME_ALIASES.get(text, text)

    code = normalize_country_code(country_code)
    if code:
        return COUNTRY_CODE_TO_NAME.get(code)

    return None


def fetch_geo_from_ipwhois_app(ip_address: str) -> dict[str, object] | None:
    response = requests.get(
        f"https://ipwhois.app/json/{ip_address}",
        timeout=GEO_TIMEOUT,
        headers={"User-Agent": "CyberVis/2.0"},
    )
    if not response.ok:
        return None

    data = response.json()
    if data.get("success") is False:
        return None

    country_code = normalize_country_code(data.get("country_code"))
    return {
        "provider": "ipwhois.app",
        "country": normalize_country_name(data.get("country"), country_code),
        "country_code": country_code,
        "city": data.get("city"),
        "asn": data.get("asn"),
        "org": data.get("org"),
    }


def fetch_geo_from_ipwho_is(ip_address: str) -> dict[str, object] | None:
    response = requests.get(
        f"https://ipwho.is/{ip_address}",
        timeout=GEO_TIMEOUT,
        headers={"User-Agent": "CyberVis/2.0"},
    )
    if not response.ok:
        return None

    data = response.json()
    if data.get("success") is False:
        return None

    country_code = normalize_country_code(data.get("country_code"))
    connection = data.get("connection") or {}
    return {
        "provider": "ipwho.is",
        "country": normalize_country_name(data.get("country"), country_code),
        "country_code": country_code,
        "city": data.get("city"),
        "asn": connection.get("asn"),
        "org": connection.get("org") or connection.get("isp"),
    }


def fetch_geo_from_ipapi(ip_address: str) -> dict[str, object] | None:
    response = requests.get(
        f"https://ipapi.co/{ip_address}/json/",
        timeout=GEO_TIMEOUT,
        headers={"User-Agent": "CyberVis/2.0"},
    )
    if not response.ok:
        return None

    data = response.json()
    if data.get("error"):
        return None

    country_code = normalize_country_code(data.get("country_code") or data.get("country"))
    return {
        "provider": "ipapi.co",
        "country": normalize_country_name(data.get("country_name"), country_code),
        "country_code": country_code,
        "city": data.get("city"),
        "asn": data.get("asn"),
        "org": data.get("org"),
    }


def get_geo_by_ip(ip_address: str, country_hint: str | None = None) -> dict[str, object]:
    fallback = build_geo_fallback(ip_address)

    if not ip_address or not is_public_ip(ip_address):
        return fallback

    provider_fetchers = (
        fetch_geo_from_ipwhois_app,
        fetch_geo_from_ipwho_is,
        fetch_geo_from_ipapi,
    )
    provider_results: list[dict[str, object]] = []

    with ThreadPoolExecutor(max_workers=len(provider_fetchers)) as executor:
        future_map = {executor.submit(fetcher, ip_address): fetcher.__name__ for fetcher in provider_fetchers}
        for future in as_completed(future_map):
            try:
                result = future.result()
                if result and result.get("country"):
                    provider_results.append(result)
            except Exception as exc:
                logger.warning("Geo lookup failed for %s via %s: %s", ip_address, future_map[future], exc)

    country_hint_code = normalize_country_code(country_hint)
    vote_counter = Counter()
    country_lookup: dict[str, str] = {}

    for result in provider_results:
        vote_key = normalize_country_code(result.get("country_code")) or normalize_country_name(result.get("country"))
        if not vote_key:
            continue
        vote_counter[vote_key] += 1
        country_lookup[vote_key] = normalize_country_name(result.get("country"), result.get("country_code")) or vote_key

    if country_hint_code:
        vote_counter[country_hint_code] += 1
        country_lookup[country_hint_code] = COUNTRY_CODE_TO_NAME.get(country_hint_code, country_hint_code)

    if not vote_counter:
        return fallback

    chosen_key, _ = vote_counter.most_common(1)[0]
    matched_results = [
        result
        for result in provider_results
        if (normalize_country_code(result.get("country_code")) or normalize_country_name(result.get("country"))) == chosen_key
    ]
    matched_sources = len(matched_results)
    total_support = vote_counter[chosen_key]

    if len(vote_counter) > 1 and total_support < 2:
        return {
            "country": "Спорная геопривязка",
            "city": None,
            "latitude": None,
            "longitude": None,
            "country_code": None,
            "confidence": "disputed",
            "verification": {
                "status": "disputed",
                "sources_checked": len(provider_results),
                "matched_sources": matched_sources,
                "country_hint": country_hint_code,
                "providers": provider_results,
            },
        }

    chosen_country = country_lookup.get(chosen_key) or fallback["country"]
    chosen_city = next((result.get("city") for result in matched_results if result.get("city")), None)
    confidence = "high" if matched_sources >= 2 else "medium"
    status = "consensus" if matched_sources >= 2 else ("provider-plus-header" if total_support >= 2 else "single-source")

    return {
        "country": chosen_country,
        "city": chosen_city,
        # Geo-IP latitude/longitude is often unstable and misleading for attack maps.
        # We keep country/city enrichment and let the frontend place a stable point.
        "latitude": None,
        "longitude": None,
        "country_code": normalize_country_code(chosen_key),
        "confidence": confidence,
        "verification": {
            "status": status,
            "sources_checked": len(provider_results),
            "matched_sources": matched_sources,
            "country_hint": country_hint_code,
            "providers": provider_results,
        },
    }


def reason_mentions_unknown_user(reason: str) -> bool:
    normalized = (reason or "").strip().lower()
    return any(
        marker in normalized
        for marker in (
            "пользователь не найден",
            "invalid user",
            "unknown user",
            "not found",
        )
    )


def classify_attempt(
    success: bool,
    failure_context: dict | None = None,
    account_context: dict | None = None,
    username: str | None = None,
    current_ip: str | None = None,
    reason: str = "",
) -> tuple[str, str]:
    failure_context = failure_context or {}
    account_context = account_context or {}
    total_failures = int(failure_context.get("total_failures", 0) or 0)
    usernames = set(failure_context.get("usernames") or [])
    unknown_user_failures = int(failure_context.get("unknown_user_failures", 0) or 0)
    account_failures = int(account_context.get("total_failures", 0) or 0)
    account_ips = set(account_context.get("ip_addresses") or [])

    if username:
        usernames.add(username)
    if reason_mentions_unknown_user(reason):
        unknown_user_failures += 1
    if current_ip:
        account_ips.add(current_ip)

    if success:
        if total_failures >= 3 or account_failures >= 3:
            return "suspicious_success", "medium"
        return "successful_login", "low"

    total_failures += 1
    account_failures += 1

    if total_failures >= 5 and len(usernames) >= 3:
        return "password_spraying", "high"
    if username and account_failures >= 4 and len(account_ips) >= 3:
        return "account_targeting", "high"
    if unknown_user_failures >= 3:
        return "account_enumeration", "high"
    if total_failures >= 3:
        return "brute_force", "high"
    return "failed_login", "medium"


def normalize_request_path(path: str | None) -> str:
    normalized = str(path or "").strip().lower()
    if not normalized:
        return "/"
    return normalized.split("?", 1)[0]


def classify_web_event(parsed_event: dict, ip_address: str | None = None) -> tuple[str, str]:
    request_path = normalize_request_path(parsed_event.get("request_path"))
    status_code = int(parsed_event.get("http_status") or 0)
    recent_events = 0
    if ip_address:
        recent_events = db.get_security_event_count(ip_address, minutes=5, event_category="web_security") + 1

    if any(request_path.startswith(marker) for marker in PATH_SCANNING_MARKERS):
        return "path_scanning", "high"
    if any(request_path.startswith(marker) for marker in SERVICE_PROBE_MARKERS):
        return "service_probe", "medium"
    if recent_events >= WEB_RATE_THRESHOLD:
        return "high_request_rate", "medium"
    if status_code == 404:
        return "suspicious_404_burst", "medium"
    if status_code in {401, 403}:
        return "service_probe", "medium"
    return "web_request", "low"


def fetch_attempt_row(attempt_id: int) -> dict:
    with sqlite3.connect(db.db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM login_attempts WHERE id = ?", (attempt_id,))
        row = cursor.fetchone()
        return dict(row) if row else {}


def build_analytics_summary(limit: int = 8, event_category: str | None = None) -> dict:
    return {
        "severity_breakdown": db.get_severity_breakdown(event_category=event_category),
        "log_sources": db.get_log_source_breakdown(limit, event_category=event_category),
        "top_attacker_ips": db.get_top_attacker_ips(limit, event_category=event_category),
        "top_targeted_accounts": db.get_top_targeted_accounts(limit, event_category=event_category),
    }


async def backfill_attempt_enrichment(limit: int = 500) -> int:
    attempts = await asyncio.to_thread(db.get_attempts_missing_enrichment, limit)
    if not attempts:
        return 0

    updated_count = 0
    geo_cache: dict[str, dict[str, object]] = {}

    for attempt in attempts:
        ip_address = attempt.get("ip_address") or ""
        updates: dict[str, object] = {}
        metadata = attempt.get("metadata")
        try:
            metadata_object = json.loads(metadata) if metadata else {}
        except (TypeError, json.JSONDecodeError):
            metadata_object = {}

        geo_metadata = metadata_object.get("geo") if isinstance(metadata_object.get("geo"), dict) else {}
        needs_geo_verification = not geo_metadata.get("confidence")

        if not is_public_ip(ip_address):
            fallback = build_geo_fallback(ip_address)
            if attempt.get("country") != fallback["country"]:
                updates["country"] = fallback["country"]
            if attempt.get("city") is not None:
                updates["city"] = None
            if attempt.get("latitude") is not None:
                updates["latitude"] = None
            if attempt.get("longitude") is not None:
                updates["longitude"] = None
            if needs_geo_verification:
                metadata_object["geo"] = fallback
                updates["metadata"] = metadata_object
        else:
            needs_geo = needs_geo_verification or any(
                attempt.get(field_name) is None
                for field_name in ("country", "city", "latitude", "longitude")
            )
            if needs_geo:
                if ip_address not in geo_cache:
                    geo_cache[ip_address] = await asyncio.to_thread(get_geo_by_ip, ip_address)
                geo = geo_cache[ip_address]
                for field_name in ("country", "city", "latitude", "longitude"):
                    if attempt.get(field_name) != geo.get(field_name):
                        updates[field_name] = geo[field_name]
                metadata_object["geo"] = geo
                updates["metadata"] = metadata_object

        if not attempt.get("attack_type") or not attempt.get("threat_level"):
            failed_attempts_before = 0
            if not bool(attempt.get("success")) and attempt.get("attempt_time"):
                failed_attempts_before = await asyncio.to_thread(
                    db.get_failed_attempts_before,
                    ip_address,
                    attempt["attempt_time"],
                    15,
                )
            attack_type, threat_level = classify_attempt(
                bool(attempt.get("success")),
                failure_context={"total_failures": failed_attempts_before},
                username=attempt.get("username"),
                reason=attempt.get("reason", ""),
            )
            if not attempt.get("attack_type"):
                updates["attack_type"] = attack_type
            if not attempt.get("threat_level"):
                updates["threat_level"] = threat_level

        if updates:
            updated = await asyncio.to_thread(db.update_attempt_fields, attempt["id"], **updates)
            if updated:
                updated_count += 1

    return updated_count


async def persist_event_record(event_payload: dict) -> dict:
    attempt_id = db.add_attempt(
        username=event_payload["username"],
        ip_address=event_payload.get("ip_address"),
        client_type=event_payload.get("client_type", "log_agent"),
        success=event_payload.get("success", False),
        reason=event_payload.get("reason", ""),
        user_agent=event_payload.get("user_agent", ""),
        metadata=event_payload.get("metadata"),
        country=event_payload.get("country"),
        city=event_payload.get("city"),
        latitude=event_payload.get("latitude"),
        longitude=event_payload.get("longitude"),
        attack_type=event_payload.get("attack_type"),
        threat_level=event_payload.get("threat_level"),
        log_source=event_payload.get("log_source", "api_login"),
        source_host=event_payload.get("source_host"),
        service_name=event_payload.get("service_name"),
        event_category=event_payload.get("event_category", "authentication"),
        raw_message=event_payload.get("raw_message"),
        ingest_method=event_payload.get("ingest_method", "api"),
        event_id=event_payload.get("event_id"),
        attempt_time=event_payload.get("attempt_time"),
    )

    attempt_data = await asyncio.to_thread(fetch_attempt_row, attempt_id)
    if attempt_data:
        attempt_data["success"] = bool(attempt_data["success"])

    timestamp = datetime.now().isoformat()
    await manager.broadcast({"type": "login_attempt", "data": attempt_data, "timestamp": timestamp})
    await manager.broadcast({"type": "security_event", "data": attempt_data, "timestamp": timestamp})
    return attempt_data


async def activate_ip_block(ip_address: str, reason: str, duration_minutes: int, message: str, rule: str) -> dict | None:
    if not ip_address:
        return None

    db.add_ip_block(
        ip_address,
        reason=reason,
        duration_minutes=duration_minutes,
        is_permanent=False,
    )
    block_record = db.get_blocked_ip(ip_address) or {
        "ip_address": ip_address,
        "reason": reason,
        "blocked_until": None,
        "is_permanent": False,
        "seconds_remaining": duration_minutes * 60 if duration_minutes else None,
    }
    await manager.broadcast(
        {
            "type": "ip_blocked",
            "data": block_record,
            "timestamp": datetime.now().isoformat(),
        }
    )
    return {
        "triggered": True,
        "rule": rule,
        "message": message,
        "block_record": block_record,
        "duration_minutes": duration_minutes,
    }


async def apply_auto_blocking(ip_address: str):
    if not ip_address:
        return None

    failed_count_15min = db.get_failed_attempts_count(ip_address, minutes=15)
    failed_count_60min = db.get_failed_attempts_count(ip_address, minutes=60)

    if failed_count_60min >= 10:
        db.add_ip_block(
            ip_address,
            reason="Слишком много неудачных попыток (10+ за час)",
            duration_minutes=24 * 60,
            is_permanent=False,
        )
        block_record = db.get_blocked_ip(ip_address) or {
            "ip_address": ip_address,
            "reason": "10+ ошибок за час",
            "blocked_until": None,
            "is_permanent": False,
        }
        await manager.broadcast(
            {
                "type": "ip_blocked",
                "data": block_record,
                "timestamp": datetime.now().isoformat(),
            }
        )
        return "⏱️ IP заблокирован на 24 часа из-за многочисленных ошибок."

    if failed_count_15min >= 3:
        db.add_ip_block(
            ip_address,
            reason="Слишком много неудачных попыток (3+ за 15 мин)",
            duration_minutes=10,
            is_permanent=False,
        )
        block_record = db.get_blocked_ip(ip_address) or {
            "ip_address": ip_address,
            "reason": "3+ ошибки за 15 минут",
            "blocked_until": None,
            "is_permanent": False,
        }
        await manager.broadcast(
            {
                "type": "ip_blocked",
                "data": block_record,
                "timestamp": datetime.now().isoformat(),
            }
        )
        return "⏱️ IP заблокирован на 10 минут из-за частых ошибок. Попробуйте позже."

    return None


async def apply_auto_blocking(ip_address: str):
    if not ip_address:
        return None

    failed_count_15min = db.get_failed_attempts_count(ip_address, minutes=15)
    failed_count_60min = db.get_failed_attempts_count(ip_address, minutes=60)

    if failed_count_60min >= 10:
        protection = await activate_ip_block(
            ip_address=ip_address,
            reason="Слишком много неудачных попыток (10+ за час)",
            duration_minutes=24 * 60,
            message="IP заблокирован на 24 часа из-за большого числа ошибок входа.",
            rule="authentication_hourly_failures",
        )
        return protection["message"] if protection else None

    if failed_count_15min >= 3:
        protection = await activate_ip_block(
            ip_address=ip_address,
            reason="Слишком много неудачных попыток (3+ за 15 минут)",
            duration_minutes=10,
            message="IP заблокирован на 10 минут из-за частых ошибок входа.",
            rule="authentication_short_failures",
        )
        return protection["message"] if protection else None

    return None


async def apply_web_protection(ip_address: str, attack_type: str | None) -> dict | None:
    if not ip_address or not attack_type:
        return None

    rule = WEB_PROTECTION_RULES.get(attack_type)
    if not rule:
        return None

    recent_count = db.get_security_event_count(
        ip_address,
        minutes=rule["minutes"],
        attack_type=attack_type,
        event_category="web_security",
    )
    if recent_count < rule["threshold"]:
        return None

    attack_label = ATTACK_TYPE_LABELS.get(attack_type, attack_type).lower()
    message = f"{rule['message']} Тип события: {attack_label}."
    return await activate_ip_block(
        ip_address=ip_address,
        reason=rule["reason"],
        duration_minutes=rule["duration_minutes"],
        message=message,
        rule=attack_type,
    )


class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        headers = {key.lower(): value for key, value in websocket.headers.items()}
        client_ip = extract_client_ip(headers, websocket.client.host if websocket.client else "unknown")
        logger.info(
            "WS CONNECT client=%s cf_ray=%s cf_country=%s total=%s",
            client_ip,
            headers.get("cf-ray", "-"),
            headers.get("cf-ipcountry", "-"),
            len(self.active_connections),
        )

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info("WS DISCONNECT total=%s", len(self.active_connections))

    async def send_personal_message(self, message: dict, websocket: WebSocket):
        try:
            await websocket.send_json(message)
        except Exception:
            self.disconnect(websocket)

    async def broadcast(self, message: dict):
        disconnected: list[WebSocket] = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)
        for connection in disconnected:
            self.disconnect(connection)


manager = ConnectionManager()


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = (time.perf_counter() - start) * 1000
    headers = {key.lower(): value for key, value in request.headers.items()}
    client_ip = extract_client_ip(headers, request.client.host if request.client else "unknown")
    logger.info(
        "HTTP %s %s %s %.1fms client=%s cf_ray=%s cf_country=%s",
        request.method,
        request.url.path,
        response.status_code,
        duration_ms,
        client_ip,
        headers.get("cf-ray", "-"),
        headers.get("cf-ipcountry", "-"),
    )
    return response


@app.on_event("startup")
async def configure_event_loop():
    if os.name != "nt":
        return

    loop = asyncio.get_running_loop()

    def exception_handler(loop, context):
        exception = context.get("exception")
        winerror = getattr(exception, "winerror", None)
        if isinstance(exception, OSError) and winerror in {64, 995, 10054}:
            return
        loop.default_exception_handler(context)

    loop.set_exception_handler(exception_handler)


@app.on_event("startup")
async def enrich_existing_attempts():
    updated = await backfill_attempt_enrichment(limit=1000)
    if updated:
        logger.info("Backfilled %s login attempts for map/classification data", updated)


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=204)


@app.post("/api/auth/login", response_model=LoginResponse)
async def login(request: LoginRequest, http_request: Request):
    client_ip = request.ip_address or get_client_ip(http_request)
    country_hint = get_country_hint(http_request)

    is_blocked, block_reason = db.is_ip_blocked(client_ip)
    if is_blocked:
        logger.info("Blocked login attempt from %s: %s", client_ip, block_reason)
        return LoginResponse(success=False, message=block_reason)

    saved_password_hash = USERS.get(request.username)
    input_password_hash = hash_password(request.password)

    if request.username in USERS and input_password_hash == saved_password_hash:
        is_valid = True
        reason = "Успешная авторизация"
        message = f"Добро пожаловать, {request.username}!"
    else:
        is_valid = False
        reason = "Неверный пароль" if request.username in USERS else "Пользователь не найден"
        message = "Неверный логин или пароль"

    failure_context = db.get_failure_context(client_ip, minutes=15) if client_ip else {}
    account_context = db.get_account_failure_context(request.username, minutes=15)
    attack_type, threat_level = classify_attempt(
        is_valid,
        failure_context=failure_context,
        account_context=account_context,
        username=request.username,
        current_ip=client_ip,
        reason=reason,
    )
    geo = await asyncio.to_thread(get_geo_by_ip, client_ip, country_hint)

    await persist_event_record(
        {
            "username": request.username,
            "ip_address": client_ip,
            "client_type": request.client_type,
            "success": is_valid,
            "reason": reason,
            "user_agent": request.user_agent,
            "country": geo["country"],
            "city": geo["city"],
            "latitude": geo["latitude"],
            "longitude": geo["longitude"],
            "attack_type": attack_type,
            "threat_level": threat_level,
            "log_source": "api_login",
            "source_host": http_request.url.hostname if http_request.url else None,
            "service_name": "web_login",
            "event_category": "authentication",
            "ingest_method": "api",
            "metadata": {
                "timestamp": datetime.now().isoformat(),
                "client_info": {
                    "type": request.client_type,
                    "user_agent": request.user_agent,
                    "ip_address": client_ip,
                    "country_hint": country_hint,
                },
                "geo": geo,
                "attack_type": attack_type,
                "threat_level": threat_level,
            },
        }
    )

    if not is_valid:
        block_message = await apply_auto_blocking(client_ip)
        if block_message:
            return LoginResponse(success=False, message=block_message)

    return LoginResponse(success=is_valid, message=message)


@app.post("/api/events/ingest")
async def ingest_security_event(request: SecurityLogIngestRequest):
    parsed_event = parse_security_event(
        request.raw_message,
        log_source=request.log_source,
        source_host=request.source_host,
    )
    if not parsed_event:
        raise HTTPException(status_code=400, detail="Не удалось распознать формат строки журнала")

    client_ip = parsed_event.get("ip_address")
    normalized_attack_type = (str(parsed_event.get("attack_type") or "")).strip() or None
    normalized_threat_level = (str(parsed_event.get("threat_level") or "")).strip().lower() or None
    if normalized_threat_level not in {"low", "medium", "high", "critical"}:
        normalized_threat_level = None

    event_category = str(parsed_event.get("event_category") or "authentication").strip().lower()

    if normalized_attack_type and normalized_threat_level:
        attack_type, threat_level = normalized_attack_type, normalized_threat_level
    elif event_category == "web_security":
        attack_type, threat_level = classify_web_event(parsed_event, client_ip)
    else:
        failure_context = db.get_failure_context(client_ip, minutes=15) if client_ip else {}
        account_context = db.get_account_failure_context(parsed_event.get("username"), minutes=15)
        attack_type, threat_level = classify_attempt(
            bool(parsed_event.get("success")),
            failure_context=failure_context,
            account_context=account_context,
            username=parsed_event.get("username"),
            current_ip=client_ip,
            reason=parsed_event.get("reason", ""),
        )

    if parsed_event.get("event_id") == "4740" and not normalized_attack_type:
        attack_type, threat_level = "brute_force", "high"

    event_log_source = parsed_event.get("log_source") or request.log_source or "log_ingest"
    is_demo_web_event = event_category == "web_security" and (
        request.ingest_method == "desktop_scenario" or event_log_source == "demo_web"
    )

    if is_demo_web_event and client_ip:
        is_blocked, block_reason = db.is_ip_blocked(client_ip)
        if is_blocked:
            block_record = db.get_blocked_ip(client_ip) or {}
            seconds_remaining = block_record.get("seconds_remaining")
            if seconds_remaining:
                minutes_remaining = max(1, int(seconds_remaining / 60))
                block_notice = f"Источник уже находится под защитной блокировкой еще {minutes_remaining} мин."
            else:
                block_notice = "Источник уже находится под защитной блокировкой."
            return {
                "success": True,
                "data": None,
                "blocked_message": block_notice,
                "suppressed": True,
                "protection": {
                    "triggered": False,
                    "rule": attack_type,
                    "message": block_notice,
                    "blocked": True,
                    "reason": block_record.get("reason") or block_reason,
                },
                "timestamp": datetime.now().isoformat(),
            }

    geo = await asyncio.to_thread(get_geo_by_ip, client_ip, None)
    attempt_data = await persist_event_record(
        {
            "username": parsed_event.get("username") or "unknown",
            "ip_address": client_ip,
            "client_type": request.client_type,
            "success": bool(parsed_event.get("success")),
            "reason": parsed_event.get("reason", "Событие безопасности"),
            "user_agent": request.user_agent,
            "country": geo["country"],
            "city": geo["city"],
            "latitude": geo["latitude"],
            "longitude": geo["longitude"],
            "attack_type": attack_type,
            "threat_level": threat_level,
            "log_source": event_log_source,
            "source_host": parsed_event.get("source_host") or request.source_host,
            "service_name": parsed_event.get("service_name") or request.service_name,
            "event_category": event_category,
            "raw_message": request.raw_message,
            "ingest_method": request.ingest_method,
            "event_id": parsed_event.get("event_id"),
            "attempt_time": parsed_event.get("attempt_time"),
            "metadata": {
                "timestamp": datetime.now().isoformat(),
                "parser_result": parsed_event.get("metadata", {}),
                "log_source": parsed_event.get("log_source") or request.log_source,
                "source_host": parsed_event.get("source_host") or request.source_host,
                "request_path": parsed_event.get("request_path"),
                "http_method": parsed_event.get("http_method"),
                "http_status": parsed_event.get("http_status"),
                "geo": geo,
            },
        }
    )

    block_message = None
    protection = None
    if event_category == "authentication" and not parsed_event.get("success"):
        block_message = await apply_auto_blocking(client_ip)
    elif event_category == "web_security":
        protection = await apply_web_protection(client_ip, attack_type)
        if protection:
            block_message = protection["message"]

    return {
        "success": True,
        "data": attempt_data,
        "blocked_message": block_message,
        "suppressed": False,
        "protection": protection,
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/stats")
async def get_stats(event_category: str | None = None):
    return {
        "success": True,
        "data": db.get_stats(event_category=event_category),
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/attempts")
async def get_attempts(
    limit: int = 100,
    offset: int = 0,
    username: str | None = None,
    ip_address: str | None = None,
    attack_type: str | None = None,
    threat_level: str | None = None,
    minutes: int | None = None,
    event_category: str | None = None,
):
    safe_limit = max(1, min(limit, 500))
    safe_offset = max(0, offset)
    attempts = db.get_recent_attempts(
        safe_limit,
        safe_offset,
        username=username,
        ip_address=ip_address,
        attack_type=attack_type,
        threat_level=threat_level,
        minutes=minutes,
        event_category=event_category,
    )
    total_count = db.get_attempts_count(
        username=username,
        ip_address=ip_address,
        attack_type=attack_type,
        threat_level=threat_level,
        minutes=minutes,
        event_category=event_category,
    )
    return {
        "success": True,
        "data": attempts,
        "count": len(attempts),
        "total_count": total_count,
        "limit": safe_limit,
        "offset": safe_offset,
        "filters": {
            "username": (username or "").strip() or None,
            "ip_address": (ip_address or "").strip() or None,
            "attack_type": (attack_type or "").strip() or None,
            "threat_level": (threat_level or "").strip() or None,
            "minutes": minutes,
            "event_category": (event_category or "").strip() or None,
        },
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/attack-map")
async def get_attack_map(limit: int = 200):
    attempts = db.get_geo_attempts(limit)
    return {
        "success": True,
        "data": attempts,
        "count": len(attempts),
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/blocked-ips")
async def get_blocked_ips():
    blocked_ips = db.get_blocked_ips()
    return {
        "success": True,
        "data": blocked_ips,
        "count": len(blocked_ips),
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/chart_data")
async def get_chart_data(event_category: str | None = None):
    stats = db.get_stats(event_category=event_category)
    attack_types = db.get_attack_type_breakdown(event_category=event_category)
    return {
        "success": True,
        "data": {
            "total": {
                "successful": stats["successful"],
                "failed": stats["failed"],
                "total": stats["total_attempts"],
            },
            "attack_types": attack_types,
        },
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/analytics/summary")
async def get_analytics_summary(limit: int = 8, event_category: str | None = None):
    return {
        "success": True,
        "data": build_analytics_summary(limit, event_category=event_category),
        "timestamp": datetime.now().isoformat(),
    }


@app.websocket("/ws/monitor")
async def websocket_monitor(websocket: WebSocket):
    await manager.connect(websocket)

    try:
        current_stats = db.get_stats()
        await manager.send_personal_message(
            {
                "type": "init",
                "data": {
                    "stats": current_stats,
                    "recent_attempts": db.get_recent_attempts(20),
                    "chart_data": {
                        "total": {
                            "successful": current_stats["successful"],
                            "failed": current_stats["failed"],
                            "total": current_stats["total_attempts"],
                        },
                        "attack_types": db.get_attack_type_breakdown(),
                    },
                    "analytics_summary": build_analytics_summary(),
                },
                "timestamp": datetime.now().isoformat(),
            },
            websocket,
        )

        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=60.0)
                normalized = data.strip().lower()

                if normalized == "ping":
                    await manager.send_personal_message(
                        {"type": "pong", "timestamp": datetime.now().isoformat()},
                        websocket,
                    )
                elif normalized == "get_stats":
                    await manager.send_personal_message(
                        {
                            "type": "stats_update",
                            "data": db.get_stats(),
                            "timestamp": datetime.now().isoformat(),
                        },
                        websocket,
                    )
            except asyncio.TimeoutError:
                try:
                    await manager.send_personal_message(
                        {"type": "keep_alive", "timestamp": datetime.now().isoformat()},
                        websocket,
                    )
                except Exception:
                    break

    except WebSocketDisconnect:
        logger.info("WS DISCONNECT client closed connection")
    except Exception as exc:
        logger.error("WS ERROR: %s", exc)
    finally:
        manager.disconnect(websocket)


@app.get("/")
async def root():
    return {
        "service": "API мониторинга событий безопасности Cyber Vis",
        "version": "2.0",
        "endpoints": {
            "login": "POST /api/auth/login",
            "event_ingest": "POST /api/events/ingest",
            "stats": "GET /api/stats",
            "attempts": "GET /api/attempts",
            "attack_map": "GET /api/attack-map",
            "chart_data": "GET /api/chart_data",
            "analytics_summary": "GET /api/analytics/summary",
            "websocket": "WS /ws/monitor",
        },
        "demo_users": list(RAW_USERS.keys()),
    }


if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level="info",
        ws_ping_interval=20,
        ws_ping_timeout=30,
    )
