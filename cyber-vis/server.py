"""FastAPI server with WebSocket monitoring for Cyber Vis."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
import sqlite3
import sys
import time
from datetime import datetime
from typing import Optional

import requests
import uvicorn
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from database import db

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


app = FastAPI(title="Login Monitor API", version="1.0")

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


class LoginRequest(BaseModel):
    username: str
    password: str
    client_type: str = "desktop"
    user_agent: Optional[str] = "unknown"
    ip_address: Optional[str] = None


class LoginResponse(BaseModel):
    success: bool
    message: str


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
    }


def get_geo_by_ip(ip_address: str) -> dict[str, object]:
    """Resolve country/city/coordinates for a public IP."""
    fallback = build_geo_fallback(ip_address)

    if not ip_address or not is_public_ip(ip_address):
        return fallback

    try:
        response = requests.get(f"https://ipwhois.app/json/{ip_address}", timeout=2)
        if response.ok:
            data = response.json()
            if data.get("success") is False:
                return fallback
            return {
                "country": data.get("country") or fallback["country"],
                "city": data.get("city"),
                "latitude": _to_float(data.get("latitude")),
                "longitude": _to_float(data.get("longitude")),
            }
    except Exception as exc:
        logger.warning("Geo lookup failed for %s: %s", ip_address, exc)

    return fallback


def classify_attempt(success: bool, failed_attempts_before: int) -> tuple[str, str]:
    if success:
        return "successful_login", "low"
    if failed_attempts_before >= 2:
        return "brute_force", "high"
    return "failed_login", "medium"


def fetch_attempt_row(attempt_id: int) -> dict:
    with sqlite3.connect(db.db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM login_attempts WHERE id = ?", (attempt_id,))
        row = cursor.fetchone()
        return dict(row) if row else {}


async def backfill_attempt_enrichment(limit: int = 500) -> int:
    """Fill missing geo/classification fields for existing SQLite rows."""
    attempts = await asyncio.to_thread(db.get_attempts_missing_enrichment, limit)
    if not attempts:
        return 0

    updated_count = 0
    geo_cache: dict[str, dict[str, object]] = {}

    for attempt in attempts:
        ip_address = attempt.get("ip_address") or ""
        updates: dict[str, object] = {}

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
        else:
            needs_geo = any(
                attempt.get(field_name) is None
                for field_name in ("country", "city", "latitude", "longitude")
            )
            if needs_geo:
                if ip_address not in geo_cache:
                    geo_cache[ip_address] = await asyncio.to_thread(get_geo_by_ip, ip_address)
                geo = geo_cache[ip_address]
                for field_name in ("country", "city", "latitude", "longitude"):
                    if geo.get(field_name) is not None and attempt.get(field_name) is None:
                        updates[field_name] = geo[field_name]

        if not attempt.get("attack_type") or not attempt.get("threat_level"):
            failed_attempts_before = 0
            if not bool(attempt.get("success")) and attempt.get("attempt_time"):
                failed_attempts_before = await asyncio.to_thread(
                    db.get_failed_attempts_before,
                    ip_address,
                    attempt["attempt_time"],
                    15,
                )
            attack_type, threat_level = classify_attempt(bool(attempt.get("success")), failed_attempts_before)
            if not attempt.get("attack_type"):
                updates["attack_type"] = attack_type
            if not attempt.get("threat_level"):
                updates["threat_level"] = threat_level

        if updates:
            updated = await asyncio.to_thread(db.update_attempt_fields, attempt["id"], **updates)
            if updated:
                updated_count += 1

    return updated_count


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

    failed_attempts_before = 0 if is_valid else db.get_failed_attempts_count(client_ip, minutes=15)
    attack_type, threat_level = classify_attempt(is_valid, failed_attempts_before)
    geo = await asyncio.to_thread(get_geo_by_ip, client_ip)

    attempt_id = db.add_attempt(
        username=request.username,
        ip_address=client_ip,
        client_type=request.client_type,
        success=is_valid,
        reason=reason,
        user_agent=request.user_agent,
        country=geo["country"],
        city=geo["city"],
        latitude=geo["latitude"],
        longitude=geo["longitude"],
        attack_type=attack_type,
        threat_level=threat_level,
        metadata={
            "timestamp": datetime.now().isoformat(),
            "client_info": {
                "type": request.client_type,
                "user_agent": request.user_agent,
                "ip_address": client_ip,
            },
            "geo": geo,
            "attack_type": attack_type,
            "threat_level": threat_level,
        },
    )

    if not is_valid:
        failed_count_15min = db.get_failed_attempts_count(client_ip, minutes=15)
        failed_count_60min = db.get_failed_attempts_count(client_ip, minutes=60)

        if failed_count_15min >= 3:
            db.add_ip_block(
                client_ip,
                reason="Слишком много неудачных попыток (3+ за 15 мин)",
                duration_minutes=10,
                is_permanent=False,
            )
            await manager.broadcast(
                {
                    "type": "ip_blocked",
                    "data": {"ip_address": client_ip, "reason": "3+ ошибки за 15 минут"},
                    "timestamp": datetime.now().isoformat(),
                }
            )
            return LoginResponse(
                success=False,
                message="⏱️ IP заблокирован на 10 минут из-за частых ошибок. Попробуйте позже.",
            )

        if failed_count_60min >= 10:
            db.add_ip_block(
                client_ip,
                reason="Слишком много неудачных попыток (10+ за час)",
                duration_minutes=24 * 60,
                is_permanent=False,
            )
            await manager.broadcast(
                {
                    "type": "ip_blocked",
                    "data": {"ip_address": client_ip, "reason": "10+ ошибок за час"},
                    "timestamp": datetime.now().isoformat(),
                }
            )
            return LoginResponse(
                success=False,
                message="⏱️ IP заблокирован на 24 часа из-за многочисленных ошибок.",
            )

    attempt_data = await asyncio.to_thread(fetch_attempt_row, attempt_id)
    if attempt_data:
        attempt_data["success"] = bool(attempt_data["success"])

    await manager.broadcast(
        {
            "type": "login_attempt",
            "data": attempt_data,
            "timestamp": datetime.now().isoformat(),
        }
    )

    return LoginResponse(success=is_valid, message=message)


@app.get("/api/stats")
async def get_stats():
    return {
        "success": True,
        "data": db.get_stats(),
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/attempts")
async def get_attempts(limit: int = 100):
    attempts = db.get_recent_attempts(limit)
    return {
        "success": True,
        "data": attempts,
        "count": len(attempts),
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
async def get_chart_data():
    with sqlite3.connect(db.db_path) as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                SELECT
                    COUNT(CASE WHEN success = 1 THEN 1 END) AS successful,
                    COUNT(CASE WHEN success = 0 THEN 1 END) AS failed
                FROM login_attempts
                """
            )
            row = cursor.fetchone()
            successful = row[0] or 0
            failed = row[1] or 0

            return {
                "success": True,
                "data": {
                    "total": {
                        "successful": successful,
                        "failed": failed,
                        "total": successful + failed,
                    }
                },
                "timestamp": datetime.now().isoformat(),
            }
        except Exception as exc:
            logger.error("Chart data error: %s", exc)
            return {
                "success": False,
                "error": str(exc),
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
                        }
                    },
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
        "service": "Login Monitor API",
        "version": "1.0",
        "endpoints": {
            "login": "POST /api/auth/login",
            "stats": "GET /api/stats",
            "attempts": "GET /api/attempts",
            "attack_map": "GET /api/attack-map",
            "chart_data": "GET /api/chart_data",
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
