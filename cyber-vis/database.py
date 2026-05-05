import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta


for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


ATTACK_TYPE_LABELS = {
    "successful_login": "Успешный вход",
    "failed_login": "Ошибка авторизации",
    "brute_force": "Перебор паролей",
    "password_spraying": "Распыление паролей",
    "account_enumeration": "Перебор пользователей",
    "suspicious_success": "Подозрительный успешный вход",
    "path_scanning": "Сканирование путей",
    "suspicious_404_burst": "Всплеск 404",
    "high_request_rate": "Всплеск запросов",
    "service_probe": "Проверка сервисов",
}


ATTACK_TYPE_LABELS["web_request"] = "Веб-запрос"
ATTACK_TYPE_LABELS["account_targeting"] = "Атака на учетную запись"


class LoginDatabase:
    """SQLite-хранилище для событий безопасности и визуализации атак."""

    def __init__(self, db_path=None):
        self.db_path = db_path or os.environ.get("CYBER_VIS_DB_PATH") or "login_attempts.db"
        self.init_database()

    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_database(self):
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    ip_address TEXT,
                    country TEXT,
                    city TEXT,
                    latitude REAL,
                    longitude REAL,
                    attack_type TEXT,
                    threat_level TEXT,
                    client_type TEXT,
                    success BOOLEAN NOT NULL,
                    reason TEXT,
                    attempt_time TEXT DEFAULT CURRENT_TIMESTAMP,
                    user_agent TEXT,
                    metadata TEXT,
                    log_source TEXT,
                    source_host TEXT,
                    service_name TEXT,
                    event_category TEXT,
                    raw_message TEXT,
                    ingest_method TEXT,
                    event_id TEXT
                )
                """
            )

            for column_definition in (
                "country TEXT",
                "city TEXT",
                "latitude REAL",
                "longitude REAL",
                "attack_type TEXT",
                "threat_level TEXT",
                "log_source TEXT",
                "source_host TEXT",
                "service_name TEXT",
                "event_category TEXT",
                "raw_message TEXT",
                "ingest_method TEXT",
                "event_id TEXT",
            ):
                try:
                    cursor.execute(f"ALTER TABLE login_attempts ADD COLUMN {column_definition}")
                except sqlite3.OperationalError:
                    pass

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_blocks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    reason TEXT,
                    blocked_until TEXT,
                    is_permanent BOOLEAN DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            for statement in (
                "CREATE INDEX IF NOT EXISTS idx_attempt_time ON login_attempts(attempt_time DESC)",
                "CREATE INDEX IF NOT EXISTS idx_attempt_ip ON login_attempts(ip_address)",
                "CREATE INDEX IF NOT EXISTS idx_attempt_attack_type ON login_attempts(attack_type)",
                "CREATE INDEX IF NOT EXISTS idx_attempt_log_source ON login_attempts(log_source)",
                "CREATE INDEX IF NOT EXISTS idx_attempt_source_host ON login_attempts(source_host)",
                "CREATE INDEX IF NOT EXISTS idx_ip_blocks_address ON ip_blocks(ip_address)",
            ):
                cursor.execute(statement)

            conn.commit()

    def add_attempt(
        self,
        username,
        ip_address,
        client_type,
        success,
        reason="",
        user_agent="",
        metadata=None,
        country=None,
        city=None,
        latitude=None,
        longitude=None,
        attack_type="login_attempt",
        threat_level="low",
        log_source="api_login",
        source_host=None,
        service_name=None,
        event_category="authentication",
        raw_message=None,
        ingest_method="api",
        event_id=None,
        attempt_time=None,
    ):
        with self._connect() as conn:
            cursor = conn.cursor()
            current_time = attempt_time or datetime.now().isoformat()
            cursor.execute(
                """
                INSERT INTO login_attempts (
                    username,
                    ip_address,
                    country,
                    city,
                    latitude,
                    longitude,
                    attack_type,
                    threat_level,
                    client_type,
                    success,
                    reason,
                    user_agent,
                    metadata,
                    attempt_time,
                    log_source,
                    source_host,
                    service_name,
                    event_category,
                    raw_message,
                    ingest_method,
                    event_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    username,
                    ip_address,
                    country,
                    city,
                    latitude,
                    longitude,
                    attack_type,
                    threat_level,
                    client_type,
                    int(success),
                    reason,
                    user_agent,
                    json.dumps(metadata, ensure_ascii=False) if metadata else None,
                    current_time,
                    log_source,
                    source_host,
                    service_name,
                    event_category,
                    raw_message,
                    ingest_method,
                    event_id,
                ),
            )
            conn.commit()
            return cursor.lastrowid

    def _build_attempt_filters(
        self,
        username=None,
        ip_address=None,
        attack_type=None,
        threat_level=None,
        minutes=None,
        event_category=None,
    ):
        clauses = []
        values = []

        normalized_username = (username or "").strip()
        if normalized_username:
            clauses.append("LOWER(COALESCE(username, '')) LIKE ?")
            values.append(f"%{normalized_username.lower()}%")

        normalized_ip = (ip_address or "").strip()
        if normalized_ip:
            clauses.append("LOWER(COALESCE(ip_address, '')) LIKE ?")
            values.append(f"%{normalized_ip.lower()}%")

        normalized_attack_type = (attack_type or "").strip()
        if normalized_attack_type:
            clauses.append("COALESCE(attack_type, '') = ?")
            values.append(normalized_attack_type)

        normalized_threat_level = (threat_level or "").strip()
        if normalized_threat_level:
            clauses.append("LOWER(COALESCE(threat_level, '')) = ?")
            values.append(normalized_threat_level.lower())

        normalized_event_category = (event_category or "").strip()
        if normalized_event_category:
            clauses.append("LOWER(COALESCE(event_category, '')) = ?")
            values.append(normalized_event_category.lower())

        if minutes is not None:
            try:
                safe_minutes = max(1, int(minutes))
            except (TypeError, ValueError):
                safe_minutes = None

            if safe_minutes is not None:
                threshold = (datetime.now() - timedelta(minutes=safe_minutes)).isoformat()
                clauses.append("attempt_time >= ?")
                values.append(threshold)

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, values

    def get_recent_attempts(
        self,
        limit=100,
        offset=0,
        username=None,
        ip_address=None,
        attack_type=None,
        threat_level=None,
        minutes=None,
        event_category=None,
    ):
        where_sql, values = self._build_attempt_filters(
            username=username,
            ip_address=ip_address,
            attack_type=attack_type,
            threat_level=threat_level,
            minutes=minutes,
            event_category=event_category,
        )
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT *
                FROM login_attempts
                {where_sql}
                ORDER BY attempt_time DESC
                LIMIT ?
                OFFSET ?
                """,
                (*values, limit, offset),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_attempts_count(
        self,
        username=None,
        ip_address=None,
        attack_type=None,
        threat_level=None,
        minutes=None,
        event_category=None,
    ):
        where_sql, values = self._build_attempt_filters(
            username=username,
            ip_address=ip_address,
            attack_type=attack_type,
            threat_level=threat_level,
            minutes=minutes,
            event_category=event_category,
        )
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT COUNT(*) FROM login_attempts{where_sql}",
                values,
            )
            row = cursor.fetchone()
            return row[0] if row else 0

    def get_geo_attempts(self, limit=200):
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    id,
                    username,
                    ip_address,
                    country,
                    city,
                    latitude,
                    longitude,
                    client_type,
                    success,
                    reason,
                    attack_type,
                    threat_level,
                    attempt_time,
                    log_source,
                    source_host,
                    service_name,
                    event_category,
                    event_id
                FROM login_attempts
                WHERE
                    (latitude IS NOT NULL AND longitude IS NOT NULL)
                    OR (
                        country IS NOT NULL
                        AND TRIM(country) NOT IN ('', 'Локальное', 'Неизвестно', 'Спорная геопривязка')
                    )
                ORDER BY attempt_time DESC
                LIMIT ?
                """,
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_attempts_missing_enrichment(self, limit=500):
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    id,
                    username,
                    ip_address,
                    country,
                    city,
                    latitude,
                    longitude,
                    metadata,
                    success,
                    attack_type,
                    threat_level,
                    attempt_time,
                    reason
                FROM login_attempts
                WHERE
                    country IS NULL
                    OR city IS NULL
                    OR attack_type IS NULL
                    OR threat_level IS NULL
                    OR metadata IS NULL
                    OR metadata NOT LIKE '%"confidence"%'
                ORDER BY attempt_time DESC
                LIMIT ?
                """,
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

    def update_attempt_fields(self, attempt_id: int, **fields):
        assignments = []
        values = []

        for field_name, field_value in fields.items():
            assignments.append(f"{field_name} = ?")
            if field_name == "metadata" and isinstance(field_value, (dict, list)):
                field_value = json.dumps(field_value, ensure_ascii=False)
            values.append(field_value)

        if not assignments:
            return False

        values.append(attempt_id)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                UPDATE login_attempts
                SET {", ".join(assignments)}
                WHERE id = ?
                """,
                values,
            )
            conn.commit()
            return cursor.rowcount > 0

    def get_failed_attempts_before(self, ip_address: str, attempt_time: str, minutes: int = 15) -> int:
        current_time = datetime.fromisoformat(attempt_time)
        time_threshold_iso = (current_time - timedelta(minutes=minutes)).isoformat()

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT COUNT(*)
                FROM login_attempts
                WHERE
                    ip_address = ?
                    AND success = 0
                    AND attempt_time >= ?
                    AND attempt_time < ?
                """,
                (ip_address, time_threshold_iso, attempt_time),
            )
            result = cursor.fetchone()
            return result[0] if result else 0

    def get_stats(self, event_category: str | None = None):
        normalized_event_category = (event_category or "").strip().lower()
        where_sql = ""
        values: list[object] = []
        if normalized_event_category:
            where_sql = " WHERE LOWER(COALESCE(event_category, '')) = ?"
            values.append(normalized_event_category)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT
                    COUNT(*) AS total_attempts,
                    SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS successful,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed,
                    COUNT(DISTINCT username) AS unique_users,
                    COUNT(DISTINCT ip_address) AS unique_ips,
                    COUNT(DISTINCT COALESCE(NULLIF(log_source, ''), 'api_login')) AS log_sources,
                    SUM(CASE WHEN threat_level IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_severity,
                    COUNT(DISTINCT CASE WHEN success = 0 THEN ip_address END) AS hostile_ips
                FROM login_attempts
                {where_sql}
                """,
                values,
            )
            row = cursor.fetchone()

            last_hour_where = f"{where_sql}{' AND' if where_sql else ' WHERE'} datetime(attempt_time) > datetime('now', '-1 hour')"
            cursor.execute(
                f"""
                SELECT COUNT(*)
                FROM login_attempts
                {last_hour_where}
                """,
                values,
            )
            last_hour = cursor.fetchone()[0]

            last_30_where = f"{where_sql}{' AND' if where_sql else ' WHERE'} datetime(attempt_time) > datetime('now', '-30 minutes')"
            cursor.execute(
                f"""
                SELECT COUNT(*)
                FROM login_attempts
                {last_30_where}
                """,
                values,
            )
            last_30_min = cursor.fetchone()[0]

            last_10_where = f"{where_sql}{' AND' if where_sql else ' WHERE'} datetime(attempt_time) > datetime('now', '-10 minutes')"
            cursor.execute(
                f"""
                SELECT COUNT(*)
                FROM login_attempts
                {last_10_where}
                """,
                values,
            )
            last_10_min = cursor.fetchone()[0]

            return {
                "total_attempts": row[0] or 0,
                "successful": row[1] or 0,
                "failed": row[2] or 0,
                "unique_users": row[3] or 0,
                "unique_ips": row[4] or 0,
                "log_sources": row[5] or 0,
                "high_severity": row[6] or 0,
                "hostile_ips": row[7] or 0,
                "last_hour": last_hour,
                "last_30_min": last_30_min,
                "last_10_min": last_10_min,
                "timestamp": datetime.now().isoformat(),
            }

    def get_attack_type_breakdown(self, event_category: str | None = None):
        normalized_event_category = (event_category or "").strip().lower()
        where_sql = ""
        values: list[object] = []
        if normalized_event_category:
            where_sql = " WHERE LOWER(COALESCE(event_category, '')) = ?"
            values.append(normalized_event_category)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT COALESCE(attack_type, 'unknown') AS attack_type, COUNT(*) AS total
                FROM login_attempts
                {where_sql}
                GROUP BY COALESCE(attack_type, 'unknown')
                ORDER BY total DESC
                """,
                values,
            )
            rows = cursor.fetchall()
            return [
                {
                    "key": attack_type,
                    "label": ATTACK_TYPE_LABELS.get(attack_type, attack_type),
                    "count": total,
                }
                for attack_type, total in rows
            ]

    def get_severity_breakdown(self, event_category: str | None = None):
        normalized_event_category = (event_category or "").strip().lower()
        where_sql = ""
        values: list[object] = []
        if normalized_event_category:
            where_sql = " WHERE LOWER(COALESCE(event_category, '')) = ?"
            values.append(normalized_event_category)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT COALESCE(threat_level, 'unknown') AS threat_level, COUNT(*) AS total
                FROM login_attempts
                {where_sql}
                GROUP BY COALESCE(threat_level, 'unknown')
                ORDER BY
                    CASE COALESCE(threat_level, 'unknown')
                        WHEN 'critical' THEN 1
                        WHEN 'high' THEN 2
                        WHEN 'medium' THEN 3
                        WHEN 'low' THEN 4
                        ELSE 5
                    END,
                    total DESC
                """,
                values,
            )
            return [
                {"key": threat_level, "count": total}
                for threat_level, total in cursor.fetchall()
            ]

    def get_log_source_breakdown(self, limit: int = 10, event_category: str | None = None):
        normalized_event_category = (event_category or "").strip().lower()
        where_sql = ""
        values: list[object] = []
        if normalized_event_category:
            where_sql = " WHERE LOWER(COALESCE(event_category, '')) = ?"
            values.append(normalized_event_category)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT COALESCE(NULLIF(TRIM(log_source), ''), 'api_login') AS log_source, COUNT(*) AS total
                FROM login_attempts
                {where_sql}
                GROUP BY COALESCE(NULLIF(TRIM(log_source), ''), 'api_login')
                ORDER BY total DESC, log_source ASC
                LIMIT ?
                """,
                (*values, limit),
            )
            return [
                {"source": log_source, "count": total}
                for log_source, total in cursor.fetchall()
            ]

    def get_top_attacker_ips(self, limit: int = 10):
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    ip_address,
                    COALESCE(country, 'Неизвестно') AS country,
                    city,
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed_events,
                    COUNT(DISTINCT CASE WHEN TRIM(COALESCE(username, '')) <> '' THEN username END) AS targeted_accounts,
                    SUM(CASE WHEN threat_level IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_severity_events,
                    MAX(attempt_time) AS last_seen
                FROM login_attempts
                WHERE COALESCE(TRIM(ip_address), '') <> ''
                GROUP BY ip_address, country, city
                ORDER BY failed_events DESC, high_severity_events DESC, total_events DESC, last_seen DESC
                LIMIT ?
                """,
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_top_targeted_accounts(self, limit: int = 10):
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    username,
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed_events,
                    SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS successful_events,
                    COUNT(DISTINCT CASE WHEN TRIM(COALESCE(ip_address, '')) <> '' THEN ip_address END) AS source_ips,
                    MAX(attempt_time) AS last_seen
                FROM login_attempts
                WHERE COALESCE(TRIM(username), '') <> ''
                GROUP BY username
                ORDER BY failed_events DESC, total_events DESC, last_seen DESC
                LIMIT ?
                """,
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_top_attacker_ips(self, limit: int = 10, event_category: str | None = None):
        where_clauses = ["COALESCE(TRIM(ip_address), '') <> ''"]
        values: list[object] = []
        normalized_event_category = (event_category or "").strip().lower()
        if normalized_event_category:
            where_clauses.append("LOWER(COALESCE(event_category, '')) = ?")
            values.append(normalized_event_category)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT
                    ip_address,
                    COALESCE(country, 'Неизвестно') AS country,
                    city,
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed_events,
                    COUNT(DISTINCT CASE WHEN TRIM(COALESCE(username, '')) <> '' THEN username END) AS targeted_accounts,
                    SUM(CASE WHEN threat_level IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_severity_events,
                    MAX(attempt_time) AS last_seen
                FROM login_attempts
                WHERE {" AND ".join(where_clauses)}
                GROUP BY ip_address, country, city
                ORDER BY failed_events DESC, high_severity_events DESC, total_events DESC, last_seen DESC
                LIMIT ?
                """,
                (*values, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_top_targeted_accounts(self, limit: int = 10, event_category: str | None = None):
        where_clauses = ["COALESCE(TRIM(username), '') <> ''"]
        values: list[object] = []
        normalized_event_category = (event_category or "").strip().lower()
        if normalized_event_category:
            where_clauses.append("LOWER(COALESCE(event_category, '')) = ?")
            values.append(normalized_event_category)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT
                    username,
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed_events,
                    SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS successful_events,
                    COUNT(DISTINCT CASE WHEN TRIM(COALESCE(ip_address, '')) <> '' THEN ip_address END) AS source_ips,
                    MAX(attempt_time) AS last_seen
                FROM login_attempts
                WHERE {" AND ".join(where_clauses)}
                GROUP BY username
                ORDER BY failed_events DESC, total_events DESC, last_seen DESC
                LIMIT ?
                """,
                (*values, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_failed_attempts_count(self, ip_address: str, minutes: int = 15) -> int:
        time_threshold_iso = (datetime.now() - timedelta(minutes=minutes)).isoformat()

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT COUNT(*)
                FROM login_attempts
                WHERE
                    ip_address = ?
                    AND success = 0
                    AND attempt_time >= ?
                """,
                (ip_address, time_threshold_iso),
            )
            result = cursor.fetchone()
            return result[0] if result else 0

    def get_failure_context(self, ip_address: str, minutes: int = 15):
        time_threshold_iso = (datetime.now() - timedelta(minutes=minutes)).isoformat()

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    COUNT(*) AS total_failures,
                    COUNT(DISTINCT CASE WHEN TRIM(COALESCE(username, '')) <> '' THEN username END) AS unique_usernames,
                    GROUP_CONCAT(DISTINCT CASE WHEN TRIM(COALESCE(username, '')) <> '' THEN username END) AS usernames_csv,
                    SUM(
                        CASE
                            WHEN LOWER(COALESCE(reason, '')) LIKE '%пользователь не найден%'
                                OR LOWER(COALESCE(reason, '')) LIKE '%invalid user%'
                                OR LOWER(COALESCE(reason, '')) LIKE '%unknown user%'
                                OR LOWER(COALESCE(reason, '')) LIKE '%not found%'
                            THEN 1
                            ELSE 0
                        END
                    ) AS unknown_user_failures
                FROM login_attempts
                WHERE
                    ip_address = ?
                    AND success = 0
                    AND attempt_time >= ?
                """,
                (ip_address, time_threshold_iso),
            )
            row = cursor.fetchone()
            usernames = []
            if row[2]:
                usernames = [username for username in row[2].split(",") if username]
            return {
                "total_failures": row[0] or 0,
                "unique_usernames": row[1] or 0,
                "usernames": usernames,
                "unknown_user_failures": row[3] or 0,
            }

    def get_account_failure_context(self, username: str, minutes: int = 15):
        normalized_username = (username or "").strip()
        if not normalized_username:
            return {
                "total_failures": 0,
                "unique_ips": 0,
                "ip_addresses": [],
            }

        time_threshold_iso = (datetime.now() - timedelta(minutes=minutes)).isoformat()

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    COUNT(*) AS total_failures,
                    COUNT(DISTINCT CASE WHEN TRIM(COALESCE(ip_address, '')) <> '' THEN ip_address END) AS unique_ips,
                    GROUP_CONCAT(DISTINCT CASE WHEN TRIM(COALESCE(ip_address, '')) <> '' THEN ip_address END) AS ip_addresses_csv
                FROM login_attempts
                WHERE
                    LOWER(COALESCE(username, '')) = LOWER(?)
                    AND success = 0
                    AND attempt_time >= ?
                """,
                (normalized_username, time_threshold_iso),
            )
            row = cursor.fetchone()
            ip_addresses = []
            if row and row[2]:
                ip_addresses = [ip for ip in row[2].split(",") if ip]
            return {
                "total_failures": row[0] or 0,
                "unique_ips": row[1] or 0,
                "ip_addresses": ip_addresses,
            }

    def get_security_event_count(
        self,
        ip_address: str,
        minutes: int = 15,
        attack_type: str | None = None,
        event_category: str | None = None,
    ) -> int:
        if not ip_address:
            return 0

        time_threshold_iso = (datetime.now() - timedelta(minutes=minutes)).isoformat()
        clauses = [
            "ip_address = ?",
            "attempt_time >= ?",
        ]
        values: list[object] = [ip_address, time_threshold_iso]

        normalized_attack_type = (attack_type or "").strip()
        if normalized_attack_type:
            clauses.append("COALESCE(attack_type, '') = ?")
            values.append(normalized_attack_type)

        normalized_event_category = (event_category or "").strip().lower()
        if normalized_event_category:
            clauses.append("LOWER(COALESCE(event_category, '')) = ?")
            values.append(normalized_event_category)

        where_sql = " AND ".join(clauses)

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT COUNT(*)
                FROM login_attempts
                WHERE {where_sql}
                """,
                values,
            )
            result = cursor.fetchone()
            return result[0] if result else 0

    def add_ip_block(self, ip_address: str, reason: str, duration_minutes: int = None, is_permanent: bool = False) -> bool:
        blocked_until = None
        if not is_permanent and duration_minutes:
            blocked_until = (datetime.now() + timedelta(minutes=duration_minutes)).isoformat()

        with self._connect() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    """
                    INSERT OR REPLACE INTO ip_blocks (ip_address, reason, blocked_until, is_permanent)
                    VALUES (?, ?, ?, ?)
                    """,
                    (ip_address, reason, blocked_until, int(is_permanent)),
                )
                conn.commit()
                return True
            except sqlite3.DatabaseError:
                return False

    def _attach_block_runtime_fields(self, row_dict: dict) -> dict:
        item = dict(row_dict)
        if item.get("is_permanent"):
            item["seconds_remaining"] = None
            return item

        blocked_until = item.get("blocked_until")
        if blocked_until:
            try:
                blocked_until_dt = datetime.fromisoformat(blocked_until)
                item["seconds_remaining"] = max(0, int((blocked_until_dt - datetime.now()).total_seconds()))
            except ValueError:
                item["seconds_remaining"] = None
        else:
            item["seconds_remaining"] = None

        return item

    def is_ip_blocked(self, ip_address: str) -> tuple[bool, str | None]:
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT reason, blocked_until, is_permanent
                FROM ip_blocks
                WHERE ip_address = ?
                """,
                (ip_address,),
            )
            result = cursor.fetchone()

            if not result:
                return False, None

            reason, blocked_until, is_permanent = result

            if is_permanent:
                return True, f"🚫 Постоянная блокировка: {reason}"

            if blocked_until:
                blocked_until_dt = datetime.fromisoformat(blocked_until)
                if datetime.now() < blocked_until_dt:
                    remaining = blocked_until_dt - datetime.now()
                    minutes = max(1, int(remaining.total_seconds() / 60))
                    return True, f"⏱️ IP заблокирован на {minutes} мин: {reason}"

                cursor.execute("DELETE FROM ip_blocks WHERE ip_address = ?", (ip_address,))
                conn.commit()

            return False, None

    def get_blocked_ips(self) -> list:
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                DELETE FROM ip_blocks
                WHERE is_permanent = 0 AND blocked_until < ?
                """,
                (datetime.now().isoformat(),),
            )
            conn.commit()

            cursor.execute("SELECT * FROM ip_blocks ORDER BY created_at DESC")
            return [self._attach_block_runtime_fields(dict(row)) for row in cursor.fetchall()]

    def get_blocked_ip(self, ip_address: str):
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT *
                FROM ip_blocks
                WHERE ip_address = ?
                """,
                (ip_address,),
            )
            row = cursor.fetchone()
            return self._attach_block_runtime_fields(dict(row)) if row else None


db = LoginDatabase()
