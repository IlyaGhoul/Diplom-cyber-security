from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient


PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from database import LoginDatabase  # noqa: E402
from log_parser import parse_security_event  # noqa: E402
import server  # noqa: E402


def geo_stub(ip_address: str, country_hint: str | None = None) -> dict[str, object]:
    return {
        "country": "Неизвестно",
        "city": None,
        "latitude": None,
        "longitude": None,
        "country_code": country_hint,
        "confidence": "fallback",
        "verification": {
            "status": "fallback",
            "sources_checked": 0,
            "matched_sources": 0,
            "providers": [],
        },
    }


class AccessLogParserTests(unittest.TestCase):
    def test_parse_nginx_access_line(self):
        line = (
            '203.0.113.10 - - [03/May/2026:17:20:00 +0500] '
            '"GET /.git/config HTTP/1.1" 404 153 "-" "curl/8.7.1"'
        )

        parsed = parse_security_event(line, log_source="nginx_access", source_host="demo-web")

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["ip_address"], "203.0.113.10")
        self.assertEqual(parsed["request_path"], "/.git/config")
        self.assertEqual(parsed["http_method"], "GET")
        self.assertEqual(parsed["http_status"], 404)
        self.assertEqual(parsed["event_category"], "web_security")
        self.assertEqual(parsed["log_source"], "nginx_access")
        self.assertEqual(parsed["source_host"], "demo-web")


class DetectionRuleTests(unittest.TestCase):
    def test_classify_attempt_marks_account_targeting(self):
        attack_type, threat_level = server.classify_attempt(
            False,
            failure_context={
                "total_failures": 1,
                "usernames": [],
                "unknown_user_failures": 0,
            },
            account_context={
                "total_failures": 4,
                "unique_ips": 4,
                "ip_addresses": [
                    "198.51.100.10",
                    "198.51.100.11",
                    "198.51.100.12",
                    "198.51.100.13",
                ],
            },
            username="ilya",
            current_ip="198.51.100.14",
            reason="Неверный пароль",
        )

        self.assertEqual(attack_type, "account_targeting")
        self.assertEqual(threat_level, "high")


class DatabaseFilterTests(unittest.TestCase):
    def test_recent_attempts_apply_filters_and_pagination(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db = LoginDatabase(str(Path(temp_dir) / "filters.sqlite"))
            db.add_attempt(
                username="ilya",
                ip_address="198.51.100.20",
                client_type="test",
                success=False,
                reason="Неверный пароль",
                attack_type="account_targeting",
                threat_level="high",
                log_source="linux_auth",
                source_host="demo-linux",
                service_name="sshd",
                event_category="authentication",
                ingest_method="log_watcher",
            )
            db.add_attempt(
                username="admin",
                ip_address="203.0.113.77",
                client_type="test",
                success=False,
                reason="HTTP GET /remote/login -> 401",
                attack_type="service_probe",
                threat_level="medium",
                log_source="nginx_access",
                source_host="demo-web",
                service_name="nginx",
                event_category="web_security",
                ingest_method="log_watcher",
            )

            filtered = db.get_recent_attempts(
                limit=10,
                offset=0,
                username="ilya",
                attack_type="account_targeting",
                threat_level="high",
                minutes=60,
            )
            total_count = db.get_attempts_count(
                username="ilya",
                attack_type="account_targeting",
                threat_level="high",
                minutes=60,
            )

            self.assertEqual(len(filtered), 1)
            self.assertEqual(total_count, 1)
            self.assertEqual(filtered[0]["username"], "ilya")
            self.assertEqual(filtered[0]["attack_type"], "account_targeting")


class ApiIngestTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_db = LoginDatabase(str(Path(self.temp_dir.name) / "api.sqlite"))
        self.original_db = server.db
        server.db = self.temp_db
        self.geo_patch = patch.object(server, "get_geo_by_ip", side_effect=geo_stub)
        self.geo_patch.start()
        self.client = TestClient(server.app)

    def tearDown(self):
        self.client.close()
        self.geo_patch.stop()
        server.db = self.original_db
        self.temp_dir.cleanup()

    def test_ingest_access_log_persists_web_event(self):
        payload = {
            "raw_message": (
                '203.0.113.10 - - [03/May/2026:17:20:00 +0500] '
                '"GET /.git/config HTTP/1.1" 404 153 "-" "curl/8.7.1"'
            ),
            "log_source": "nginx_access",
            "source_host": "demo-web",
            "service_name": "nginx",
            "ingest_method": "log_watcher",
        }

        response = self.client.post("/api/events/ingest", json=payload)

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["success"])
        self.assertEqual(body["data"]["ip_address"], "203.0.113.10")
        self.assertEqual(body["data"]["attack_type"], "path_scanning")
        self.assertEqual(body["data"]["threat_level"], "high")
        self.assertEqual(body["data"]["log_source"], "nginx_access")
        self.assertEqual(body["data"]["source_host"], "demo-web")
        self.assertEqual(body["data"]["ingest_method"], "log_watcher")


if __name__ == "__main__":
    unittest.main()
