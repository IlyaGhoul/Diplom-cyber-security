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


class AuthLogParserTests(unittest.TestCase):
    def test_parse_linux_failed_auth_line(self):
        line = (
            "May 03 17:20:00 demo-linux sshd[4512]: Failed password for "
            "ilya from 203.0.113.10 port 51122 ssh2"
        )

        parsed = parse_security_event(line, log_source="linux_auth", source_host="demo-linux")

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["username"], "ilya")
        self.assertEqual(parsed["ip_address"], "203.0.113.10")
        self.assertEqual(parsed["event_category"], "authentication")
        self.assertEqual(parsed["log_source"], "linux_auth")
        self.assertEqual(parsed["source_host"], "demo-linux")
        self.assertFalse(parsed["success"])


class DetectionRuleTests(unittest.TestCase):
    def test_classify_attempt_marks_bruteforce(self):
        attack_type, threat_level = server.classify_attempt(
            False,
            failure_context={
                "total_failures": 2,
                "usernames": ["ilya"],
                "unknown_user_failures": 0,
            },
            account_context={
                "total_failures": 2,
                "unique_ips": 1,
                "ip_addresses": ["198.51.100.10"],
            },
            username="ilya",
            reason="Неверный пароль",
        )

        self.assertEqual(attack_type, "brute_force")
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
                attack_type="brute_force",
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
                success=True,
                reason="Успешная авторизация",
                attack_type="successful_login",
                threat_level="low",
                log_source="api_login",
                source_host="desktop",
                service_name="desktop_client",
                event_category="authentication",
                ingest_method="api",
            )

            filtered = db.get_recent_attempts(
                limit=10,
                offset=0,
                username="ilya",
                attack_type="brute_force",
                threat_level="high",
                minutes=60,
                event_category="authentication",
            )
            total_count = db.get_attempts_count(
                username="ilya",
                attack_type="brute_force",
                threat_level="high",
                minutes=60,
                event_category="authentication",
            )

            self.assertEqual(len(filtered), 1)
            self.assertEqual(total_count, 1)
            self.assertEqual(filtered[0]["username"], "ilya")
            self.assertEqual(filtered[0]["attack_type"], "brute_force")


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

    def test_ingest_auth_log_persists_authentication_event(self):
        payload = {
            "raw_message": (
                "May 03 17:20:00 demo-linux sshd[4512]: Failed password for "
                "ilya from 203.0.113.10 port 51122 ssh2"
            ),
            "log_source": "linux_auth",
            "source_host": "demo-linux",
            "service_name": "sshd",
            "ingest_method": "log_watcher",
        }

        response = self.client.post("/api/events/ingest", json=payload)

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["success"])
        self.assertEqual(body["data"]["ip_address"], "203.0.113.10")
        self.assertEqual(body["data"]["attack_type"], "failed_login")
        self.assertEqual(body["data"]["threat_level"], "medium")
        self.assertEqual(body["data"]["log_source"], "linux_auth")
        self.assertEqual(body["data"]["source_host"], "demo-linux")
        self.assertEqual(body["data"]["ingest_method"], "log_watcher")


if __name__ == "__main__":
    unittest.main()
