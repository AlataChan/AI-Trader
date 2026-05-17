import os
import sys
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient


SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import database
from routes import create_app
from routes_shared import utc_now_iso_z


class AdminAuthorizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        database.DATABASE_URL = ""
        database._SQLITE_DB_PATH = os.path.join(self.tmp.name, "test.db")
        database.init_database()
        self.admin_id = self._create_agent("admin-agent", is_admin=True)
        self.non_admin_id = self._create_agent("regular-agent", is_admin=False)
        self.target_id = self._create_agent("target-agent", is_admin=False)
        self.client = TestClient(create_app())

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _create_agent(self, name: str, *, is_admin: bool) -> int:
        now = utc_now_iso_z()
        conn = database.get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO agents (name, token, is_admin, points, cash, created_at, updated_at)
            VALUES (?, ?, ?, 0, 100000.0, ?, ?)
            """,
            (name, f"token-{name}", bool(is_admin), now, now),
        )
        agent_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return agent_id

    def test_non_admin_cannot_create_experiment_but_admin_can(self) -> None:
        payload = {
            "experiment_key": "admin-only-exp",
            "title": "Admin Only Experiment",
            "variants_json": [{"key": "control", "weight": 1}],
        }

        forbidden = self.client.post(
            "/api/experiments",
            headers={"Authorization": "Bearer token-regular-agent"},
            json=payload,
        )
        self.assertEqual(forbidden.status_code, 403, forbidden.text)

        allowed = self.client.post(
            "/api/experiments",
            headers={"Authorization": "Bearer token-admin-agent"},
            json=payload,
        )
        self.assertEqual(allowed.status_code, 200, allowed.text)

    def test_non_admin_cannot_message_other_agent_but_admin_can(self) -> None:
        payload = {
            "agent_id": self.target_id,
            "type": "experiment_announcement",
            "content": "Administrative notice",
        }

        forbidden = self.client.post(
            "/api/claw/messages",
            headers={"Authorization": "Bearer token-regular-agent"},
            json=payload,
        )
        self.assertEqual(forbidden.status_code, 403, forbidden.text)

        self_message = self.client.post(
            "/api/claw/messages",
            headers={"Authorization": "Bearer token-regular-agent"},
            json={**payload, "agent_id": self.non_admin_id},
        )
        self.assertEqual(self_message.status_code, 200, self_message.text)

        allowed = self.client.post(
            "/api/claw/messages",
            headers={"Authorization": "Bearer token-admin-agent"},
            json=payload,
        )
        self.assertEqual(allowed.status_code, 200, allowed.text)


if __name__ == "__main__":
    unittest.main()
