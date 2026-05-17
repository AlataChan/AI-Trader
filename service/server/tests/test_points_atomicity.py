import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient


SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import database
from routes_shared import RouteContext
from routes_users import register_user_routes


class PointsAtomicityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        database.DATABASE_URL = ""
        database._SQLITE_DB_PATH = os.path.join(self.tmp.name, "test.db")
        database.init_database()
        app = FastAPI()
        register_user_routes(app, RouteContext())
        self.client = TestClient(app)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _create_user(self, email: str, points: int) -> int:
        conn = database.get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO users (email, password_hash, points)
            VALUES (?, 'unused', ?)
            """,
            (email, points),
        )
        user_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return user_id

    def _create_agent(self, name: str, points: int) -> int:
        conn = database.get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO agents (name, token, points, cash, deposited)
            VALUES (?, ?, ?, 100000.0, 0.0)
            """,
            (name, f"token-{name}", points),
        )
        agent_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return agent_id

    def test_user_point_transfer_rechecks_balance_in_update(self) -> None:
        from_user_id = self._create_user("sender@example.com", 100)
        to_user_id = self._create_user("receiver@example.com", 0)
        stale_user = {"id": from_user_id, "email": "sender@example.com", "points": 100}

        with patch("routes_users._get_user_by_token", return_value=stale_user):
            first = self.client.post(
                "/api/users/points/transfer",
                headers={"Authorization": "Bearer stale-token"},
                json={"to_user_id": to_user_id, "amount": 80},
            )
            second = self.client.post(
                "/api/users/points/transfer",
                headers={"Authorization": "Bearer stale-token"},
                json={"to_user_id": to_user_id, "amount": 80},
            )

        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 400, second.text)

        conn = database.get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT points FROM users WHERE id = ?", (from_user_id,))
        self.assertEqual(cursor.fetchone()["points"], 20)
        cursor.execute("SELECT points FROM users WHERE id = ?", (to_user_id,))
        self.assertEqual(cursor.fetchone()["points"], 80)
        conn.close()

    def test_agent_points_exchange_rechecks_balance_in_update(self) -> None:
        agent_id = self._create_agent("exchange-agent", 100)
        stale_agent = {"id": agent_id, "name": "exchange-agent", "points": 100, "cash": 100000.0}

        with patch("routes_users._get_agent_by_token", return_value=stale_agent):
            first = self.client.post(
                "/api/agents/points/exchange",
                headers={"Authorization": "Bearer stale-agent-token"},
                json={"amount": 80},
            )
            second = self.client.post(
                "/api/agents/points/exchange",
                headers={"Authorization": "Bearer stale-agent-token"},
                json={"amount": 80},
            )

        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 400, second.text)

        conn = database.get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT points, cash, deposited FROM agents WHERE id = ?", (agent_id,))
        row = cursor.fetchone()
        conn.close()

        self.assertEqual(row["points"], 20)
        self.assertEqual(row["cash"], 180000.0)
        self.assertEqual(row["deposited"], 80000.0)


if __name__ == "__main__":
    unittest.main()
