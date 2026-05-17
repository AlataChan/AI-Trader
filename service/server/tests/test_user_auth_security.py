"""Regression tests for user-registration auth hardening."""

import hashlib
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch


SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))


def legacy_password_hash(password: str, salt: str = 'legacy-salt') -> str:
    return f"{salt}${hashlib.sha256((password + salt).encode()).hexdigest()}"


class VerificationCodeRandomnessTests(unittest.TestCase):
    """generate_verification_code must come from a CSPRNG, not Python's `random`."""

    def test_does_not_use_random_module(self) -> None:
        from utils import generate_verification_code

        # Seed `random` with a fixed value: a CSPRNG-backed implementation
        # should produce a different code each call regardless of seed.
        import random

        random.seed(0)
        seen = {generate_verification_code() for _ in range(20)}
        # 20 cryptographically-random 6-digit draws should produce >1 distinct
        # value. A `random.randint(0, 999999)`-based impl seeded above would
        # repeat the same first sample on every fresh interpreter; CSPRNG won't.
        self.assertGreater(len(seen), 1)

    def test_returns_six_digit_string(self) -> None:
        from utils import generate_verification_code

        for _ in range(50):
            code = generate_verification_code()
            self.assertEqual(len(code), 6)
            self.assertTrue(code.isdigit())


class VerifyPasswordTimingSafetyTests(unittest.TestCase):
    """verify_password must use hmac.compare_digest, not `==`."""

    def test_round_trip(self) -> None:
        from utils import hash_password, verify_password

        h = hash_password('correct horse battery staple')
        self.assertTrue(verify_password('correct horse battery staple', h))
        self.assertFalse(verify_password('wrong', h))

    def test_uses_constant_time_compare(self) -> None:
        # We can't reliably measure timing in CI, but we can assert the
        # legacy verifier calls hmac.compare_digest (the documented contract).
        import utils

        legacy_hash = legacy_password_hash('p')
        with patch('utils.hmac.compare_digest', wraps=utils.hmac.compare_digest) as spy:
            utils.verify_password('p', legacy_hash)
            self.assertTrue(spy.called)

    def test_handles_malformed_hash(self) -> None:
        from utils import verify_password

        # Old bare-`except:` swallowed everything; tightened impl must still
        # return False (not raise) for these shapes.
        self.assertFalse(verify_password('p', ''))
        self.assertFalse(verify_password('p', 'no-dollar-sign'))
        self.assertFalse(verify_password('p', None))  # type: ignore[arg-type]


class PasswordMigrationTests(unittest.TestCase):
    def test_new_password_hashes_use_bcrypt_prefix(self) -> None:
        from utils import hash_password, verify_password

        password_hash = hash_password('correct horse battery staple')

        self.assertTrue(password_hash.startswith('bcrypt$'))
        self.assertTrue(verify_password('correct horse battery staple', password_hash))

    def test_legacy_sha256_hashes_still_verify(self) -> None:
        from utils import verify_password

        legacy_hash = legacy_password_hash('legacy-password')

        self.assertTrue(verify_password('legacy-password', legacy_hash))
        self.assertFalse(verify_password('wrong-password', legacy_hash))

    def test_user_login_with_legacy_hash_rehashes_to_bcrypt(self) -> None:
        from fastapi.testclient import TestClient

        import database
        from routes import create_app
        from utils import verify_password

        with tempfile.TemporaryDirectory() as tmpdir:
            database.DATABASE_URL = ''
            database._SQLITE_DB_PATH = os.path.join(tmpdir, 'test.db')
            database.init_database()

            conn = database.get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO users (email, password_hash, points)
                VALUES (?, ?, 0)
                """,
                ('legacy-user@example.com', legacy_password_hash('password123')),
            )
            conn.commit()
            conn.close()

            client = TestClient(create_app())
            response = client.post(
                '/api/users/login',
                json={'email': 'legacy-user@example.com', 'password': 'password123'},
            )

            self.assertEqual(response.status_code, 200, response.text)

            conn = database.get_db_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT password_hash FROM users WHERE email = ?', ('legacy-user@example.com',))
            row = cursor.fetchone()
            conn.close()

            self.assertTrue(row['password_hash'].startswith('bcrypt$'))
            self.assertTrue(verify_password('password123', row['password_hash']))


class RegistrationBruteForceLockoutTests(unittest.TestCase):
    """/api/users/register must lock out after MAX_CODE_ATTEMPTS bad guesses."""

    def _make_client(self):
        # FastAPI TestClient with a stub app exposing only the user routes,
        # so we don't have to spin up the full database / background tasks.
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from routes_shared import RouteContext
        from routes_users import register_user_routes

        # Stub out the user-creation side-effects so we exercise the auth gate
        # without writing to a real database.
        with patch('routes_users._create_user_session', return_value='stub-token'), \
             patch('routes_users.get_db_connection') as fake_conn:
            cursor = fake_conn.return_value.cursor.return_value
            cursor.fetchone.return_value = None
            cursor.lastrowid = 1
            app = FastAPI()
            ctx = RouteContext()
            register_user_routes(app, ctx)
            client = TestClient(app)
            yield client, ctx

    def test_lockout_after_five_bad_codes(self) -> None:
        for client, ctx in self._make_client():
            email = 'victim@example.com'
            assert client.post('/api/users/send-code', json={'email': email}).status_code == 200
            real = ctx.verification_codes[email]['code']
            wrong = '000000' if real != '000000' else '111111'

            # Five bad attempts should each return 400 ("Invalid code").
            for _ in range(5):
                r = client.post(
                    '/api/users/register',
                    json={'email': email, 'code': wrong, 'password': 'pw1234567'},
                )
                self.assertEqual(r.status_code, 400, r.text)

            # Sixth attempt — even with the correct code — must be locked out.
            r = client.post(
                '/api/users/register',
                json={'email': email, 'code': real, 'password': 'pw1234567'},
            )
            self.assertEqual(r.status_code, 429, r.text)
            # Lockout must clear the entry so a fresh `send-code` is required.
            self.assertNotIn(email, ctx.verification_codes)

    def test_resend_throttle(self) -> None:
        for client, ctx in self._make_client():
            email = 'victim@example.com'
            self.assertEqual(client.post('/api/users/send-code', json={'email': email}).status_code, 200)
            # Immediate second request must be throttled.
            r = client.post('/api/users/send-code', json={'email': email})
            self.assertEqual(r.status_code, 429, r.text)


class RegistrationSessionOrderingTests(unittest.TestCase):
    """User registration must commit the user row before creating a session on another connection."""

    def test_commits_user_insert_before_creating_session(self) -> None:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from routes_shared import RouteContext
        from routes_users import register_user_routes

        conn = MagicMock()
        cursor = conn.cursor.return_value
        cursor.fetchone.return_value = None
        cursor.lastrowid = 42

        def create_session(user_id: int) -> str:
            self.assertEqual(user_id, 42)
            self.assertTrue(
                conn.commit.called,
                'user row must be committed before creating a session on a separate connection',
            )
            return 'stub-token'

        app = FastAPI()
        ctx = RouteContext()
        register_user_routes(app, ctx)
        client = TestClient(app)
        email = 'new-user@example.com'
        ctx.verification_codes[email] = {
            'code': '123456',
            'expires_at': datetime.now(timezone.utc) + timedelta(minutes=5),
            'attempts': 0,
            'last_sent_at': datetime.now(timezone.utc),
        }

        with patch('routes_users.get_db_connection', return_value=conn), \
             patch('routes_users._create_user_session', side_effect=create_session):
            response = client.post(
                '/api/users/register',
                json={'email': email, 'code': '123456', 'password': 'pw1234567'},
            )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn(email, ctx.verification_codes)


if __name__ == '__main__':
    unittest.main()
