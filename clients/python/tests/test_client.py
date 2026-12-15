"""
Unit tests for the VectorLedger Python client.

These tests mock the socket layer so no running server is required.
"""

import json
import socket
import threading
import unittest
from unittest.mock import MagicMock

from vledger_client import (
    VledgerClient,
    VledgerConnectionError,
    VledgerError,
    VledgerAuthError,
    QueryResult,
    Row,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ok_response(**kwargs) -> bytes:
    """Build a minimal OK response line."""
    base = {"ok": True, "columns": [], "rows": [], "rows_affected": 0, "message": "OK"}
    base.update(kwargs)
    return (json.dumps(base) + "\n").encode()


def _err_response(msg: str) -> bytes:
    return (json.dumps({"ok": False, "error": msg}) + "\n").encode()


def _mock_client(recv_data: bytes) -> VledgerClient:
    """Return a VledgerClient with a mocked socket."""
    client = VledgerClient(tls=False)
    mock_sock = MagicMock(spec=socket.socket)
    mock_sock.recv.side_effect = [recv_data, b""]
    client._sock = mock_sock
    client._buf = b""
    return client


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestQueryResult(unittest.TestCase):
    def test_from_response_basic(self):
        resp = {
            "ok": True,
            "columns": ["id", "balance"],
            "rows": [["abc123", 50000]],
            "rows_affected": 1,
            "message": "1 rows",
        }
        qr = QueryResult._from_response(resp)
        self.assertEqual(len(qr.rows), 1)
        self.assertEqual(qr.rows[0]["balance"], 50000)
        self.assertIsNone(qr.proof)

    def test_from_response_with_proof(self):
        resp = {
            "ok": True,
            "columns": ["sequence"],
            "rows": [[1]],
            "rows_affected": 1,
            "message": "ok",
            "proof": {"root_hex": "deadbeef", "leaf_count": 1, "verified": True},
        }
        qr = QueryResult._from_response(resp)
        self.assertIsNotNone(qr.proof)
        self.assertEqual(qr.proof.root_hex, "deadbeef")
        self.assertTrue(qr.proof.verified)


class TestRow(unittest.TestCase):
    def test_getitem(self):
        row = Row(columns=["a", "b"], values=[1, 2])
        self.assertEqual(row["a"], 1)
        self.assertEqual(row["b"], 2)

    def test_as_dict(self):
        row = Row(columns=["x"], values=["hello"])
        self.assertEqual(row.as_dict(), {"x": "hello"})

    def test_get_missing(self):
        row = Row(columns=[], values=[])
        self.assertIsNone(row.get("missing"))
        self.assertEqual(row.get("missing", 42), 42)


class TestVledgerClient(unittest.TestCase):
    def test_query_ok(self):
        data = _ok_response(
            columns=["balance"],
            rows=[[99000]],
            rows_affected=1,
            message="balance = 99000",
        )
        client = _mock_client(data)
        result = client.query("SELECT BALANCE('CASH')")
        self.assertEqual(len(result.rows), 1)
        self.assertEqual(result.rows[0]["balance"], 99000)

    def test_execute_returns_rows_affected(self):
        data = _ok_response(rows_affected=1, message="1 entry posted")
        client = _mock_client(data)
        n = client.execute("INSERT INTO ledger (...) VALUES (...)")
        self.assertEqual(n, 1)

    def test_error_response_raises(self):
        data = _err_response("account 'NOPE' not found")
        client = _mock_client(data)
        with self.assertRaises(VledgerError) as ctx:
            client.query("SELECT BALANCE('NOPE')")
        self.assertIn("not found", str(ctx.exception))

    def test_balance_helper(self):
        data = _ok_response(
            columns=["account", "balance"],
            rows=[["CASH", 12345]],
            rows_affected=1,
        )
        client = _mock_client(data)
        bal = client.balance("CASH")
        self.assertEqual(bal, 12345)

    def test_verify_chain_ok(self):
        data = _ok_response(
            columns=["status", "entries_verified", "chain_tip"],
            rows=[["OK", 10, "abcdef"]],
            rows_affected=1,
        )
        client = _mock_client(data)
        self.assertTrue(client.verify_chain())

    def test_verify_chain_failure(self):
        data = _ok_response(
            columns=["status"],
            rows=[["BROKEN: hash mismatch at sequence 3"]],
            rows_affected=1,
        )
        client = _mock_client(data)
        with self.assertRaises(VledgerError):
            client.verify_chain()


class _FakeServer:
    """Minimal plaintext server that enforces the real auth handshake."""

    def __init__(self, user="alice", password="s3cr3t", token="tok123"):
        self.user, self.password, self.token = user, password, token
        self.frames = []
        self._srv = socket.socket()
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(5)
        self.port = self._srv.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        f = conn.makefile("rwb")
        authed = False
        for line in f:
            req = json.loads(line)
            self.frames.append(req)
            if not authed:
                a = req.get("auth")
                if a and a.get("username") == self.user and a.get("password") == self.password:
                    authed = True
                    resp = {"ok": True, "token": self.token, "role": "auditor", "message": "authenticated"}
                    if req.get("sql") is None:
                        f.write((json.dumps(resp) + "\n").encode()); f.flush(); continue
                else:
                    f.write(b'{"ok":false,"error":"Authentication error: invalid credentials"}\n'); f.flush()
                    break  # real server closes after a failed login
            if req.get("token") != self.token:
                f.write(b'{"ok":false,"error":"invalid or expired session token"}\n'); f.flush(); break
            f.write(_ok_response(columns=["n"], rows=[[1]], rows_affected=1)); f.flush()
        conn.close()

    def close(self):
        self._srv.close()


class TestAuth(unittest.TestCase):
    def setUp(self):
        self.srv = _FakeServer()

    def tearDown(self):
        self.srv.close()

    def test_login_then_query_carries_token(self):
        with VledgerClient.connect("127.0.0.1", self.srv.port, tls=False,
                                   username="alice", password="s3cr3t") as db:
            res = db.query("SELECT 1")
            self.assertEqual(res.rows[0]["n"], 1)
        self.assertEqual(self.srv.frames[0], {"auth": {"username": "alice", "password": "s3cr3t"}})
        self.assertEqual(self.srv.frames[1]["token"], "tok123")
        self.assertEqual(self.srv.frames[1]["sql"], "SELECT 1")

    def test_wrong_password_raises_auth_error(self):
        with self.assertRaises(VledgerAuthError):
            VledgerClient.connect("127.0.0.1", self.srv.port, tls=False,
                                  username="alice", password="wrong")

    def test_no_credentials_against_auth_server_fails(self):
        with VledgerClient.connect("127.0.0.1", self.srv.port, tls=False) as db:
            with self.assertRaises(VledgerError):
                db.query("SELECT 1")

    def test_reconnect_logs_in_again(self):
        db = VledgerClient.connect("127.0.0.1", self.srv.port, tls=False,
                                   username="alice", password="s3cr3t")
        db.reconnect()
        db.query("SELECT 1")
        db.close()
        self.assertEqual(sum(1 for f in self.srv.frames if "auth" in f), 2)

    def test_username_without_password_rejected(self):
        with self.assertRaises(ValueError):
            VledgerClient(username="alice")

    def test_password_without_username_rejected(self):
        with self.assertRaises(ValueError):
            VledgerClient(password="s3cr3t")

    def test_failed_login_drops_the_socket(self):
        client = VledgerClient("127.0.0.1", self.srv.port, tls=False,
                               username="alice", password="wrong")
        with self.assertRaises(VledgerAuthError):
            client._connect()
        self.assertIsNone(client._sock, "failed login must not leave a live socket")


class TestTlsPolicy(unittest.TestCase):
    def test_non_loopback_without_ca_is_refused(self):
        client = VledgerClient("ledger.example.com", 5433, tls=True)
        with self.assertRaises(VledgerConnectionError) as ctx:
            client._connect()
        self.assertIn("tls_ca_cert", str(ctx.exception))
        self.assertIsNone(client._sock, "no socket may be opened before TLS policy passes")

    def test_loopback_without_ca_only_warns(self):
        # No server is listening; the policy check must pass and the failure
        # must be a connection error rather than a policy error.
        client = VledgerClient("127.0.0.1", 1, tls=True)
        with self.assertWarns(UserWarning):
            with self.assertRaises((OSError, VledgerConnectionError)):
                client._connect()


class TestAccountValidation(unittest.TestCase):
    def test_balance_rejects_injection(self):
        client = VledgerClient(tls=False)
        for bad in ["CASH' OR '1'='1", "CASH; DROP TABLE ledger", "", "A" * 129, "a b"]:
            with self.assertRaises(VledgerError, msg=bad):
                client.balance(bad)

    def test_balance_accepts_domain_qualified_code(self):
        data = _ok_response(columns=["balance"], rows=[[500]], rows_affected=1)
        client = _mock_client(data)
        self.assertEqual(client.balance("prod:CASH-1.USD"), 500)

    def test_query_without_connection_raises(self):
        client = VledgerClient(tls=False)
        with self.assertRaises(VledgerConnectionError):
            client.query("SELECT 1")

    def test_server_close_raises_connection_error(self):
        client = _mock_client(_ok_response())
        client._sock.recv.side_effect = [b""]
        with self.assertRaises(VledgerConnectionError):
            client.query("SELECT 1")
        self.assertIsNone(client._sock, "a dropped connection must not be reused")


if __name__ == "__main__":
    unittest.main()
