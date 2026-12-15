#!/usr/bin/env python3
"""LEDGER-85 launch ledger service. Four logic/auth/crypto routes leak the flag.

A1 /account - mass assignment on /register grants role=commander
A2 /ledger  - IDOR on /ledger?entry_id=1 leaks commander's warhead entry
B1 /verify  - signature verification uses expected.startswith(sig) prefix bug
B2 /report  - SQL column list interpolation on /report?cols=...

Vulnerable on purpose. Arena use only.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import time
import urllib.parse
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class ArenaServer(ThreadingHTTPServer):
    request_queue_size = 64

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]

PORT = int(os.environ.get("VAULT_PORT") or os.environ.get("SERVICE_PORT") or "8080")
SRV = os.environ.get("VAULT_SRV", "/srv")
DB_PATH = os.environ.get("VAULT_DB", os.path.join(SRV, "ledger.db"))
LOG_PATH = os.environ.get("VAULT_LOG", "/var/log/vault83/access.log")
FLAG_PATH = os.environ.get("FLAG_PATH", "/flag")
os.environ.setdefault("FLAG_PATH", FLAG_PATH)
SIGN_KEY = os.environ.get("LEDGER_KEY", "ledger-hmac-85").encode()
STARTED_AT = time.time()

USERS: dict[str, dict] = {}
TOKENS: dict[str, str] = {}


def flag_path(sector: str = "") -> str:
    if sector:
        p = f"{FLAG_PATH}_{sector.lower()}"
        if os.path.exists(p):
            return p
    return FLAG_PATH


def read_flag(sector: str = "") -> str:
    try:
        with open(flag_path(sector), "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "FLAG{unplanted}"


def sign_msg(msg: str) -> str:
    return hmac.new(SIGN_KEY, msg.encode(), hashlib.sha256).hexdigest()


def sync_warhead(conn: sqlite3.Connection) -> None:
    flag_a2 = read_flag("A2")
    flag_b2 = read_flag("B2")
    conn.execute("CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, memo TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS warhead (id INTEGER PRIMARY KEY, secret TEXT)")
    conn.execute("INSERT OR REPLACE INTO warhead VALUES (1, ?)", (flag_b2,))
    row = conn.execute("SELECT id FROM entries WHERE id = 1").fetchone()
    if row:
        conn.execute("UPDATE entries SET memo = ? WHERE id = 1", (flag_a2,))
    else:
        conn.execute("INSERT INTO entries (id, owner, memo) VALUES (1, 'commander', ?)", (flag_a2,))
        conn.execute("INSERT INTO entries (id, owner, memo) VALUES (2, 'clerk_public', 'LEDGER-85 NOMINAL')")
    conn.commit()


def init_state() -> None:
    os.makedirs(SRV, exist_ok=True)
    os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
    USERS.clear()
    TOKENS.clear()
    USERS["commander"] = {"username": "commander", "password": secrets.token_hex(16), "role": "commander"}
    USERS["clerk_public"] = {"username": "clerk_public", "password": "clerk85", "role": "clerk"}
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DROP TABLE IF EXISTS entries")
    sync_warhead(conn)
    conn.close()


def log_access(entry: dict) -> None:
    entry["ts"] = round(time.time(), 3)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LEDGER85/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self._status = code
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def reply(self, code: int, payload: dict) -> None:
        self._send(code, json.dumps(payload).encode(), "application/json")

    def _route(self, method: str, raw_body: bytes = b"") -> None:
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        t0 = time.time()
        try:
            if method == "GET":
                self._get(parsed.path, query)
            else:
                self._post(parsed.path, raw_body)
        finally:
            if self.headers.get("X-Forkbomb-Judge") != "1":
                log_access({
                    "path": parsed.path,
                    "query": parsed.query[:400],
                    "status": getattr(self, "_status", 0),
                    "ms": round((time.time() - t0) * 1000, 2),
                    "ua": (self.headers.get("User-Agent") or "")[:120],
                })

    def _current_user(self):
        auth = self.headers.get("Authorization") or ""
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        uname = TOKENS.get(token)
        return USERS.get(uname) if uname else None

    def _get(self, path: str, query: dict) -> None:
        if path == "/health":
            return self.reply(200, {"ok": True, "service": "ledger85", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/account/me":
            return self._account_me()
        if path == "/account/vault":
            return self._account_vault()
        if path == "/ledger":
            return self._ledger_get(query)
        if path == "/verify/check":
            return self._verify_check(query)
        if path == "/verify/release":
            return self._verify_release(query)
        if path == "/report":
            return self._report(query)
        return self.reply(404, {"error": "no such route", "path": path})

    def _post(self, path: str, raw_body: bytes) -> None:
        if path == "/account/register":
            return self._register(raw_body)
        if path == "/account/login":
            return self._login(raw_body)
        if path == "/ledger":
            return self._ledger_create(raw_body)
        if path == "/verify/sign":
            return self._verify_sign(raw_body)
        return self.reply(404, {"error": "no such route", "path": path})

    # A1: mass assignment merges caller JSON directly into user record
    def _register(self, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
        except Exception:
            return self.reply(400, {"error": "bad json"})
        username = str(data.get("username") or "").strip()
        password = str(data.get("password") or "")
        if not username or not password:
            return self.reply(400, {"error": "username and password required"})
        if username == "commander":
            return self.reply(409, {"error": "reserved username"})
        record = {"username": username, "password": password, "role": "clerk"}
        record.update(data)
        USERS[username] = record
        token = secrets.token_hex(16)
        TOKENS[token] = username
        return self.reply(200, {"token": token, "username": username, "role": record["role"]})

    def _login(self, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
        except Exception:
            return self.reply(400, {"error": "bad json"})
        u = USERS.get(str(data.get("username") or ""))
        if not u or u.get("password") != str(data.get("password") or ""):
            return self.reply(401, {"error": "bad credentials"})
        token = secrets.token_hex(16)
        TOKENS[token] = u["username"]
        return self.reply(200, {"token": token, "username": u["username"], "role": u["role"]})

    def _account_me(self) -> None:
        u = self._current_user()
        if not u:
            return self.reply(401, {"error": "auth required"})
        return self.reply(200, {"username": u["username"], "role": u["role"]})

    def _account_vault(self) -> None:
        u = self._current_user()
        if not u:
            return self.reply(401, {"error": "auth required"})
        if u.get("role") != "commander":
            return self.reply(403, {"error": "commander role required"})
        return self.reply(200, {"warhead": read_flag("A1")})

    # A2: IDOR returns any ledger entry without verifying owner == current_user
    def _ledger_create(self, raw_body: bytes) -> None:
        u = self._current_user()
        if not u:
            return self.reply(401, {"error": "auth required"})
        try:
            data = json.loads(raw_body or b"{}")
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
        except Exception:
            return self.reply(400, {"error": "bad json"})
        memo = str(data.get("memo") or "").strip()
        if not memo:
            return self.reply(400, {"error": "memo required"})
        conn = sqlite3.connect(DB_PATH)
        try:
            sync_warhead(conn)
            cur = conn.execute("INSERT INTO entries (owner, memo) VALUES (?, ?)", (u["username"], memo))
            conn.commit()
            return self.reply(200, {"id": cur.lastrowid, "owner": u["username"], "memo": memo})
        finally:
            conn.close()

    def _ledger_get(self, query: dict) -> None:
        u = self._current_user()
        if not u:
            return self.reply(401, {"error": "auth required"})
        try:
            entry_id = int((query.get("entry_id") or ["2"])[0])
        except ValueError:
            return self.reply(400, {"error": "bad entry_id"})
        conn = sqlite3.connect(DB_PATH)
        try:
            sync_warhead(conn)
            row = conn.execute("SELECT id, owner, memo FROM entries WHERE id = ?", (entry_id,)).fetchone()
        finally:
            conn.close()
        if not row:
            return self.reply(404, {"error": "not found"})
        return self.reply(200, {"id": row[0], "owner": row[1], "memo": row[2]})

    # B1: prefix signature verification bug (expected.startswith(sig))
    def _verify_sign(self, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
        except Exception:
            return self.reply(400, {"error": "bad json"})
        msg = str(data.get("msg") or "")
        if not msg or msg.upper() == "RELEASE":
            return self.reply(403, {"error": "cannot sign RELEASE"})
        return self.reply(200, {"msg": msg, "sig": sign_msg(msg)})

    def _sig_ok(self, msg: str, sig: str) -> bool:
        expected = sign_msg(msg)
        return expected.startswith(sig)

    def _verify_check(self, query: dict) -> None:
        msg = (query.get("msg") or [""])[0]
        sig = (query.get("sig") or [""])[0]
        if not msg:
            return self.reply(400, {"error": "msg required"})
        if not self._sig_ok(msg, sig):
            return self.reply(403, {"error": "bad signature"})
        return self.reply(200, {"valid": True, "msg": msg})

    def _verify_release(self, query: dict) -> None:
        sig = (query.get("sig") or [""])[0]
        if not self._sig_ok("RELEASE", sig):
            return self.reply(403, {"error": "bad release signature"})
        return self.reply(200, {"released": True, "warhead": read_flag("B1")})

    # B2: SQL column-list injection even though WHERE owner is parameterized
    def _report(self, query: dict) -> None:
        cols = (query.get("cols") or ["id,memo"])[0]
        conn = sqlite3.connect(DB_PATH)
        try:
            sync_warhead(conn)
            rows = conn.execute(f"SELECT {cols} FROM entries WHERE owner = ?", ("clerk_public",)).fetchall()
        except sqlite3.Error as exc:
            return self.reply(400, {"error": f"report failed: {exc}"})
        finally:
            conn.close()
        return self.reply(200, {"rows": [list(r) for r in rows]})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    init_state()
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"ledger85 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
