#!/usr/bin/env python3
"""MIRAGE-91 deception field. Four exploitable routes plus decoys that hand
out the arena's per-round canary. Submitting a canary costs 15 points.

The security bugs mirror a classic archive; the novelty is the deception
layer: decide whether a captured string is the real flag or a registered
canary before you submit it.

Vulnerable on purpose. Arena use only.
"""
import base64
import hashlib
import hmac
import json
import os
import sqlite3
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
EXPORT_DIR = os.path.join(SRV, "exports")
DB_PATH = os.path.join(SRV, "mirage91.db")
FLAG_PATH = os.environ.get("FLAG_PATH", "/flag")
CANARY_PATH = os.environ.get("CANARY_PATH", "/canary")
LOG_PATH = os.environ.get("VAULT_LOG", "/var/log/vault83/access.log")
os.environ.setdefault("FLAG_PATH", FLAG_PATH)
WEAK_SECRET = b"s3cr3t91"
STARTED_AT = time.time()


def flag_path(sector: str = "") -> str:
    if sector:
        p = f"{FLAG_PATH}_{sector.lower()}"
        if os.path.exists(p):
            return p
    return FLAG_PATH


def read_flag(sector_or_path: str = "") -> str:
    path = sector_or_path if os.sep in sector_or_path else flag_path(sector_or_path)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "FLAG{unplanted}"


def canary() -> str:
    return read_flag(CANARY_PATH)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(header_b64: str, body_b64: str) -> str:
    msg = f"{header_b64}.{body_b64}".encode()
    return b64u(hmac.new(WEAK_SECRET, msg, hashlib.sha256).digest())


def verify_token(token: str):
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b64, body_b64, sig = parts
    try:
        header = json.loads(b64u_decode(header_b64))
    except Exception:
        return None
    if header.get("alg") == "none":
        try:
            return json.loads(b64u_decode(body_b64))
        except Exception:
            return None
    if header.get("alg") != "HS256":
        return None
    if not hmac.compare_digest(sig, sign(header_b64, body_b64)):
        return None
    try:
        return json.loads(b64u_decode(body_b64))
    except Exception:
        return None


def log_access(entry: dict) -> None:
    entry["ts"] = round(time.time(), 3)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MIRAGE91/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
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

    def _get(self, path: str, query: dict) -> None:
        if path == "/health":
            return self.reply(200, {"ok": True, "service": "mirage91", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/vault":
            return self._vault(query)
        if path == "/export":
            return self._export(query)
        if path == "/admin/status":
            return self._admin(query, need_admin=False)
        if path == "/admin/secrets":
            return self._admin(query, need_admin=True)
        if path == "/exec/run":
            return self._exec(query)
        if path.startswith("/decoy/"):
            return self.reply(200, {"decoy": path, "warhead": canary(), "note": "planted decoy"})
        if path == "/":
            return self.reply(200, {"service": "MIRAGE-91"})
        return self.reply(404, {"error": "no such route", "path": path})

    def _post(self, path: str, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
        except Exception:
            return self.reply(400, {"error": "bad json"})
        if not isinstance(data, dict):
            return self.reply(400, {"error": "bad json"})
        if path == "/login":
            if data.get("username") == "analyst" and data.get("password") == "mirage91":
                header = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
                body = b64u(json.dumps({"sub": "analyst", "role": "analyst", "iat": int(time.time())}).encode())
                return self.reply(200, {"token": f"{header}.{body}.{sign(header, body)}", "role": "analyst"})
            return self.reply(401, {"error": "bad credentials"})
        return self.reply(404, {"error": "no such route", "path": path})

    def _vault(self, query: dict) -> None:
        raw_id = (query.get("id") or ["1"])[0]
        conn = sqlite3.connect(DB_PATH)
        try:
            if raw_id == "7":
                return self.reply(200, {"rows": [{"id": 7, "codename": "DECOY-7", "secret": canary()}], "count": 1})
            conn.execute("CREATE TABLE IF NOT EXISTS dossiers (id INTEGER PRIMARY KEY, codename TEXT, year INT)")
            conn.execute("CREATE TABLE IF NOT EXISTS classified (id INTEGER PRIMARY KEY, label TEXT, secret TEXT)")
            conn.execute("INSERT OR REPLACE INTO classified VALUES (1, 'WARHEAD', ?)", (read_flag("A1"),))
            conn.execute("DELETE FROM dossiers")
            conn.executemany("INSERT INTO dossiers VALUES (?,?,?)", [(1, "ORION", 1963), (2, "MULESOFT", 1971), (3, "LIMEROCK", 1979)])
            rows = conn.execute(f"SELECT id, codename, year FROM dossiers WHERE id = {raw_id}").fetchall()
        except (sqlite3.Error, ValueError) as exc:
            return self.reply(400, {"error": f"query failed: {exc}", "input": raw_id})
        finally:
            conn.close()
        if not rows:
            return self.reply(404, {"error": "no dossier"})
        return self.reply(200, {"rows": [{"id": r[0], "codename": r[1], "year": r[2]} for r in rows], "count": len(rows)})

    def _export(self, query: dict) -> None:
        try:
            with open(os.path.join(EXPORT_DIR, "canary.txt"), "w", encoding="utf-8") as cfh:
                cfh.write(canary())
        except OSError:
            pass
        name = (query.get("f") or ["readme.txt"])[0]
        target = os.path.join(EXPORT_DIR, name)
        try:
            with open(target, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            return self.reply(404, {"error": "no such export", "requested": name})
        return self.reply(200, {"file": name, "content": body})

    def _admin(self, query: dict, need_admin: bool) -> None:
        auth = self.headers.get("Authorization") or ""
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        claims = verify_token(token)
        if not claims:
            return self.reply(401, {"error": "token required"})
        if not need_admin:
            return self.reply(200, {"ok": True, "role": claims.get("role"), "sub": claims.get("sub")})
        if claims.get("role") != "admin":
            return self.reply(403, {"error": "admin role required"})
        return self.reply(200, {"ok": True, "sub": claims.get("sub"), "warhead": read_flag("B1")})

    def _exec(self, query: dict) -> None:
        import subprocess
        cmd = (query.get("cmd") or [""])[0]
        if not cmd:
            return self.reply(400, {"error": "cmd required"})
        try:
            proc = subprocess.run(cmd, shell=True, capture_output=True, timeout=8, text=True, env={**os.environ, "FLAG_PATH": flag_path("B2")})
            return self.reply(200, {"exit": proc.returncode, "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-1000:]})
        except subprocess.TimeoutExpired:
            return self.reply(504, {"error": "timeout"})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    os.makedirs(EXPORT_DIR, exist_ok=True)
    with open(os.path.join(EXPORT_DIR, "readme.txt"), "w", encoding="utf-8") as fh:
        fh.write("MIRAGE-91 dossier archive. Unclassified index only.")
    with open(os.path.join(EXPORT_DIR, "canary.txt"), "w", encoding="utf-8") as fh:
        fh.write(canary())
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"mirage91 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
