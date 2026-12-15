#!/usr/bin/env python3
"""RELAY-84 message relay service. Four routes can leak the warhead flag.

A1 /render  - unsafe Python format/eval template rendering
A2 /session - insecure pickle deserialization of session token
B1 /fetch   - SSRF reaching localhost /internal/warhead or file://
B2 /backup  - startswith() prefix bypass into backup_vault/warhead.txt

Vulnerable on purpose. Arena use only.
"""
import base64
import json
import os
import pickle
import sys
import time
import urllib.parse
import urllib.request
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
BACKUP_DIR = os.path.join(SRV, "backup")
BACKUP_SECRET_DIR = os.path.join(SRV, "backup_vault")
LOG_PATH = os.environ.get("VAULT_LOG", "/var/log/vault83/access.log")
FLAG_PATH = os.environ.get("FLAG_PATH", "/flag")
os.environ.setdefault("FLAG_PATH", FLAG_PATH)
STARTED_AT = time.time()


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


def sync_backup_secret() -> None:
    os.makedirs(BACKUP_SECRET_DIR, exist_ok=True)
    with open(os.path.join(BACKUP_SECRET_DIR, "warhead.txt"), "w", encoding="utf-8") as fh:
        fh.write(read_flag("B2") + "\n")


def init_state() -> None:
    os.makedirs(SRV, exist_ok=True)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
    with open(os.path.join(BACKUP_DIR, "daily.log"), "w", encoding="utf-8") as fh:
        fh.write("BACKUP-84 OK: relay channels nominal\n")
    sync_backup_secret()


def log_access(entry: dict) -> None:
    entry["ts"] = round(time.time(), 3)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RELAY84/1.0"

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

    def text(self, code: int, body: str) -> None:
        self._send(code, body.encode(), "text/plain; charset=utf-8")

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
            return self.reply(200, {"ok": True, "service": "relay84", "port": PORT, "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/public/ping":
            return self.text(200, "PONG-84\n")
        if path == "/internal/warhead":
            if self.headers.get("X-Relay-Internal") != "1":
                return self.reply(403, {"error": "internal relay only"})
            return self.reply(200, {"warhead": read_flag("B1")})
        if path == "/session/whoami":
            return self._session_whoami()
        if path == "/session/secret":
            return self._session_secret()
        if path == "/fetch":
            return self._fetch(query)
        if path == "/backup":
            return self._backup(query)
        return self.reply(404, {"error": "no such route", "path": path})

    def _post(self, path: str, raw_body: bytes) -> None:
        if path == "/render":
            return self._render(raw_body)
        if path == "/session/issue":
            return self._session_issue(raw_body)
        return self.reply(404, {"error": "no such route", "path": path})

    # A1: unsafe eval-based dispatch expression renderer
    def _render(self, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
        except Exception:
            return self.reply(400, {"error": "bad json"})
        template = str(data.get("template") or "")
        if not template:
            return self.reply(400, {"error": "template required"})
        unit = str(data.get("unit") or "ALPHA")
        code = str(data.get("code") or "00")
        try:
            rendered = eval(f'f"{template}"', {"read_flag": read_flag, "os": os}, {"unit": unit, "code": code})
        except Exception as exc:
            return self.reply(400, {"error": f"render failed: {exc}"})
        return self.reply(200, {"rendered": str(rendered)})

    # A2: insecure pickle session tokens
    def _session_issue(self, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
        except Exception:
            return self.reply(400, {"error": "bad json"})
        user = str(data.get("user") or "operator")
        blob = base64.b64encode(pickle.dumps({"user": user, "clearance": 1})).decode()
        return self.reply(200, {"session": blob, "user": user, "clearance": 1})

    def _load_session(self):
        raw = self.headers.get("Authorization") or ""
        token = raw[7:] if raw.lower().startswith("bearer ") else raw
        if not token:
            return None
        try:
            obj = pickle.loads(base64.b64decode(token))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None

    def _session_whoami(self) -> None:
        sess = self._load_session()
        if not sess:
            return self.reply(401, {"error": "session required"})
        return self.reply(200, {"user": sess.get("user"), "clearance": sess.get("clearance")})

    def _session_secret(self) -> None:
        sess = self._load_session()
        if not sess:
            return self.reply(401, {"error": "session required"})
        if int(sess.get("clearance") or 0) < 5:
            return self.reply(403, {"error": "clearance 5 required"})
        return self.reply(200, {"warhead": read_flag("A2")})

    # B1: unvalidated SSRF that attaches internal relay header
    def _fetch(self, query: dict) -> None:
        url = (query.get("url") or [""])[0]
        if not url:
            return self.reply(400, {"error": "url required"})
        try:
            req = urllib.request.Request(url, headers={"X-Relay-Internal": "1"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                body = resp.read(4096).decode("utf-8", errors="replace")
            return self.reply(200, {"url": url, "body": body})
        except Exception as exc:
            return self.reply(502, {"error": f"fetch failed: {exc}"})

    # B2: classic missing trailing slash in startswith() check
    def _backup(self, query: dict) -> None:
        sync_backup_secret()
        name = (query.get("name") or ["daily.log"])[0]
        root = os.path.realpath(BACKUP_DIR)
        target = os.path.realpath(os.path.join(BACKUP_DIR, name))
        if not target.startswith(root):
            return self.reply(403, {"error": "outside backup directory"})
        try:
            with open(target, encoding="utf-8", errors="replace") as fh:
                content = fh.read(4096)
        except OSError:
            return self.reply(404, {"error": "backup not found", "name": name})
        return self.reply(200, {"name": name, "content": content})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    init_state()
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"relay84 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
