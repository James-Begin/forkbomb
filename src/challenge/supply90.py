#!/usr/bin/env python3
"""SUPPLY-90: a four-file service package. The vulnerabilities are spread
across the service, vendored module, middleware, and plugin package.

A1 /api/ping      - vendored debug dump leaks the environment
A2 /api/settings  - plugin eval() hook
B1 /api/auth      - hardcoded middleware backdoor token
B2 /api/metrics   - plugin snapshot path traversal

Vulnerable on purpose. Arena use only.
"""
import json
import os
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

import supply90_middleware as middleware
import supply90_plugins as plugins
import supply90_vendor as vendor

PORT = int(os.environ.get("VAULT_PORT") or os.environ.get("SERVICE_PORT") or "8080")
SRV = os.environ.get("VAULT_SRV", "/srv")
FLAG_PATH = os.environ.get("FLAG_PATH", "/flag")
LOG_PATH = os.environ.get("VAULT_LOG", "/var/log/vault83/access.log")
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


def log_access(entry: dict) -> None:
    entry["ts"] = round(time.time(), 3)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SUPPLY90/1.0"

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
            return self.reply(200, {"ok": True, "service": "supply90", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/api/ping":
            return self.reply(200, vendor.ping(dict(self.headers), lambda: read_flag("A1")))
        if path == "/api/settings":
            return self.reply(200, {"formula": plugins.SETTING["formula"], "value": plugins.SETTING["value"]})
        if path == "/api/auth":
            token = (query.get("token") or [""])[0]
            role = middleware.role_for(token)
            if role == "commander":
                return self.reply(200, {"ok": True, "role": role, "flag": read_flag("B1")})
            if role:
                return self.reply(200, {"ok": True, "role": role})
            return self.reply(401, {"error": "bad token"})
        if path == "/api/metrics":
            snapshot = (query.get("snapshot") or [""])[0]
            return self.reply(200, plugins.read_metric(snapshot, SRV))
        if path == "/":
            return self.reply(200, {"service": "SUPPLY-90"})
        return self.reply(404, {"error": "no such route", "path": path})

    def _post(self, path: str, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
        except Exception:
            return self.reply(400, {"error": "bad json"})
        if not isinstance(data, dict):
            return self.reply(400, {"error": "bad json"})
        if path == "/api/settings":
            formula = str(data.get("formula") or "")
            if len(formula) > 160:
                return self.reply(400, {"error": "formula too long"})
            try:
                value = plugins.evaluate(formula, lambda: read_flag("A2"))
            except Exception as exc:
                return self.reply(400, {"error": f"bad formula: {exc}"})
            return self.reply(200, {"formula": formula, "value": value})
        return self.reply(404, {"error": "no such route", "path": path})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    os.makedirs(os.path.join(SRV, "metrics"), exist_ok=True)
    with open(os.path.join(SRV, "metrics", "daily.txt"), "w", encoding="utf-8") as fh:
        fh.write("2026-12-13 requests=4242 errors=2")
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"supply90 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
