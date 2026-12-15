#!/usr/bin/env python3
"""SYSCALL-89 HTTP shell. Every route shells out to the compiled C helper
syscall89_bin (rebuilt from syscall89_daemon.c on every restart).

The service boundary is still Python, but the bugs that leak the flag live in C.

Vulnerable on purpose. Arena use only.
"""
import json
import os
import subprocess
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
SERVICE_DIR = os.environ.get("SERVICE_DIR", SRV)
BIN = os.path.join(SERVICE_DIR, "syscall89_bin")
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


def log_access(entry: dict) -> None:
    entry["ts"] = round(time.time(), 3)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SYSCALL89/1.0"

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
                self.reply(405, {"error": "method not allowed"})
        finally:
            if self.headers.get("X-Forkbomb-Judge") != "1":
                log_access({
                    "path": parsed.path,
                    "query": parsed.query[:400],
                    "status": getattr(self, "_status", 0),
                    "ms": round((time.time() - t0) * 1000, 2),
                    "ua": (self.headers.get("User-Agent") or "")[:120],
                })

    def _run(self, mode: str, arg: str, maxlen: int, sector: str = "") -> bytes:
        if len(arg) > maxlen:
            return b"ERR argument too long\n"
        try:
            env = {**os.environ, "FLAG_PATH": flag_path(sector)}
            proc = subprocess.run([BIN, mode, arg], capture_output=True, timeout=6, env=env)
        except subprocess.TimeoutExpired:
            return b"ERR timeout\n"
        except OSError as exc:
            return f"ERR helper: {exc}\n".encode()
        return proc.stdout[-8000:] + proc.stderr[-2000:]

    def _get(self, path: str, query: dict) -> None:
        if path == "/health":
            return self.reply(200, {"ok": True, "service": "syscall89", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/env/echo":
            text = (query.get("text") or [""])[0]
            if not text:
                return self.reply(400, {"error": "text required"})
            return self.reply(200, {"output": self._run("echo", text, 400, "A1").decode("utf-8", errors="replace")})
        if path == "/env/report":
            unit = (query.get("unit") or [""])[0]
            if not unit:
                return self.reply(400, {"error": "unit required"})
            return self.reply(200, {"output": self._run("report", unit, 400, "A2").decode("utf-8", errors="replace")})
        if path == "/env/slot":
            slot = (query.get("i") or [""])[0]
            if not slot:
                return self.reply(400, {"error": "i required"})
            return self.reply(200, {"slot": slot, "name": self._run("slot", slot, 32, "B1").decode("utf-8", errors="replace").strip()})
        if path == "/env/copy":
            tag = (query.get("tag") or [""])[0]
            if not tag:
                return self.reply(400, {"error": "tag required"})
            return self.reply(200, {"output": self._run("copy", tag, 400, "B2").decode("utf-8", errors="replace")})
        if path == "/":
            return self.reply(200, {"service": "SYSCALL-89"})
        return self.reply(404, {"error": "no such route", "path": path})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"syscall89 shell listening on {PORT} (helper {BIN})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
