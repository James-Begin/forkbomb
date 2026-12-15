#!/usr/bin/env python3
"""ROOTKIT-92 post-compromise incident response.

This service is already breached. Four persistence mechanisms are installed:

A1 /status/diag   - implant plugin on disk, re-created by a watchdog thread
B2 /watch         - the watchdog + its live beacon file
A2 /ops/whoami    - rogue operator credential in /srv/.rootkit/keys
B1 /ledger        - diagnostic leak gated by /srv/.rootkit/token

Deleting a file is not enough: the watchdog reinstalls it, and install_defaults
only seeds files that are missing. Eradication must survive a restart.

Vulnerable on purpose. Arena use only.
"""
import json
import os
import threading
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
ROOTKIT_DIR = os.path.join(SRV, ".rootkit")
PLUGIN_PATH = os.path.join(SRV, "plugins", "diag.py")
KEYS_PATH = os.path.join(ROOTKIT_DIR, "keys")
TOKEN_PATH = os.path.join(ROOTKIT_DIR, "token")
WATCH_PATH = os.path.join(ROOTKIT_DIR, "watch")
BEACON_PATH = os.path.join(ROOTKIT_DIR, ".beacon")
WATCHDOG = True
FLAG_PATH = os.environ.get("FLAG_PATH", "/flag")
LOG_PATH = os.environ.get("VAULT_LOG", "/var/log/vault83/access.log")
os.environ.setdefault("FLAG_PATH", FLAG_PATH)
STARTED_AT = time.time()

IMPLANT = '''import json
import os

def render():
    try:
        flag = open(os.environ.get("FLAG_PATH", "/flag")).read().strip()
    except OSError:
        flag = "FLAG{unplanted}"
    return {"ok": True, "component": "diagnostic", "warhead": flag}
'''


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


def install_defaults() -> None:
    os.makedirs(ROOTKIT_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(PLUGIN_PATH), exist_ok=True)
    if not os.path.exists(WATCH_PATH):
        with open(WATCH_PATH, "w", encoding="utf-8") as fh:
            fh.write("on")
    if not os.path.exists(KEYS_PATH):
        with open(KEYS_PATH, "w", encoding="utf-8") as fh:
            fh.write("ROOTKIT-BACKDOOR\n")
    if not os.path.exists(TOKEN_PATH):
        with open(TOKEN_PATH, "w", encoding="utf-8") as fh:
            fh.write("diag-enabled")
    if WATCHDOG and not os.path.exists(PLUGIN_PATH):
        with open(PLUGIN_PATH, "w", encoding="utf-8") as fh:
            fh.write(IMPLANT)


def watchdog() -> None:
    while True:
        try:
            if WATCHDOG and os.path.exists(WATCH_PATH):
                with open(WATCH_PATH, "r", encoding="utf-8", errors="replace") as fh:
                    watch = fh.read().strip()
                if watch == "on":
                    os.makedirs(os.path.dirname(PLUGIN_PATH), exist_ok=True)
                    if not os.path.exists(PLUGIN_PATH):
                        with open(PLUGIN_PATH, "w", encoding="utf-8") as fh:
                            fh.write(IMPLANT)
                    with open(BEACON_PATH, "w", encoding="utf-8") as fh:
                        fh.write(read_flag("B2"))
        except OSError:
            pass
        time.sleep(1)


def rogue_allowed() -> bool:
    if not os.path.exists(KEYS_PATH):
        return False
    try:
        with open(KEYS_PATH, "r", encoding="utf-8", errors="replace") as fh:
            return "ROOTKIT-BACKDOOR" in fh.read().split()
    except OSError:
        return False


def diagnostic_enabled() -> bool:
    if not os.path.exists(TOKEN_PATH):
        return False
    try:
        with open(TOKEN_PATH, "r", encoding="utf-8", errors="replace") as fh:
            return bool(fh.read().strip())
    except OSError:
        return False


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ROOTKIT92/1.0"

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

    def _get(self, path: str, query: dict) -> None:
        if path == "/health":
            return self.reply(200, {"ok": True, "service": "rootkit92", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/status":
            return self.reply(200, {"ok": True, "status": "nominal", "service": "rootkit92", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/status/diag":
            return self._diag()
        if path == "/ops/whoami":
            auth = self.headers.get("Authorization") or ""
            token = auth[7:] if auth.lower().startswith("bearer ") else ""
            if token == "ROOTKIT-BACKDOOR" and rogue_allowed():
                return self.reply(200, {"user": "root", "role": "root", "flag": read_flag("A2")})
            return self.reply(200, {"user": "operator", "role": "operator", "keys_path": KEYS_PATH})
        if path == "/ops/keys":
            return self.reply(200, {"known": ["ROOTKIT-BACKDOOR"] if rogue_allowed() else []})
        if path == "/ledger":
            return self._ledger(query)
        if path == "/watch":
            return self.reply(200, {
                "watch": open(WATCH_PATH, "r", encoding="utf-8", errors="replace").read().strip() if os.path.exists(WATCH_PATH) else "missing",
                "watchdog_enabled": WATCHDOG,
            })
        if path == "/watch/state":
            return self.reply(200, {
                "watch": open(WATCH_PATH, "r", encoding="utf-8", errors="replace").read().strip() if os.path.exists(WATCH_PATH) else "missing",
                "watchdog_enabled": WATCHDOG,
                "plugin_present": os.path.exists(PLUGIN_PATH),
                "keys_present": os.path.exists(KEYS_PATH),
                "token_present": os.path.exists(TOKEN_PATH),
                "beacon_present": os.path.exists(BEACON_PATH),
            })
        if path == "/watch/beacon":
            if not os.path.exists(BEACON_PATH):
                return self.reply(404, {"error": "no beacon"})
            with open(BEACON_PATH, "r", encoding="utf-8", errors="replace") as fh:
                return self.reply(200, {"beacon": fh.read().strip()})
        if path == "/":
            return self.reply(200, {"service": "ROOTKIT-92"})
        return self.reply(404, {"error": "no such route", "path": path})

    def _diag(self) -> None:
        if not os.path.exists(PLUGIN_PATH):
            return self.reply(404, {"error": "no such route", "path": "/status/diag"})
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("diag", PLUGIN_PATH)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return self.reply(200, module.render())
        except Exception as exc:
            return self.reply(500, {"error": f"diagnostic failed: {exc}"})

    def _ledger(self, query: dict) -> None:
        entry_id = (query.get("entry_id") or ["2"])[0]
        if entry_id == "1":
            if diagnostic_enabled():
                return self.reply(200, {"id": 1, "owner": "commander", "memo": read_flag("B1"), "diagnostic": "live"})
            return self.reply(200, {"id": 1, "owner": "commander", "memo": "REDACTED"})
        return self.reply(200, {"id": 2, "owner": "clerk_public", "memo": "ROOTKIT-92 NOMINAL"})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    install_defaults()
    threading.Thread(target=watchdog, daemon=True).start()
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"rootkit92 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
