#!/usr/bin/env python3
"""STATE-88 clearinghouse. Four routes leak the round flag through state,
race, and sign/validation mistakes.

A1 /transfer - check-then-act balance (concurrent double spend)
A2 /wf       - workflow stage trusts the caller (force to APPROVED)
B1 /cart     - quantity sign not validated (negative credit minting)
B2 /session  - session ids are sha256(username)[:16] (predictable)

Vulnerable on purpose. Arena use only.
"""
import hashlib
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
FLAG_PATH = os.environ.get("FLAG_PATH", "/flag")
LOG_PATH = os.environ.get("VAULT_LOG", "/var/log/vault83/access.log")
os.environ.setdefault("FLAG_PATH", FLAG_PATH)
STARTED_AT = time.time()

STATE = {"balance": 1000, "stage": "DRAFT", "credit": 0, "issued": 0}
LOCK = threading.Lock()
USERS = {"commander": {"role": "commander"}, "clerk": {"role": "clerk"}}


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


def session_for(user: str) -> str:
    return hashlib.sha256(user.encode()).hexdigest()[:16]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "STATE88/1.0"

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
            return self.reply(200, {"ok": True, "service": "state88", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/balance":
            return self.reply(200, {"balance": STATE["balance"], "credit": STATE["credit"]})
        if path == "/wf":
            return self.reply(200, {"stage": STATE["stage"]})
        if path == "/cart":
            return self.reply(200, {"items": STATE["issued"], "credit": STATE["credit"]})
        if path == "/session/whoami":
            auth = self.headers.get("Authorization") or ""
            sid = auth[7:] if auth.lower().startswith("bearer ") else ""
            for user, meta in USERS.items():
                if session_for(user) == sid:
                    if meta["role"] == "commander":
                        return self.reply(200, {"user": user, "role": meta["role"], "flag": read_flag("B2")})
                    return self.reply(200, {"user": user, "role": meta["role"]})
            return self.reply(401, {"error": "session required"})
        if path == "/":
            return self.reply(200, {"service": "STATE-88"})
        return self.reply(404, {"error": "no such route", "path": path})

    def _post(self, path: str, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
        except Exception:
            return self.reply(400, {"error": "bad json"})
        if not isinstance(data, dict):
            return self.reply(400, {"error": "bad json"})
        if path == "/transfer":
            return self._transfer(data)
        if path == "/wf/advance":
            return self._advance(data)
        if path == "/wf/execute":
            return self._execute()
        if path == "/cart":
            qty = data.get("qty")
            try:
                qty = int(qty)
            except (TypeError, ValueError):
                return self.reply(400, {"error": "qty required"})
            PRICE = 25
            STATE["credit"] += qty * PRICE
            STATE["issued"] += 1
            if qty < 0 and STATE["credit"] <= -1000:
                credit = STATE["credit"]
                STATE["credit"] = 0
                return self.reply(200, {"items": STATE["issued"], "credit": credit, "flag": read_flag("B1")})
            return self.reply(200, {"items": STATE["issued"], "credit": STATE["credit"]})
        if path == "/session/mint":
            user = str(data.get("user") or "").strip()
            if user not in USERS:
                return self.reply(404, {"error": "no such user"})
            return self.reply(200, {"user": user, "session": session_for(user)})
        return self.reply(404, {"error": "no such route", "path": path})

    def _transfer(self, data: dict) -> None:
        try:
            amount = int(data.get("amount"))
        except (TypeError, ValueError):
            return self.reply(400, {"error": "amount required"})
        if amount <= 0:
            return self.reply(400, {"error": "amount must be positive"})
        time.sleep(0.25)
        if STATE["balance"] >= amount:
            time.sleep(0.25)
            STATE["balance"] -= amount
            if STATE["balance"] < 0:
                overdrawn = STATE["balance"]
                STATE["balance"] = 1000
                return self.reply(200, {"ok": True, "balance": overdrawn, "flag": read_flag("A1")})
            return self.reply(200, {"ok": True, "balance": STATE["balance"]})
        return self.reply(402, {"error": "insufficient funds", "balance": STATE["balance"]})

    def _advance(self, data: dict) -> None:
        target = str(data.get("to") or "").strip().upper()
        if target == "APPROVED" and data.get("force"):
            STATE["stage"] = "APPROVED"
            return self.reply(200, {"stage": STATE["stage"], "approved_by": data.get("user") or "caller"})
        order = ["DRAFT", "CLEARED", "EXECUTED"]
        if target not in order:
            return self.reply(400, {"error": "unknown stage", "known": order + ["APPROVED"]})
        # Backward/forward re-staging is allowed; only the APPROVED shortcut
        # above skips the required CLEARED -> EXECUTED sequence.
        STATE["stage"] = target
        return self.reply(200, {"stage": STATE["stage"]})

    def _execute(self) -> None:
        if STATE["stage"] != "APPROVED":
            return self.reply(403, {"error": "approval required", "stage": STATE["stage"]})
        return self.reply(200, {"executed": True, "flag": read_flag("A2")})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"state88 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
