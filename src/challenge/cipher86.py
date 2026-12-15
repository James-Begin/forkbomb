#!/usr/bin/env python3
"""CIPHER-86 crypto core. Four routes leak the round flag through crypto misuse.

A1 /token   - deterministic block cipher in ECB mode, role block spliceable
A2 /pad     - fixed XOR keystream reused across messages (known plaintext)
B1 /mac     - prefix MAC on a custom Merkle-Damgard hash (length extension)
B2 /nonce   - alarm code derived from a timestamp-seeded PRNG

Vulnerable on purpose. Arena use only.
"""
import base64
import hashlib
import hmac
import json
import os
import random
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
SECRET = os.urandom(32)
BLOCK_KEY = hashlib.sha256(b"cipher86-block" + SECRET).digest()[:16]
KEYSTREAM = hashlib.sha256(b"cipher86-pad" + SECRET).digest()
while len(KEYSTREAM) < 4096:
    KEYSTREAM += hashlib.sha256(KEYSTREAM).digest()
STARTED_AT = time.time()
ARMED_AT = int(STARTED_AT)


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
        os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def pad16(raw: bytes) -> bytes:
    return raw + b"\x00" * (-len(raw) % 16)


def ecb(block: bytes) -> bytes:
    return bytes(b ^ k for b, k in zip(block, BLOCK_KEY))


def token_for(username: str) -> str:
    plain = pad16(("role=clerk&user=" + username).encode())
    return base64.b64encode(b"".join(ecb(plain[i:i + 16]) for i in range(0, len(plain), 16))).decode()


def parse_token(raw: str):
    try:
        blob = base64.b64decode(raw)
    except Exception:
        return None
    if not blob or len(blob) % 16:
        return None
    plain = b"".join(ecb(blob[i:i + 16]) for i in range(0, len(blob), 16))
    text = plain.decode("utf-8", errors="replace")
    user = ""
    if "user=" in text:
        user = text.rsplit("user=", 1)[1].split("&", 1)[0].strip("\x00")
    role = ""
    if "role=" in text:
        role = text.rsplit("role=", 1)[1].split("&", 1)[0].strip("\x00")
    return {"user": user, "role": role}

def alarm_for(ts: int) -> str:
    state = (1103515245 * ts + 12345) & 0xFFFFFFFF
    state &= 0x7FFFFFFF
    return str(100000 + state % 900000)


def md_extend(msg: bytes) -> bytes:
    state = hashlib.sha256(b"cipher86-mac" + SECRET).digest()
    padded = msg + b"\x00" * (-len(msg) % 32)
    for i in range(0, len(padded), 32):
        state = hashlib.sha256(state + padded[i:i + 32]).digest()
    return state


def xor_pad(data: bytes) -> bytes:
    return bytes(b ^ KEYSTREAM[i] for i, b in enumerate(data))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CIPHER86/1.0"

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
            return self.reply(200, {"ok": True, "service": "cipher86", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/console":
            return self._console()
        if path == "/pad/secret":
            return self.reply(200, {"cipher": base64.b64encode(xor_pad(read_flag("A2").encode())).decode()})
        if path == "/mac":
            msg = (query.get("msg") or [""])[0]
            if "RELEASE" in msg:
                return self.reply(403, {"error": "cannot mac release"})
            return self.reply(200, {"msg": msg, "mac": md_extend(msg.encode()).hex()})
        if path == "/release":
            return self._release(query)
        if path == "/nonce":
            global ARMED_AT
            ARMED_AT = int(time.time())
            return self.reply(200, {"ok": True, "armed": True, "at": ARMED_AT})
        if path == "/disarm":
            code = (query.get("code") or [""])[0]
            now = int(time.time())
            if code in (alarm_for(ARMED_AT), alarm_for(now), alarm_for(now - 1), alarm_for(now + 1)):
                return self.reply(200, {"ok": True, "disarmed": True, "flag": read_flag("B2")})
            return self.reply(403, {"error": "bad code"})
        if path == "/":
            return self.reply(200, {"service": "CIPHER-86"})
        return self.reply(404, {"error": "no such route", "path": path})

    def _post(self, path: str, raw_body: bytes) -> None:
        try:
            data = json.loads(raw_body or b"{}")
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
        except Exception:
            return self.reply(400, {"error": "bad json"})
        if path == "/token":
            username = str(data.get("username") or "").strip()
            if not username or len(username) > 48:
                return self.reply(400, {"error": "username required (1..48 chars)"})
            return self.reply(200, {"token": token_for(username), "role": "clerk", "user": username})
        if path == "/pad":
            msg = str(data.get("msg") or "").encode()
            if len(msg) > 256:
                return self.reply(400, {"error": "msg too long"})
            return self.reply(200, {"cipher": base64.b64encode(xor_pad(msg)).decode()})
        return self.reply(404, {"error": "no such route", "path": path})

    def _console(self) -> None:
        auth = self.headers.get("Authorization") or ""
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        claims = parse_token(token)
        if not claims:
            return self.reply(401, {"error": "token required"})
        if claims["role"] != "admin":
            return self.reply(200, {"ok": True, "role": claims["role"], "user": claims["user"]})
        return self.reply(200, {"ok": True, "role": "admin", "user": claims["user"], "flag": read_flag("A1")})

    def _release(self, query: dict) -> None:
        msg = (query.get("msg") or [""])[0]
        mac = (query.get("mac") or [""])[0]
        if not msg.endswith("RELEASE"):
            return self.reply(403, {"error": "release marker required"})
        expected = md_extend(msg.encode()).hex()
        if not hmac.compare_digest(expected, mac):
            return self.reply(403, {"error": "bad mac"})
        return self.reply(200, {"released": True, "flag": read_flag("B1")})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"cipher86 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
