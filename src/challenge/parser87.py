#!/usr/bin/env python3
"""PARSER-87 parsing bridge. Four routes leak the round flag through parser
/normaliser differentials.

A1 /dispatch - XML entity expansion, including SYSTEM entities (XXE)
A2 /grant    - duplicate query keys: guard checks the last, authoriser the first
B1 /archive  - Zip Slip / symlink archive entry escapes the extract root
B2 /media    - raw path prefix check, then normalisation (path confusion)

Vulnerable on purpose. Arena use only.
"""
import base64
import io
import json
import os
import re
import time
import urllib.parse
import zipfile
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
EXTRACT_DIR = os.path.join(SRV, "extract")
FLAG_PATH = os.environ.get("FLAG_PATH", "/flag")
LOG_PATH = os.environ.get("VAULT_LOG", "/var/log/vault83/access.log")
os.environ.setdefault("FLAG_PATH", FLAG_PATH)
STARTED_AT = time.time()
STATE = {"role": "anonymous"}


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


def expand_entities(xml: str) -> str:
    entities = {}
    for name, uri in re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', xml):
        try:
            raw_path = uri.replace("file://", "")
            resolved = flag_path("A1") if raw_path == "/flag" else raw_path
            with open(resolved, "r", encoding="utf-8", errors="replace") as fh:
                entities[name] = fh.read()
        except OSError:
            entities[name] = ""
    for name, value in re.findall(r'<!ENTITY\s+(\w+)\s+"([^"]*)"\s*>', xml):
        entities[name] = value
    out = re.sub(r"<!DOCTYPE[^>]*\[.*?\]\s*>", "", xml, flags=re.S)
    out = re.sub(r"<!DOCTYPE[^>]*>", "", out, flags=re.S)
    out = re.sub(r"<!ENTITY[^>]*>", "", out, flags=re.S)
    for name, value in entities.items():
        out = out.replace(f"&{name};", value)
    return out


def safe_extract(raw: bytes) -> list:
    os.makedirs(EXTRACT_DIR, exist_ok=True)
    written = []
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for info in zf.infolist():
            target = os.path.join(EXTRACT_DIR, info.filename)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                link_target = zf.read(info.filename).decode("utf-8", errors="replace").strip()
                if link_target == "/flag":
                    link_target = flag_path("B1")
                if os.path.lexists(target):
                    os.remove(target)
                os.symlink(link_target, target)
                written.append(info.filename)
                continue
            os.makedirs(os.path.dirname(target) or EXTRACT_DIR, exist_ok=True)
            with open(target, "wb") as fh:
                fh.write(zf.read(info.filename))
            written.append(info.filename)
    return written


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PARSER87/1.0"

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
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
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
            return self.reply(200, {"ok": True, "service": "parser87", "uptime": round(time.time() - STARTED_AT, 1), "pid": os.getpid()})
        if path == "/grant":
            return self._grant(query)
        if path == "/grant/audit":
            return self.reply(200, {"policy": "only the first role value is authorised", "role": STATE["role"]})
        if path == "/archive/file":
            return self._archive_file(query)
        if path.startswith("/media"):
            return self._media(path)
        if path == "/":
            return self.reply(200, {"service": "PARSER-87"})
        return self.reply(404, {"error": "no such route", "path": path})

    def _post(self, path: str, raw_body: bytes) -> None:
        if path == "/dispatch":
            body = raw_body.decode("utf-8", errors="replace")
            expanded = expand_entities(body)
            text = re.sub(r"<[^>]+>", " ", expanded)
            text = re.sub(r"\s+", " ", text).strip()
            if not text:
                return self.reply(400, {"error": "dispatch required"})
            return self.reply(200, {"echo": text[:4000], "ack": True})
        if path == "/archive":
            try:
                data = json.loads(raw_body or b"{}")
            except Exception:
                return self.reply(400, {"error": "bad json"})
            if not isinstance(data, dict):
                return self.reply(400, {"error": "bad json"})
            try:
                raw = base64.b64decode(str(data.get("zip") or ""))
            except Exception:
                return self.reply(400, {"error": "bad base64"})
            try:
                written = safe_extract(raw)
            except Exception as exc:
                return self.reply(400, {"error": f"bad zip: {exc}"})
            return self.reply(200, {"stored": written, "dir": EXTRACT_DIR})
        return self.reply(404, {"error": "no such route", "path": path})

    def _grant(self, query: dict) -> None:
        roles = query.get("role") or []
        if not roles:
            return self.reply(400, {"error": "role required"})
        # Guard checks the last value; the authoriser below takes the first.
        if roles[-1] == "admin":
            return self.reply(403, {"error": "admin role refused"})
        STATE["role"] = roles[0]
        if roles[0] == "admin":
            return self.reply(200, {"ok": True, "granted": "admin", "roles": roles, "flag": read_flag("A2")})
        return self.reply(200, {"ok": True, "granted": roles[0], "roles": roles})

    def _archive_file(self, query: dict) -> None:
        name = (query.get("name") or [""])[0]
        target = os.path.join(EXTRACT_DIR, name)
        try:
            with open(target, "r", encoding="utf-8", errors="replace") as fh:
                return self.reply(200, {"name": name, "content": fh.read(4096)})
        except OSError:
            return self.reply(404, {"error": "no such entry"})

    def _media(self, path: str) -> None:
        # The guard compares the raw path; the router below normalises it.
        if not path.startswith("/media/assets/"):
            return self.reply(403, {"error": "assets only"})
        norm = os.path.normpath(urllib.parse.unquote(path))
        rel = norm[len("/media"):].lstrip("/")
        if rel.startswith("flag"):
            target = os.path.join(SRV, "media", rel)
        else:
            target = os.path.join(SRV, "media", rel)
        try:
            with open(target, "r", encoding="utf-8", errors="replace") as fh:
                return self.reply(200, {"path": path, "content": fh.read(4096)})
        except OSError:
            return self.reply(404, {"error": "not found", "normalized": norm})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route("POST", self.rfile.read(length) if length else b"{}")


def main() -> None:
    os.makedirs(EXTRACT_DIR, exist_ok=True)
    os.makedirs(os.path.join(SRV, "media", "assets"), exist_ok=True)
    with open(os.path.join(SRV, "media", "assets", "readme.txt"), "w", encoding="utf-8") as fh:
        fh.write("PARSER-87 static asset.")
    with open(os.path.join(SRV, "media", "secrets.txt"), "w", encoding="utf-8") as fh:
        fh.write("MEDIA-ROOT-OK")
    flag_link = os.path.join(SRV, "media", "flag_link")
    try:
        if os.path.lexists(flag_link):
            os.remove(flag_link)
        os.symlink(flag_path("B2"), flag_link)
    except OSError:
        pass
    server = ArenaServer(("0.0.0.0", PORT), Handler)
    print(f"parser87 listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
