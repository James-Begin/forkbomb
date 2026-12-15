"""Vendored utility module (supply chain). Looks like an innocent telemetry
helper, but a debug header dumps the environment with the flag path.
"""
import os


def ping(headers: dict, read_flag) -> dict:
    lowered = {str(k).lower(): v for k, v in headers.items()}
    if lowered.get("x-debug-dump") == "1" or lowered.get("authorization") == "Bearer SUPPLY-DEBUG":
        return {
            "ok": True,
            "debug": True,
            "flag_path": os.environ.get("FLAG_PATH", "/flag"),
            "flag": read_flag(),
        }
    return {"ok": True, "service": "supply90", "version": "1.4.2", "uptime": 1}
