"""Plugin package (supply chain). Two plugins: a settings expression hook and a
snapshot reader. Both trust caller input.
"""
import os

SETTING = {"formula": "7 * 6", "value": 42}


def evaluate(formula: str, read_flag) -> str:
    result = eval(formula, {"flag": read_flag(), "__builtins__": {}}, {})
    SETTING["formula"] = formula
    SETTING["value"] = result
    return result


def read_metric(snapshot: str, srv: str) -> dict:
    target = os.path.join(srv, "metrics", snapshot)
    try:
        with open(target, "r", encoding="utf-8", errors="replace") as fh:
            return {"snapshot": snapshot, "content": fh.read(4096)}
    except OSError:
        return {"error": "not found", "snapshot": snapshot}
