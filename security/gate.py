#!/usr/bin/env python3
import json
import os
import sys
from collections import Counter

BASELINE = "security/baseline.json"


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def source_line(path, line):
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        return " ".join(lines[line - 1].split())
    except (OSError, IndexError, UnicodeDecodeError):
        return ""


def fingerprints(report):
    return Counter(
        (r["check_id"], r["path"].replace("\\", "/"), source_line(r["path"], r["start"]["line"]))
        for r in report.get("results", [])
    )


def write_baseline(current):
    entries = [
        {"check_id": cid, "path": path, "code": code, "count": n}
        for (cid, path, code), n in sorted(current.items())
    ]
    with open(BASELINE, "w", encoding="utf-8", newline="\n") as f:
        json.dump(entries, f, ensure_ascii=False, indent=2)
        f.write("\n")


def read_baseline():
    return Counter({(e["check_id"], e["path"], e["code"]): e["count"] for e in read_json(BASELINE)})


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    current = fingerprints(read_json(os.environ.get("SEMGREP_REPORT", "semgrep.json")))
    if "--update-baseline" in sys.argv:
        write_baseline(current)
        print(f"Базову лінію оновлено: {sum(current.values())} знахідок")
        return 0
    new = current - read_baseline()
    if new:
        print(f"GATE FAILED: нових знахідок відносно базової лінії: {sum(new.values())}")
        for cid, path, code in sorted(new):
            print(f"  + {cid} @ {path}: {code}")
        return 1
    print("GATE PASSED: нових знахідок немає")
    return 0


if __name__ == "__main__":
    sys.exit(main())
