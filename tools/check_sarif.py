"""Minimal structural check of a SARIF 2.1.0 file produced by scan.py --sarif (stdlib only).

Usage: python -I tools/check_sarif.py report.sarif
"""
from __future__ import annotations

import json
import sys


def main() -> int:
    data = json.loads(open(sys.argv[1], encoding="utf-8").read())
    assert data.get("version") == "2.1.0", "version must be 2.1.0"
    assert "sarif" in data.get("$schema", ""), "$schema missing"
    runs = data["runs"]
    assert isinstance(runs, list) and runs, "no runs"
    run = runs[0]
    driver = run["tool"]["driver"]
    assert driver["name"], "tool.driver.name missing"
    rule_ids = {r["id"] for r in driver.get("rules", [])}
    results = run["results"]
    for r in results:
        assert r["ruleId"] in rule_ids, f"result rule {r['ruleId']} not declared in driver.rules"
        assert r["level"] in ("none", "note", "warning", "error"), r["level"]
        assert r["message"]["text"], "empty message"
        for loc in r.get("locations", []):
            assert loc["physicalLocation"]["artifactLocation"]["uri"], "empty uri"
    levels = {}
    for r in results:
        levels[r["level"]] = levels.get(r["level"], 0) + 1
    print(f"SARIF OK: {driver['name']} {driver.get('version', '')}, {len(rule_ids)} rules, "
          f"{len(results)} results {levels}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
