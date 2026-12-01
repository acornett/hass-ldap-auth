"""Fail unless every module clears the coverage gate."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "coverage.json"
PACKAGE = ROOT / "custom_components" / "ldap_auth"
STRICT = {"config_flow.py", "diagnostics.py"}


def main() -> int:
    """Read coverage.json and compare it with the modules on disk."""
    if not REPORT.is_file():
        print("coverage.json is missing. Run pytest with --cov-report=json.")
        return 1
    payload = json.loads(REPORT.read_text(encoding="utf-8"))
    files = payload.get("files", {})
    failed = False
    seen: set[str] = set()
    for path in sorted(PACKAGE.glob("*.py")):
        key = f"custom_components/ldap_auth/{path.name}"
        seen.add(key)
        info = files.get(key)
        if info is None:
            print(f"{path.name} has no coverage data")
            failed = True
            continue
        percent = float(info["summary"]["percent_covered"])
        if path.name in STRICT and percent < 100:
            print(f"{path.name} is {percent:.2f}%, below 100%")
            failed = True
        elif percent <= 95:
            print(f"{path.name} is {percent:.2f}%, at or below 95%")
            failed = True
    extra = [
        name
        for name in files
        if name.startswith("custom_components/ldap_auth/") and name not in seen
    ]
    if extra:
        print("coverage.json has modules that are not source files:")
        for name in extra:
            print(f"  {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
