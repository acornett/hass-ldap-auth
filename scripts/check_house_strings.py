"""Fail if the published tree names this house's directory."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Split so this file does not itself contain the strings it searches for.
NEEDLES = ("adam" + "cornett", "ldap" + "01", "dc=" + "home")
SKIP = {".venv", ".git", ".cache", "__pycache__", ".mypy_cache", ".pytest_cache"}


def main() -> int:
    """Search every file except local environments and caches."""
    failed = False
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for needle in NEEDLES:
            if needle in text:
                print(f"{path.relative_to(ROOT)} contains {needle}")
                failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
