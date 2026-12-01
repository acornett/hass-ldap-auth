"""Fail unless the English translation file matches strings.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "custom_components" / "ldap_auth"


def main() -> int:
    """Compare the two JSON documents."""
    source = json.loads((ROOT / "strings.json").read_text(encoding="utf-8"))
    english = json.loads((ROOT / "translations" / "en.json").read_text(encoding="utf-8"))
    if source != english:
        print("translations/en.json does not match strings.json")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
