"""Start pytest after Home Assistant's httpx alias.

Home Assistant 2026.11 aliases httpx to httpx2 on import. A pytest plugin can
import httpx first, and Home Assistant then refuses to start. Calling the
alias here runs before those plugins load.
"""

from __future__ import annotations

import sys

import httpx2

httpx2.alias_httpx()

import pytest

if __name__ == "__main__":
    raise SystemExit(pytest.main())
