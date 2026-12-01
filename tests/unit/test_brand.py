"""Committed brand PNGs match the sizes the render script is supposed to write."""

from __future__ import annotations

import struct
from pathlib import Path

BRAND = Path(__file__).resolve().parents[2] / "custom_components" / "ldap_auth" / "brand"
_MAGIC = b"\x89PNG\r\n\x1a\n"


def _size(name: str) -> tuple[int, int]:
    data = (BRAND / name).read_bytes()
    assert data.startswith(_MAGIC)
    assert data[12:16] == b"IHDR"
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def test_icon_and_logo_dimensions() -> None:
    """Icons are square. Logos are wider than they are tall, at the two required sizes."""
    assert _size("icon.png") == (256, 256)
    assert _size("icon@2x.png") == (512, 512)
    width, height = _size("logo.png")
    assert min(width, height) == 256
    assert width > height
    width, height = _size("logo@2x.png")
    assert min(width, height) == 512
    assert width > height
