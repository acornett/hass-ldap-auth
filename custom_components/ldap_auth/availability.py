"""One unavailable log line, and one line when the directory returns."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.core import HomeAssistant

from .const import DATA_DOWN, DOMAIN

_LOGGER = logging.getLogger(__name__)


def down_flags(hass: HomeAssistant) -> dict[str, bool]:
    """Flags keyed by config entry id. They survive a setup that stores nothing else."""
    root: dict[str, Any] = hass.data.setdefault(DOMAIN, {})
    flags = root.setdefault(DATA_DOWN, {})
    if not isinstance(flags, dict):
        flags = {}
        root[DATA_DOWN] = flags
    return flags


def note_unreachable(hass: HomeAssistant, entry_id: str) -> None:
    """Log once while the directory stays unreachable."""
    flags = down_flags(hass)
    if flags.get(entry_id):
        return
    flags[entry_id] = True
    _LOGGER.warning("Directory %s is unavailable", entry_id)


def note_available(hass: HomeAssistant, entry_id: str) -> None:
    """Log once when a later attempt succeeds after a failure."""
    flags = down_flags(hass)
    if not flags.get(entry_id):
        return
    flags[entry_id] = False
    _LOGGER.info("Directory %s is available", entry_id)
