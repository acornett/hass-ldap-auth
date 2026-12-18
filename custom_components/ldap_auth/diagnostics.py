"""Diagnostics download. The search account and its password are redacted."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant

from .const import CONF_BIND_DN, CONF_BIND_PASSWORD
from .runtime import LdapAuthConfigEntry

TO_REDACT = {
    CONF_BIND_DN,
    CONF_BIND_PASSWORD,
}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: LdapAuthConfigEntry
) -> dict[str, Any]:
    """Return connection settings and the group mapping."""
    del hass
    return async_redact_data(
        {"data": dict(entry.data), "options": dict(entry.options)},
        TO_REDACT,
    )
