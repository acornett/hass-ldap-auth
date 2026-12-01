"""Diagnostics download. The bind password is redacted."""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant

from .const import CONF_BIND_PASSWORD, REDACTED
from .runtime import LdapAuthConfigEntry


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: LdapAuthConfigEntry
) -> dict[str, Any]:
    """Return connection settings and the group mapping."""
    del hass
    data = dict(entry.data)
    password = str(data.get(CONF_BIND_PASSWORD, ""))
    data[CONF_BIND_PASSWORD] = REDACTED if password else ""
    return {"data": data, "options": dict(entry.options)}
