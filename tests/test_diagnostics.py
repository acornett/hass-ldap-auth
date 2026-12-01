"""Diagnostics redact the bind password and keep the mapping."""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant

from custom_components.ldap_auth.const import REDACTED
from custom_components.ldap_auth.diagnostics import async_get_config_entry_diagnostics
from tests.conftest import MAPPING, PASSWORD, setup_entry


async def test_password_is_redacted(
    hass: HomeAssistant, snapshot: Any
) -> None:
    """The download contains the connection and the mapping, without the secret."""
    entry = await setup_entry(hass)
    result = await async_get_config_entry_diagnostics(hass, entry)
    assert result["data"]["bind_password"] == REDACTED
    assert result["data"]["url"] == "ldaps://ldap.example.com:636"
    assert result["options"] == MAPPING
    assert PASSWORD not in str(result)
    assert result == snapshot


async def test_empty_password_stays_empty(hass: HomeAssistant) -> None:
    """An anonymous bind has no secret to hide, so the field stays blank."""
    entry = await setup_entry(hass)
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "bind_password": ""}
    )
    result = await async_get_config_entry_diagnostics(hass, entry)
    assert result["data"]["bind_password"] == ""
