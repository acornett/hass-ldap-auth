"""The down flag survives a value that is not a dict."""

from __future__ import annotations

from homeassistant.core import HomeAssistant

from custom_components.ldap_auth.availability import note_unreachable
from custom_components.ldap_auth.const import DATA_DOWN, DOMAIN


async def test_a_corrupt_flag_is_replaced(hass: HomeAssistant) -> None:
    """Setup can run again after something else stored a non-dict under the key."""
    hass.data[DOMAIN] = {DATA_DOWN: ["not-a-dict"]}
    note_unreachable(hass, "entry-1")
    assert hass.data[DOMAIN][DATA_DOWN] == {"entry-1": True}
