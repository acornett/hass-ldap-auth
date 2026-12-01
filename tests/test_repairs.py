"""The misconfiguration repair is tied to one config entry."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant.common import MockConfigEntry

from custom_components.ldap_auth.const import DOMAIN
from custom_components.ldap_auth.repairs import (
    async_create_misconfigured,
    async_delete_misconfigured,
    misconfigured_issue_id,
)


async def test_repair_round_trip(hass: HomeAssistant) -> None:
    """Create and delete use the entry id, and a second entry is left alone."""
    first = MockConfigEntry(domain=DOMAIN, title="One")
    second = MockConfigEntry(domain=DOMAIN, title="Two")
    first.add_to_hass(hass)
    second.add_to_hass(hass)
    async_create_misconfigured(hass, first.entry_id, "bad_base")
    async_create_misconfigured(hass, second.entry_id, "missing_ca")
    registry = ir.async_get(hass)
    issue = registry.async_get_issue(DOMAIN, misconfigured_issue_id(first.entry_id))
    assert issue is not None
    assert issue.config_entry_id == first.entry_id
    assert issue.is_fixable is False
    assert issue.severity == ir.IssueSeverity.ERROR
    assert issue.translation_key == "misconfigured"
    assert issue.translation_placeholders == {"reason": "bad_base"}

    async_delete_misconfigured(hass, first.entry_id)
    assert registry.async_get_issue(DOMAIN, misconfigured_issue_id(first.entry_id)) is None
    other = registry.async_get_issue(DOMAIN, misconfigured_issue_id(second.entry_id))
    assert other is not None
    assert other.translation_placeholders == {"reason": "missing_ca"}
