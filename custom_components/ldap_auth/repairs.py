"""Repair issues for a directory that is configured wrongly."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN, ISSUE_MISCONFIGURED


def misconfigured_issue_id(entry_id: str) -> str:
    """Issue id that contains the config entry id."""
    return f"{ISSUE_MISCONFIGURED}_{entry_id}"


def async_create_misconfigured(
    hass: HomeAssistant, entry_id: str, reason: str
) -> None:
    """Open or replace the misconfiguration repair. Not used for downtime."""
    ir.async_create_issue(
        hass,
        DOMAIN,
        misconfigured_issue_id(entry_id),
        is_fixable=False,
        severity=ir.IssueSeverity.ERROR,
        translation_key=ISSUE_MISCONFIGURED,
        translation_placeholders={"reason": reason},
        config_entry_id=entry_id,
    )


def async_delete_misconfigured(hass: HomeAssistant, entry_id: str) -> None:
    """Drop the repair after a successful setup. Unload does not call this."""
    ir.async_delete_issue(hass, DOMAIN, misconfigured_issue_id(entry_id))
