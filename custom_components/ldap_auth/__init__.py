"""Directory sign-in for OpenLDAP and Active Directory."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, cast

from homeassistant.auth.providers import AuthProvider
from homeassistant.components.http import StaticPathConfig
from homeassistant.const import CONF_ID, CONF_NAME, CONF_TYPE
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import (
    ConfigEntryAuthFailed,
    ConfigEntryError,
    ConfigEntryNotReady,
)
from homeassistant.helpers import config_validation as cv

from .availability import note_available, note_unreachable
from .client import (
    DirectoryAuthFailed,
    DirectoryMisconfigured,
    DirectoryUnreachable,
    LdapClient,
    has_role_group,
    settings_from_maps,
)
from .const import DATA_HTTP, DEFAULT_PROVIDER_NAME, DOMAIN
from .link import LinkView, async_register_link_panel, async_unregister_link_panel
from .provider import LdapAuthProvider
from .repairs import async_create_misconfigured, async_delete_misconfigured
from .runtime import LdapAuthConfigEntry, LdapAuthRuntimeData

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

_CORE_REQUIREMENT = "LDAP authentication requires Home Assistant Core 2026.11 or newer"


async def async_setup(hass: HomeAssistant, config: dict[str, Any]) -> bool:
    """Register the link page. The provider is added per config entry."""
    del config
    hass.data.setdefault(DOMAIN, {})
    if not _core_supports_login():
        _LOGGER.error(_CORE_REQUIREMENT)
        return False
    root = hass.data[DOMAIN]
    if not root.get(DATA_HTTP):
        hass.http.register_view(LinkView())
        panel = Path(__file__).with_name("link-panel.js")
        await hass.http.async_register_static_paths(
            [StaticPathConfig(f"/{DOMAIN}/link-panel.js", str(panel), False)]
        )
        root[DATA_HTTP] = True
    return True


async def async_setup_entry(hass: HomeAssistant, entry: LdapAuthConfigEntry) -> None:
    """Register the provider, then return.

    An unreachable directory still registers the provider before
    ``ConfigEntryNotReady``, so an open session can be checked on retry.
    A rejected bind or a standing misconfiguration removes that provider.
    """
    if not _core_supports_login():
        _LOGGER.error(_CORE_REQUIREMENT)
        raise ConfigEntryError(_CORE_REQUIREMENT)
    client = LdapClient(
        settings_from_maps(
            entry.data, entry.options, config_dir=hass.config.config_dir
        )
    )
    try:
        await hass.async_add_executor_job(client.check_connection)
        if not has_role_group(entry.options):
            raise DirectoryMisconfigured("no_role_group")
        await hass.async_add_executor_job(client.validate_filter)
    except DirectoryUnreachable:
        note_unreachable(hass, entry.entry_id)
        await _activate(hass, entry, client)
        raise ConfigEntryNotReady from None
    except DirectoryAuthFailed as err:
        await _drop_provider(hass, entry)
        raise ConfigEntryAuthFailed(str(err)) from None
    except DirectoryMisconfigured as err:
        await _drop_provider(hass, entry)
        async_create_misconfigured(hass, entry.entry_id, err.reason)
        raise ConfigEntryError from None
    except ConfigEntryError:
        await _drop_provider(hass, entry)
        raise
    except Exception as err:
        _LOGGER.error("Directory setup failed type=%s", type(err).__name__)
        await _drop_provider(hass, entry)
        raise ConfigEntryError from None

    note_available(hass, entry.entry_id)
    async_delete_misconfigured(hass, entry.entry_id)
    await _activate(hass, entry, client)


async def async_unload_entry(hass: HomeAssistant, entry: LdapAuthConfigEntry) -> bool:
    """Remove this provider. Local sign-in and any repair stay."""
    await _drop_provider(hass, entry)
    return True


async def async_remove_entry(hass: HomeAssistant, entry: LdapAuthConfigEntry) -> None:
    """Drop a provider left in place while setup is retrying."""
    await _drop_provider(hass, entry)


async def _activate(
    hass: HomeAssistant, entry: LdapAuthConfigEntry, client: LdapClient
) -> None:
    """Insert this entry's provider and keep the link panel available."""
    provider = _insert_provider(hass, entry, client)
    entry.runtime_data = LdapAuthRuntimeData(client=client, provider=provider)
    await _sync_panel(hass)


async def _drop_provider(hass: HomeAssistant, entry: LdapAuthConfigEntry) -> None:
    """Remove this entry's provider. The panel stays while another remains."""
    _provider_map(hass).pop((DOMAIN, entry.entry_id), None)
    if hasattr(entry, "runtime_data"):
        object.__delattr__(entry, "runtime_data")
    await _sync_panel(hass)


async def _sync_panel(hass: HomeAssistant) -> None:
    """Show the link panel while any directory provider is registered."""
    if "frontend" not in hass.config.components:
        return
    if any(key[0] == DOMAIN for key in _provider_map(hass)):
        await async_register_link_panel(hass)
        return
    await async_unregister_link_panel(hass)


def _core_supports_login() -> bool:
    return callable(getattr(AuthProvider, "async_can_start_login", None))


def _provider_map(hass: HomeAssistant) -> dict[tuple[str, str | None], AuthProvider]:
    return cast(
        dict[tuple[str, str | None], AuthProvider],
        getattr(hass.auth, "_providers"),
    )


def _insert_provider(
    hass: HomeAssistant, entry: LdapAuthConfigEntry, client: LdapClient
) -> LdapAuthProvider:
    name = str(entry.options.get("provider_name", DEFAULT_PROVIDER_NAME)).strip()
    provider = LdapAuthProvider(
        hass,
        getattr(hass.auth, "_store"),
        {
            CONF_TYPE: DOMAIN,
            CONF_ID: entry.entry_id,
            CONF_NAME: name or DEFAULT_PROVIDER_NAME,
        },
        entry=entry,
        client=client,
    )
    _provider_map(hass)[(DOMAIN, entry.entry_id)] = provider
    return provider
