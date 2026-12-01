"""Setup, teardown, repairs, and the login-provider list."""

from __future__ import annotations

import logging
from typing import Any

import pytest
from homeassistant.auth import InvalidProvider
from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import (
    ConfigEntryAuthFailed,
    ConfigEntryError,
    ConfigEntryNotReady,
)
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant.common import CLIENT_ID, MockConfigEntry

from custom_components.ldap_auth import async_remove_entry, async_setup, async_setup_entry
from custom_components.ldap_auth.client import LdapClient
from custom_components.ldap_auth.const import DOMAIN, PANEL_PATH
from custom_components.ldap_auth.provider import build_provider_config
from custom_components.ldap_auth.repairs import async_create_misconfigured
from custom_components.ldap_auth.util import make_unique_id
from tests.conftest import (
    BASE,
    PASSWORD,
    entry_kwargs,
    setup_entry,
    sign_in,
    start_login,
    submit_login,
)
from tests.ldap_fake import DirectoryDouble


def _issue(hass: HomeAssistant, entry_id: str) -> Any:
    return ir.async_get(hass).async_get_issue(DOMAIN, f"misconfigured_{entry_id}")


async def test_setup_registers_the_provider_before_it_returns(
    hass: HomeAssistant, hass_client_no_auth: Any
) -> None:
    """The login screen can offer this directory as soon as setup returns."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)

    assert entry.state is ConfigEntryState.LOADED
    provider = hass.auth.get_auth_provider(DOMAIN, entry.entry_id)
    assert provider is not None
    assert provider.type == DOMAIN
    assert provider.id == entry.entry_id
    assert provider.name == "LDAP"

    client = await hass_client_no_auth()
    response = await client.get("/auth/providers")
    assert response.status == 200
    body = await response.json()
    matched = [
        item
        for item in body["providers"]
        if item["type"] == DOMAIN and item["id"] == entry.entry_id
    ]
    assert matched == [{"name": "LDAP", "id": entry.entry_id, "type": DOMAIN}]


async def test_unreachable_logs_once_each_way(
    hass: HomeAssistant, ldap_double: DirectoryDouble, caplog: pytest.LogCaptureFixture
) -> None:
    """One warning while the directory is down, and one line when it returns."""
    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    ldap_double.fail = "down"
    caplog.set_level(logging.INFO)
    with pytest.raises(ConfigEntryNotReady):
        await async_setup_entry(hass, entry)
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is not None
    with pytest.raises(ConfigEntryNotReady):
        await async_setup_entry(hass, entry)
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is not None
    assert caplog.text.count("is unavailable") == 1
    assert entry.entry_id in caplog.text

    ldap_double.fail = None
    await async_setup_entry(hass, entry)
    assert caplog.text.count("is available") == 1
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is not None


async def test_rejected_service_account_starts_reauth_without_a_repair(
    hass: HomeAssistant, ldap_double: DirectoryDouble, caplog: pytest.LogCaptureFixture
) -> None:
    """A bad bind password asks for the password again and does not open a repair."""
    ldap_double.fail = "auth"
    caplog.set_level(logging.DEBUG)
    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id) is False
    await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is None
    assert _issue(hass, entry.entry_id) is None
    assert "bind-secret-should-not-log" not in caplog.text
    flows = hass.config_entries.flow.async_progress()
    assert any(flow["context"]["source"] == SOURCE_REAUTH for flow in flows)


async def test_bad_base_repair_survives_unload_and_clears_on_success(
    hass: HomeAssistant,
) -> None:
    """A standing configuration error is a repair. Unload leaves it. Success removes it."""
    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "base_dn": "ou=missing,dc=example,dc=com"}
    )
    assert await hass.config_entries.async_setup(entry.entry_id) is False
    await hass.async_block_till_done()

    issue = _issue(hass, entry.entry_id)
    assert issue is not None
    assert issue.config_entry_id == entry.entry_id
    assert issue.translation_placeholders == {"reason": "bad_base"}
    assert await hass.config_entries.async_unload(entry.entry_id) is True
    assert _issue(hass, entry.entry_id) is not None

    hass.config_entries.async_update_entry(entry, data={**entry.data, "base_dn": BASE})
    assert await hass.config_entries.async_setup(entry.entry_id) is True
    await hass.async_block_till_done()
    assert _issue(hass, entry.entry_id) is None


async def test_loaded_unload_leaves_a_repair_and_drops_only_this_provider(
    hass: HomeAssistant,
) -> None:
    """Unload returns True, leaves a repair, and the next directory token fails."""
    entry = await setup_entry(hass)
    async_create_misconfigured(hass, entry.entry_id, "bad_base")
    user = await sign_in(hass, entry, "grace", PASSWORD)
    refresh = await hass.auth.async_create_refresh_token(
        user, CLIENT_ID, credential=user.credentials[0]
    )
    assert hass.auth.async_create_access_token(refresh)

    owner = await hass.auth.async_create_user("Local")
    local = await hass.auth.async_create_refresh_token(owner, CLIENT_ID)
    assert hass.auth.async_create_access_token(local)

    assert await hass.config_entries.async_unload(entry.entry_id) is True
    await hass.async_block_till_done()
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is None
    assert _issue(hass, entry.entry_id) is not None
    with pytest.raises(InvalidProvider):
        hass.auth.async_create_access_token(refresh)
    assert hass.auth.async_create_access_token(local)


async def test_missing_role_and_unexpected_error(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """No role group is a repair. An unexpected error names the type and opens none."""
    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        entry,
        options={
            **entry.options,
            "admin_group": "",
            "user_group": "",
            "read_only_group": "",
        },
    )
    assert await hass.config_entries.async_setup(entry.entry_id) is False
    issue = _issue(hass, entry.entry_id)
    assert issue is not None
    assert issue.translation_placeholders == {"reason": "no_role_group"}

    def explode(self: LdapClient) -> None:
        del self
        raise RuntimeError("secret-boom-detail")

    monkeypatch.setattr(LdapClient, "check_connection", explode)
    other = MockConfigEntry(**entry_kwargs())
    other.add_to_hass(hass)
    caplog.set_level(logging.ERROR)
    assert await hass.config_entries.async_setup(other.entry_id) is False
    assert "type=RuntimeError" in caplog.text
    assert "secret-boom-detail" not in caplog.text
    assert _issue(hass, other.entry_id) is None


async def test_old_core_refuses_to_load(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Core without the login-screen hook does not register a provider."""
    from homeassistant.auth.providers import AuthProvider

    monkeypatch.delattr(AuthProvider, "async_can_start_login")
    caplog.set_level(logging.ERROR)
    assert await async_setup(hass, {}) is False
    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    with pytest.raises(ConfigEntryError):
        await async_setup_entry(hass, entry)
    assert caplog.text.count("2026.11") == 2
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is None


async def test_panel_is_added_and_removed(hass: HomeAssistant) -> None:
    """The link page is a sidebar entry while the directory entry is loaded."""
    from homeassistant.components.frontend import async_panel_exists

    hass.config.components.add("frontend")
    entry = await setup_entry(hass)
    assert async_panel_exists(hass, PANEL_PATH)
    assert await hass.config_entries.async_unload(entry.entry_id) is True
    assert not async_panel_exists(hass, PANEL_PATH)


async def test_http_registration_is_once_and_config_errors_pass_through(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A later component setup skips the link page. ConfigEntryError is not rewritten."""
    loaded = await setup_entry(hass)
    assert await async_setup(hass, {}) is True

    def boom(_options: object) -> bool:
        raise ConfigEntryError("keep")

    monkeypatch.setattr("custom_components.ldap_auth.has_role_group", boom)
    other_url = "ldaps://errors.example.com"
    entry = MockConfigEntry(
        **{
            **entry_kwargs(),
            "unique_id": make_unique_id(other_url, BASE),
            "title": "Errors",
            "data": {**entry_kwargs()["data"], "url": other_url},
        }
    )
    entry.add_to_hass(hass)
    with pytest.raises(ConfigEntryError, match="keep"):
        await async_setup_entry(hass, entry)
    assert _issue(hass, entry.entry_id) is None
    assert hass.auth.get_auth_provider(DOMAIN, loaded.entry_id) is not None
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is None


async def test_a_second_entry_does_not_register_http_again(hass: HomeAssistant) -> None:
    """The link view is registered once when a second directory is added."""
    await setup_entry(hass)
    other_url = "ldaps://other.example.com"
    second = await setup_entry(
        hass,
        data={"url": other_url},
        unique_id=make_unique_id(other_url, BASE),
        title="Other",
    )
    assert second.state is ConfigEntryState.LOADED
    assert hass.auth.get_auth_provider(DOMAIN, second.entry_id) is not None


async def test_provider_config_uses_the_entry_id(hass: HomeAssistant) -> None:
    """The provider id is the config entry id, and a blank name falls back."""
    entry = await setup_entry(hass)
    config = build_provider_config(entry)
    assert config["type"] == DOMAIN
    assert config["id"] == entry.entry_id
    assert config["name"] == "LDAP"

    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "provider_name": "   "}
    )
    assert build_provider_config(entry)["name"] == "LDAP"


async def test_down_then_rejected_bind_drops_the_provider(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """An unreachable directory keeps the provider. A rejected bind removes it."""
    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    ldap_double.fail = "down"
    with pytest.raises(ConfigEntryNotReady):
        await async_setup_entry(hass, entry)
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is not None

    ldap_double.fail = "auth"
    with pytest.raises(ConfigEntryAuthFailed):
        await async_setup_entry(hass, entry)
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is None


async def test_panel_stays_until_the_last_directory_unloads(hass: HomeAssistant) -> None:
    """Unloading one directory leaves the link page for the directory that remains."""
    from homeassistant.components.frontend import async_panel_exists

    hass.config.components.add("frontend")
    first = await setup_entry(hass)
    other_url = "ldaps://other.example.com"
    second = await setup_entry(
        hass,
        data={"url": other_url},
        unique_id=make_unique_id(other_url, BASE),
        title="Other",
    )
    assert async_panel_exists(hass, PANEL_PATH)
    assert await hass.config_entries.async_unload(first.entry_id) is True
    assert async_panel_exists(hass, PANEL_PATH)
    assert hass.auth.get_auth_provider(DOMAIN, second.entry_id) is not None
    assert await hass.config_entries.async_unload(second.entry_id) is True
    assert not async_panel_exists(hass, PANEL_PATH)


async def test_retry_keeps_the_provider_until_the_entry_is_removed(
    hass: HomeAssistant,
    ldap_double: DirectoryDouble,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Setup retry can still sign in and refresh. Removal drops the provider and the panel."""
    from homeassistant.components.frontend import async_panel_exists

    hass.config.components.add("frontend")
    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    ldap_double.fail = "down"
    caplog.set_level(logging.WARNING)
    assert await hass.config_entries.async_setup(entry.entry_id) is False
    await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.SETUP_RETRY
    provider = hass.auth.get_auth_provider(DOMAIN, entry.entry_id)
    assert provider is not None
    assert async_panel_exists(hass, PANEL_PATH)

    started = await start_login(hass, entry)
    result = await submit_login(hass, started["flow_id"], "ada", PASSWORD)
    assert result["errors"] == {"base": "directory_unavailable"}

    await hass.auth.async_create_user("Owner")
    user = await hass.auth.async_create_user("Phone")
    credentials = provider.async_create_credentials({"username": "ada"})
    await hass.auth.async_link_user(user, credentials)
    refresh = await hass.auth.async_create_refresh_token(
        user, CLIENT_ID, credential=credentials
    )
    assert hass.auth.async_create_access_token(refresh)

    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is None
    assert not async_panel_exists(hass, PANEL_PATH)
    with pytest.raises(InvalidProvider):
        hass.auth.async_create_access_token(refresh)

    await async_remove_entry(hass, entry)
    assert "Removing unknown panel" not in caplog.text
