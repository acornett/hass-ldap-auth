"""Directory sign-in creates a user and refreshes the role."""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from typing import Any

import probatio
import pytest
from homeassistant.auth import InvalidAuthError
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.auth.models import Credentials
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant.common import CLIENT_ID

from custom_components.ldap_auth.const import (
    DIRECTORY_CHECK_INTERVAL,
    DIRECTORY_UNREACHABLE_GRACE,
    DOMAIN,
)
from custom_components.ldap_auth.link import async_link_directory
from custom_components.ldap_auth.provider import _Pending
from tests.conftest import KIDS, PASSWORD, setup_entry, start_login, submit_login
from tests.ldap_fake import DirectoryDouble

GRACE = "uid=grace,ou=users,dc=example,dc=com"
ADA = "uid=ada,ou=users,dc=example,dc=com"
PARENTS = "cn=parents,ou=groups,dc=example,dc=com"


def _groups(user: Any) -> set[str]:
    return {group.id for group in user.groups}


def _directory_users(users: list[Any]) -> list[Any]:
    return [
        user
        for user in users
        if any(
            credential.auth_provider_type == DOMAIN for credential in user.credentials
        )
    ]


async def _form(hass: HomeAssistant, entry: Any, username: str, password: str) -> dict[str, Any]:
    started = await start_login(hass, entry)
    assert started["type"] is FlowResultType.FORM
    return await submit_login(hass, started["flow_id"], username, password)


async def _user(hass: HomeAssistant, entry: Any, username: str, password: str = PASSWORD) -> Any:
    result = await _form(hass, entry, username, password)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    return await hass.auth.async_get_or_create_user(result["result"])


async def test_sign_in_assigns_roles_and_runs_off_the_test_thread(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """Ada is an administrator. Grace is a local-only user. Pat is both."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    before = len(ldap_double.threads)

    ada = await _user(hass, entry, "ada")
    assert ada.name == "Ada"
    assert ada.is_active is True
    assert ada.is_owner is False
    assert _groups(ada) == {GROUP_ID_ADMIN}
    assert ada.local_only is False

    grace = await _user(hass, entry, "grace")
    assert grace.name == "Grace"
    assert _groups(grace) == {GROUP_ID_USER}
    assert grace.local_only is True

    pat = await _user(hass, entry, "pat")
    assert _groups(pat) == {GROUP_ID_ADMIN}
    assert pat.local_only is True

    assert ldap_double.threads[before:]
    assert all(
        thread is not threading.current_thread() and thread is not threading.main_thread()
        for thread in ldap_double.threads[before:]
    )


async def test_later_sign_in_updates_the_group_and_keeps_the_name(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """A directory rename does not change the Home Assistant display name."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    grace = await _user(hass, entry, "grace")

    ldap_double.entries[KIDS]["member"].remove(GRACE)
    ldap_double.entries[PARENTS]["member"].append(GRACE)
    ldap_double.entries[GRACE]["cn"] = ["Renamed Grace"]

    again = await _user(hass, entry, "Grace")
    assert again.id == grace.id
    assert again.name == "Grace"
    assert _groups(again) == {GROUP_ID_ADMIN}
    assert again.local_only is False


async def test_owner_group_is_not_changed(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """Signing in does not demote the owner who linked this directory account."""
    owner = await hass.auth.async_create_user(
        "Owner", group_ids=[GROUP_ID_ADMIN], local_only=False
    )
    entry = await setup_entry(hass)
    assert await async_link_directory(hass, owner, "ada", PASSWORD) is None

    ldap_double.entries[PARENTS]["member"].remove(ADA)
    ldap_double.entries[KIDS]["member"].append(ADA)
    ldap_double.entries[ADA]["cn"] = ["Renamed Ada"]

    again = await _user(hass, entry, "ada")
    assert again.id == owner.id
    assert again.is_owner is True
    assert again.name == "Owner"
    assert _groups(again) == {GROUP_ID_ADMIN}
    assert again.local_only is False


async def test_denials_share_one_form_error_and_omit_the_password(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """A bad password, an unknown user, and a missing group look the same on the form."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    caplog.set_level(logging.INFO)
    secret = "printed-secret-value"

    bad = await _form(hass, entry, "ada", secret)
    missing = await _form(hass, entry, "nobody", PASSWORD)
    sam = await _form(hass, entry, "sam", PASSWORD)

    for result in (bad, missing, sam):
        assert result["type"] is FlowResultType.FORM
        assert result["errors"] == {"base": "invalid_auth"}
    assert "reason=invalid_auth" in caplog.text
    assert "username=ada" in caplog.text
    assert "reason=unknown_user" in caplog.text
    assert "username=nobody" in caplog.text
    assert "reason=missing_group" in caplog.text
    assert "username=sam" in caplog.text
    assert secret not in caplog.text
    assert PASSWORD not in caplog.text
    assert _directory_users(await hass.auth.async_get_users()) == []


async def test_service_account_cannot_become_a_user(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """The bind account is refused even when the search finds it."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass, data={"base_dn": "dc=example,dc=com"})
    caplog.set_level(logging.INFO)
    result = await _form(hass, entry, "auth", PASSWORD)
    assert result["errors"] == {"base": "invalid_auth"}
    assert "reason=service_account" in caplog.text
    assert "username=auth" in caplog.text
    assert _directory_users(await hass.auth.async_get_users()) == []


async def test_create_users_off_blocks_a_new_account_only(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """An existing directory user can still sign in when creation is off."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    grace = await _user(hass, entry, "grace")
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "create_users": False}
    )
    caplog.set_level(logging.INFO)
    denied = await _form(hass, entry, "ada", PASSWORD)
    assert denied["errors"] == {"base": "invalid_auth"}
    assert "reason=create_users" in caplog.text
    again = await _user(hass, entry, "grace")
    assert again.id == grace.id

    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "create_users": "off"}
    )
    still = await _form(hass, entry, "pat", PASSWORD)
    assert still["errors"] == {"base": "invalid_auth"}


async def test_missing_pending_meta_is_not_an_administrator(hass: HomeAssistant) -> None:
    """A credential with no completed bind does not become an administrator."""
    entry = await setup_entry(hass)
    provider = hass.auth.get_auth_provider(DOMAIN, entry.entry_id)
    assert provider is not None
    credentials = Credentials(
        auth_provider_type=DOMAIN,
        auth_provider_id=entry.entry_id,
        data={"username": "orphan"},
    )
    meta = await provider.async_user_meta_for_credentials(credentials)
    assert meta.is_active is False
    assert meta.group == GROUP_ID_USER
    assert meta.local_only is True
    assert meta.name == "orphan"


async def test_login_while_the_directory_is_down_logs_once(
    hass: HomeAssistant, ldap_double: DirectoryDouble, caplog: pytest.LogCaptureFixture
) -> None:
    """A later successful sign-in is the single recovery line."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    ldap_double.fail = "down"
    caplog.set_level(logging.INFO)
    first = await _form(hass, entry, "ada", PASSWORD)
    second = await _form(hass, entry, "ada", PASSWORD)
    assert first["errors"] == {"base": "directory_unavailable"}
    assert second["errors"] == {"base": "directory_unavailable"}
    assert caplog.text.count("is unavailable") == 1
    assert "reason=unreachable" in caplog.text

    ldap_double.fail = None
    ada = await _user(hass, entry, "ada")
    assert ada.name == "Ada"
    assert caplog.text.count("is available") == 1


def _directory_credential(user: Any) -> Credentials:
    return next(
        credential
        for credential in user.credentials
        if credential.auth_provider_type == DOMAIN
    )


def _age_checked(provider: Any, username: str, seconds: float) -> None:
    decision = provider._decisions[username.casefold()]
    decision.checked_at -= seconds


async def _refresh(hass: HomeAssistant, user: Any) -> Any:
    return await hass.auth.async_create_refresh_token(
        user, CLIENT_ID, credential=_directory_credential(user)
    )


class _FakeMfa:
    """One code, enabled for a single Home Assistant user."""

    id = "fake"
    name = "Fake"
    MAX_RETRY_TIME = 3

    def __init__(self, user_id: str) -> None:
        self._user_id = user_id

    @property
    def input_schema(self) -> probatio.Schema:
        return probatio.Schema({probatio.Required("code"): str})

    async def async_is_user_setup(self, user_id: str) -> bool:
        return user_id == self._user_id

    async def async_validate(self, user_id: str, user_input: dict[str, str]) -> bool:
        del user_id
        return user_input.get("code") == "123456"


async def test_lost_role_ends_the_session_on_the_next_refresh(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """A completed denial ends this credential. The user stays active."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    ada = await _user(hass, entry, "ada")
    refresh = await _refresh(hass, ada)
    provider = entry.runtime_data.provider
    ldap_double.entries[PARENTS]["member"].remove(ADA)
    _age_checked(provider, "ada", DIRECTORY_CHECK_INTERVAL + 1)

    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    decision = provider._decisions["ada"]
    assert decision.allowed is False
    assert decision.allowed_at is None
    assert ada.is_active is True

    decision.checked_at -= DIRECTORY_CHECK_INTERVAL + 1
    with pytest.raises(InvalidAuthError):
        hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    assert provider._decisions["ada"].allowed is False
    assert ada.is_active is True


async def test_refresh_updates_a_changed_role_and_keeps_an_unchanged_one(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """A new group is written on refresh. The same group does not write again."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    grace = await _user(hass, entry, "grace")
    refresh = await _refresh(hass, grace)
    provider = entry.runtime_data.provider
    ldap_double.entries[KIDS]["member"].remove(GRACE)
    ldap_double.entries[PARENTS]["member"].append(GRACE)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "create_users": False}
    )
    _age_checked(provider, "grace", DIRECTORY_CHECK_INTERVAL + 1)

    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    assert _groups(grace) == {GROUP_ID_ADMIN}
    assert grace.local_only is False

    _age_checked(provider, "grace", DIRECTORY_CHECK_INTERVAL + 1)
    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    assert _groups(grace) == {GROUP_ID_ADMIN}
    assert grace.local_only is False


async def test_unreachable_refresh_uses_the_grace_period(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """An outage keeps a recent success, then ends the session."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    ada = await _user(hass, entry, "ada")
    refresh = await _refresh(hass, ada)
    provider = entry.runtime_data.provider
    allowed_at = provider._decisions["ada"].allowed_at
    ldap_double.fail = "down"
    _age_checked(provider, "ada", DIRECTORY_CHECK_INTERVAL + 1)

    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    decision = provider._decisions["ada"]
    assert decision.allowed is None
    assert decision.allowed_at == allowed_at
    assert hass.auth.async_create_access_token(refresh)

    decision.allowed_at = time.monotonic() - DIRECTORY_UNREACHABLE_GRACE - 1
    with pytest.raises(InvalidAuthError):
        hass.auth.async_create_access_token(refresh)


async def test_owner_refresh_does_not_change_the_owner(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """The owner keeps the session and the administrator group."""
    owner = await hass.auth.async_create_user(
        "Owner", group_ids=[GROUP_ID_ADMIN], local_only=False
    )
    entry = await setup_entry(hass)
    assert await async_link_directory(hass, owner, "ada", PASSWORD) is None
    refresh = await _refresh(hass, owner)
    provider = entry.runtime_data.provider
    ldap_double.entries[PARENTS]["member"].remove(ADA)
    ldap_double.entries[KIDS]["member"].append(ADA)
    _age_checked(provider, "ada", DIRECTORY_CHECK_INTERVAL + 1)

    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    assert "ada" not in provider._inflight
    assert _groups(owner) == {GROUP_ID_ADMIN}
    assert owner.local_only is False

    await provider._recheck("ada")
    assert _groups(owner) == {GROUP_ID_ADMIN}
    assert owner.local_only is False
    assert provider._decisions["ada"].allowed is True


async def test_missing_cache_allows_one_refresh_then_records_the_answer(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """A restart allows the current refresh and checks before the next one."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    ada = await _user(hass, entry, "ada")
    refresh = await _refresh(hass, ada)
    provider = entry.runtime_data.provider
    provider._decisions.clear()

    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    assert provider._decisions["ada"].allowed is True

    provider._decisions.clear()
    ldap_double.fail = "down"
    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()
    missed = provider._decisions["ada"]
    assert missed.allowed is None
    assert missed.allowed_at is None
    with pytest.raises(InvalidAuthError):
        hass.auth.async_create_access_token(refresh)


async def test_recheck_denies_a_missing_person_and_a_missing_group(
    hass: HomeAssistant,
) -> None:
    """No account and an account with no role are both completed denials."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    provider = entry.runtime_data.provider

    await provider._recheck("nobody")
    await provider._recheck("sam")
    await provider._recheck("pat")

    assert provider._decisions["nobody"].allowed is False
    assert provider._decisions["sam"].allowed is False
    assert provider._decisions["pat"].allowed is True
    assert provider._decisions["pat"].allowed_at is not None


async def test_recheck_hides_the_lookup_exception(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A lookup that raises keeps the previous success and omits the text."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    ada = await _user(hass, entry, "ada")
    refresh = await _refresh(hass, ada)
    provider = entry.runtime_data.provider
    allowed_at = provider._decisions["ada"].allowed_at

    def explode(username: str) -> None:
        del username
        raise RuntimeError("secret-recheck")

    monkeypatch.setattr(provider.client, "lookup", explode)
    caplog.set_level(logging.DEBUG)
    _age_checked(provider, "ada", DIRECTORY_CHECK_INTERVAL + 1)
    assert hass.auth.async_create_access_token(refresh)
    await hass.async_block_till_done()

    decision = provider._decisions["ada"]
    assert decision.allowed is None
    assert decision.allowed_at == allowed_at
    assert "type=RuntimeError" in caplog.text
    assert "secret-recheck" not in caplog.text
    assert hass.auth.async_create_access_token(refresh)


async def test_blank_username_and_a_busy_recheck(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A blank username ends the refresh. A check already running is not started again."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    ada = await _user(hass, entry, "ada")
    refresh = await _refresh(hass, ada)
    provider = entry.runtime_data.provider
    credential = _directory_credential(ada)
    credential.data["username"] = " "
    with pytest.raises(InvalidAuthError):
        provider.async_validate_refresh_token(refresh)

    credential.data["username"] = "ada"
    provider._inflight.add("ada")
    _age_checked(provider, "ada", DIRECTORY_CHECK_INTERVAL + 1)
    assert hass.auth.async_create_access_token(refresh)
    assert provider._inflight == {"ada"}

    async def missing_user(_credentials: Credentials) -> None:
        return None

    monkeypatch.setattr(hass.auth, "async_get_user_by_credentials", missing_user)
    provider.remember("ada", _Pending("Ada", GROUP_ID_ADMIN, False))
    await provider.async_apply_role("ada")
    assert "ada" in provider._pending
    await provider.async_apply_role("missing")
    await provider._recheck("ada")
    assert provider._decisions["ada"].allowed is True
    assert _groups(ada) == {GROUP_ID_ADMIN}


async def test_mfa_applies_the_role_only_after_the_code(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """The group stays put through the password and a bad code, then updates."""
    await hass.auth.async_create_user("Local")
    entry = await setup_entry(hass)
    grace = await _user(hass, entry, "grace")
    hass.auth._mfa_modules = OrderedDict([("fake", _FakeMfa(grace.id))])
    ldap_double.entries[KIDS]["member"].remove(GRACE)
    ldap_double.entries[PARENTS]["member"].append(GRACE)

    started = await start_login(hass, entry)
    waiting = await submit_login(hass, started["flow_id"], "grace", PASSWORD)
    assert waiting["type"] is FlowResultType.FORM
    assert waiting["step_id"] == "mfa"
    assert _groups(grace) == {GROUP_ID_USER}
    assert grace.local_only is True

    rejected = await hass.auth.login_flow.async_configure(
        waiting["flow_id"], {"code": "000000"}
    )
    assert rejected["type"] is FlowResultType.FORM
    assert rejected["errors"] == {"base": "invalid_code"}
    assert _groups(grace) == {GROUP_ID_USER}
    assert grace.local_only is True

    finished = await hass.auth.login_flow.async_configure(
        waiting["flow_id"], {"code": "123456"}
    )
    assert finished["type"] is FlowResultType.CREATE_ENTRY
    assert _groups(grace) == {GROUP_ID_ADMIN}
    assert grace.local_only is False
