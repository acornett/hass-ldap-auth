"""The signed-in user links a directory username from the link page."""

from __future__ import annotations

import logging
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from pytest_homeassistant.common import CLIENT_ID, MockConfigEntry

from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER

from custom_components.ldap_auth.client import Outcome
from custom_components.ldap_auth.const import DOMAIN
from custom_components.ldap_auth.link import async_link_directory
from custom_components.ldap_auth.util import make_unique_id
from tests.conftest import BASE, KIDS, PASSWORD, entry_kwargs, setup_entry
from tests.ldap_fake import DirectoryDouble


async def _client_for(hass: HomeAssistant, aiohttp_client: Any, user: Any) -> Any:
    refresh = await hass.auth.async_create_refresh_token(user, CLIENT_ID)
    token = hass.auth.async_create_access_token(refresh)
    return await aiohttp_client(
        hass.http.app, headers={"Authorization": f"Bearer {token}"}
    )


async def test_page_requires_auth_and_ignores_a_query_password(
    hass: HomeAssistant,
    hass_client: Any,
    hass_client_no_auth: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The intro is available to a signed-in user. The query string is not a password."""
    await setup_entry(hass)
    anonymous = await hass_client_no_auth()
    denied = await anonymous.get("/api/ldap_auth/link")
    assert denied.status == 401

    caplog.set_level(logging.DEBUG)
    client = await hass_client()
    response = await client.get(
        "/api/ldap_auth/link", params={"password": "query-secret-value"}
    )
    assert response.status == 200
    body = await response.json()
    assert "directory username" in body["intro"]
    assert "query-secret-value" not in body["intro"]
    logged = " ".join(
        record.getMessage()
        for record in caplog.records
        if record.name.startswith("custom_components.ldap_auth")
    )
    assert "query-secret-value" not in logged


async def test_post_links_the_signed_in_user_and_can_be_repeated(
    hass: HomeAssistant, hass_client: Any
) -> None:
    """JSON and a form body both attach the directory user to this session."""
    await setup_entry(hass)
    client = await hass_client()
    response = await client.post(
        "/api/ldap_auth/link",
        json={"username": "ada", "password": PASSWORD},
    )
    assert response.status == 200
    assert await response.json() == {"ok": True}

    user = await hass.auth.async_get_user_by_credentials(
        next(
            credential
            for person in await hass.auth.async_get_users()
            for credential in person.credentials
            if credential.data.get("username") == "ada"
        )
    )
    assert user is not None
    assert user.is_owner is False or user.name == "Mock User"

    again = await client.post(
        "/api/ldap_auth/link",
        data={"username": "Ada", "password": PASSWORD},
    )
    assert again.status == 200


async def test_conflict_only_when_another_user_already_has_the_username(
    hass: HomeAssistant, hass_client: Any, aiohttp_client: Any
) -> None:
    """The same account linking again is fine. A second account is a conflict."""
    await setup_entry(hass)
    owner_client = await hass_client()
    linked = await owner_client.post(
        "/api/ldap_auth/link",
        json={"username": "ada", "password": PASSWORD},
    )
    assert linked.status == 200

    other = await hass.auth.async_create_user("Other")
    other_client = await _client_for(hass, aiohttp_client, other)
    conflict = await other_client.post(
        "/api/ldap_auth/link",
        json={"username": "ada", "password": PASSWORD},
    )
    assert conflict.status == 409
    body = await conflict.json()
    assert body["error"] == "already_linked"
    assert "password" not in body["message"].lower() or "not saved" in body["message"]


async def test_create_users_off_still_links(
    hass: HomeAssistant, hass_client: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """Linking does not create a Home Assistant user, so the creation switch does not apply."""
    await setup_entry(hass, options={"create_users": False})
    client = await hass_client()
    caplog.set_level(logging.INFO)
    response = await client.post(
        "/api/ldap_auth/link",
        json={"username": "grace", "password": "wrong-link-secret"},
    )
    assert response.status == 400
    assert (await response.json())["error"] == "invalid_auth"
    assert "wrong-link-secret" not in caplog.text
    assert "reason=invalid_auth" in caplog.text

    linked = await client.post(
        "/api/ldap_auth/link",
        json={"username": "grace", "password": PASSWORD},
    )
    assert linked.status == 200


async def test_missing_group_and_unreachable_are_the_same_page_error(
    hass: HomeAssistant,
    hass_client: Any,
    ldap_double: DirectoryDouble,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The page does not say which directory check failed."""
    await setup_entry(hass)
    client = await hass_client()
    caplog.set_level(logging.INFO)
    sam = await client.post(
        "/api/ldap_auth/link",
        json={"username": "sam", "password": PASSWORD},
    )
    assert sam.status == 400
    assert "reason=missing_group" in caplog.text

    ldap_double.fail = "down"
    down = await client.post(
        "/api/ldap_auth/link",
        json={"username": "ada", "password": PASSWORD},
    )
    assert down.status == 400
    assert "is unavailable" in caplog.text
    assert PASSWORD not in caplog.text


async def test_link_without_a_loaded_entry_is_rejected(hass: HomeAssistant) -> None:
    """There is nothing to check before the directory entry has been set up."""
    user = await hass.auth.async_create_user("Local")
    assert await async_link_directory(hass, user, "ada", PASSWORD) == "invalid_auth"

    entry = MockConfigEntry(**entry_kwargs())
    entry.add_to_hass(hass)
    assert await async_link_directory(hass, user, "ada", PASSWORD) == "invalid_auth"


async def test_a_raised_link_error_is_a_conflict(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Home Assistant's own already-linked error stays a conflict on the page."""

    async def raise_linked(*_args: Any, **_kwargs: Any) -> None:
        raise ValueError("Credential is already linked to a user")

    await setup_entry(hass)
    user = next(iter(await hass.auth.async_get_users()))
    monkeypatch.setattr(hass.auth, "async_link_user", raise_linked)
    assert await async_link_directory(hass, user, "pat", PASSWORD) == "already_linked"


async def test_json_list_and_a_broken_form_are_empty(
    hass: HomeAssistant, hass_client: Any
) -> None:
    """A list body and a form the server cannot read are refused."""
    from custom_components.ldap_auth.link import _read_body

    await setup_entry(hass)
    client = await hass_client()
    response = await client.post("/api/ldap_auth/link", json=["ada", PASSWORD])
    assert response.status == 400

    class Broken:
        content_type = "application/x-www-form-urlencoded"

        async def post(self) -> dict[str, str]:
            raise RuntimeError("form-secret")

    username, password = await _read_body(Broken())  # type: ignore[arg-type]
    assert username == ""
    assert password == ""


async def test_unloaded_runtime_and_unlinked_credentials(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cleared runtime is refused. Credentials with no user can still be linked."""
    from homeassistant.auth.models import Credentials

    entry = await setup_entry(hass)
    user = await hass.auth.async_create_user("Local")
    provider = entry.runtime_data.provider
    loose = Credentials(
        auth_provider_type=DOMAIN,
        auth_provider_id=entry.entry_id,
        data={"username": "pat"},
    )

    async def find(username: str) -> Credentials | None:
        if username.casefold() == "pat":
            return loose
        return None

    monkeypatch.setattr(provider, "async_find", find)
    assert await async_link_directory(hass, user, "pat", PASSWORD) is None
    entry.runtime_data = None
    assert await async_link_directory(hass, user, "ada", PASSWORD) == "invalid_auth"


async def test_bad_json_and_unload_do_not_link(
    hass: HomeAssistant, hass_client: Any
) -> None:
    """A body that is not a username and password is refused."""
    entry = await setup_entry(hass)
    client = await hass_client()
    response = await client.post(
        "/api/ldap_auth/link",
        data=b"not-json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status == 400

    assert await hass.config_entries.async_unload(entry.entry_id) is True
    user = next(iter(await hass.auth.async_get_users()))
    assert await async_link_directory(hass, user, "ada", PASSWORD) == "invalid_auth"
    assert hass.auth.get_auth_provider(DOMAIN, entry.entry_id) is None


def _groups(user: Any) -> set[str]:
    return {group.id for group in user.groups}


async def test_link_applies_the_role_and_leaves_the_owner(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """A linked person gets the directory role. Linking again updates it. The owner does not."""
    owner = await hass.auth.async_create_user(
        "Owner", group_ids=[GROUP_ID_ADMIN], local_only=False
    )
    await setup_entry(hass)
    person = await hass.auth.async_create_user(
        "Person", group_ids=[GROUP_ID_ADMIN], local_only=False
    )

    assert await async_link_directory(hass, person, "grace", PASSWORD) is None
    assert _groups(person) == {GROUP_ID_USER}
    assert person.local_only is True

    grace = "uid=grace,ou=users,dc=example,dc=com"
    parents = "cn=parents,ou=groups,dc=example,dc=com"
    ldap_double.entries[KIDS]["member"].remove(grace)
    ldap_double.entries[parents]["member"].append(grace)
    assert await async_link_directory(hass, person, "Grace", PASSWORD) is None
    assert _groups(person) == {GROUP_ID_ADMIN}
    assert person.local_only is False

    assert await async_link_directory(hass, owner, "ada", PASSWORD) is None
    ldap_double.entries[parents]["member"].remove("uid=ada,ou=users,dc=example,dc=com")
    ldap_double.entries[KIDS]["member"].append("uid=ada,ou=users,dc=example,dc=com")
    assert await async_link_directory(hass, owner, "ada", PASSWORD) is None
    assert _groups(owner) == {GROUP_ID_ADMIN}
    assert owner.local_only is False


async def test_one_loaded_directory_links_when_another_does_not(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A miss and an unreachable directory do not block the one that matches."""
    await hass.auth.async_create_user("Owner")
    users = await setup_entry(hass)
    services = "ou=services,dc=example,dc=com"
    services_url = "ldaps://services.example.com"
    await setup_entry(
        hass,
        data={"url": services_url, "base_dn": services},
        unique_id=make_unique_id(services_url, services),
        title="Services",
    )
    down_url = "ldaps://down.example.com"
    down = await setup_entry(
        hass,
        data={"url": down_url},
        unique_id=make_unique_id(down_url, BASE),
        title="Down",
    )

    def unreachable(username: str, password: str) -> Outcome:
        del username, password
        return Outcome(reason="unreachable")

    monkeypatch.setattr(down.runtime_data.client, "authenticate", unreachable)
    person = await hass.auth.async_create_user("Person")
    assert await async_link_directory(hass, person, "ada", PASSWORD) is None
    credential = next(
        item
        for item in person.credentials
        if item.data.get("username") == "ada"
    )
    assert credential.auth_provider_id == users.entry_id


async def test_two_matching_directories_are_ambiguous(
    hass: HomeAssistant, hass_client: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """Two directories that both accept the password are not linked."""
    await setup_entry(hass)
    other_url = "ldaps://other.example.com"
    await setup_entry(
        hass,
        data={"url": other_url},
        unique_id=make_unique_id(other_url, BASE),
        title="Other",
    )
    caplog.set_level(logging.INFO)
    client = await hass_client()
    response = await client.post(
        "/api/ldap_auth/link",
        json={"username": "ada", "password": PASSWORD},
    )
    assert response.status == 400
    body = await response.json()
    assert body["error"] == "ambiguous"
    assert body["message"] == "That directory username matched more than one directory."
    assert "reason=ambiguous" in caplog.text
    assert PASSWORD not in caplog.text
    users = await hass.auth.async_get_users()
    assert not any(
        credential.data.get("username") == "ada"
        for person in users
        for credential in person.credentials
    )
