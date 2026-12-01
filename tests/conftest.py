"""Shared directory double and sample config."""

from __future__ import annotations

from collections.abc import Iterator
from ipaddress import ip_address
from typing import Any

import pytest

from custom_components.ldap_auth.const import DOMAIN
from custom_components.ldap_auth.util import make_unique_id
from tests.ldap_fake import DirectoryDouble, install

PASSWORD = "correct-horse-battery"
URL = "ldaps://ldap.example.com:636"
BASE = "ou=users,dc=example,dc=com"
BIND = "uid=auth,ou=services,dc=example,dc=com"
ADMIN = "cn=parents,ou=groups,dc=example,dc=com"
KIDS = "cn=kids,ou=groups,dc=example,dc=com"
READ_ONLY = "cn=readers,ou=groups,dc=example,dc=com"

CONNECTION: dict[str, Any] = {
    "url": URL,
    "verify_certificate": True,
    "ca_file": "",
    "base_dn": BASE,
    "bind_dn": BIND,
    "bind_password": PASSWORD,
    "starttls": True,
}

MAPPING: dict[str, Any] = {
    "username_attribute": "uid",
    "user_filter": "(&(objectClass=posixAccount)(uid={username}))",
    "display_name_attribute": "cn",
    "group_attribute": "memberOf",
    "admin_group": ADMIN,
    "user_group": KIDS,
    "read_only_group": "",
    "local_only_group": KIDS,
    "create_users": True,
    "provider_name": "LDAP",
}


@pytest.fixture(autouse=True)
def ldap_double(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[DirectoryDouble | None]:
    """Install the fake directory unless the test talks to OpenLDAP."""
    if request.node.get_closest_marker("directory"):
        yield None
        return
    yield install(monkeypatch)


def entry_kwargs() -> dict[str, Any]:
    """MockConfigEntry fields for a working directory."""
    return {
        "domain": DOMAIN,
        "data": dict(CONNECTION),
        "options": dict(MAPPING),
        "unique_id": make_unique_id(URL, BASE),
        "title": "LDAP",
    }


async def start_login(hass: Any, entry: Any) -> dict[str, Any]:
    """Open the directory login form."""
    return await hass.auth.login_flow.async_init(
        (DOMAIN, entry.entry_id),
        context={"ip_address": ip_address("127.0.0.1")},
    )


async def submit_login(hass: Any, flow_id: str, username: str, password: str) -> dict[str, Any]:
    """Submit the username and password step."""
    return await hass.auth.login_flow.async_configure(
        flow_id,
        {"username": username, "password": password},
    )


async def setup_entry(hass: Any, **changes: Any) -> Any:
    """Add a directory config entry and set it up."""
    from pytest_homeassistant.common import MockConfigEntry

    kwargs = entry_kwargs()
    data = dict(kwargs["data"])
    options = dict(kwargs["options"])
    data.update(changes.pop("data", {}))
    options.update(changes.pop("options", {}))
    kwargs["data"] = data
    kwargs["options"] = options
    kwargs.update(changes)
    entry = MockConfigEntry(**kwargs)
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def sign_in(hass: Any, entry: Any, username: str, password: str) -> Any:
    """Finish the login form and create or fetch the Home Assistant user."""
    started = await start_login(hass, entry)
    result = await submit_login(hass, started["flow_id"], username, password)
    if result["type"] != "create_entry":
        return result
    return await hass.auth.async_get_or_create_user(result["result"])
