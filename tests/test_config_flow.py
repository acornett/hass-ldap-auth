"""Config flow, options, reauthentication, and reconfigure."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from homeassistant.config_entries import SOURCE_REAUTH, SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant.common import MockConfigEntry

from custom_components.ldap_auth.const import DOMAIN
from custom_components.ldap_auth.util import make_unique_id
from tests.conftest import BASE, BIND, CONNECTION, MAPPING, PASSWORD, URL
from tests.ldap_fake import DirectoryDouble


async def _finish_user(hass: HomeAssistant, connection: dict[str, Any] | None = None) -> dict[str, Any]:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], connection or dict(CONNECTION)
    )
    return result


async def test_user_flow_creates_entry(hass: HomeAssistant) -> None:
    """Both steps save the connection, the mapping, and the normalized unique id."""
    result = await _finish_user(hass)
    assert result["step_id"] == "mapping"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], dict(MAPPING))

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "LDAP"
    assert PASSWORD not in result["title"]
    assert result["data"]["bind_password"] == PASSWORD
    assert result["options"]["admin_group"] == MAPPING["admin_group"]
    assert result["result"].unique_id == make_unique_id(URL, BASE)


async def test_cannot_connect_then_recovers(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """A refused connection is shown, and the same form succeeds once it accepts."""
    ldap_double.fail = "down"
    result = await _finish_user(hass)
    assert result["errors"] == {"base": "cannot_connect"}

    ldap_double.fail = None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], dict(CONNECTION))
    assert result["step_id"] == "mapping"


async def test_invalid_auth_then_recovers(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """A rejected service bind is shown, then accepted with the right password."""
    ldap_double.fail = "auth"
    result = await _finish_user(hass)
    assert result["errors"] == {"base": "invalid_auth"}

    ldap_double.fail = None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], dict(CONNECTION))
    assert result["step_id"] == "mapping"


async def test_invalid_url_and_plain_ldap_warning(hass: HomeAssistant, ldap_double: DirectoryDouble) -> None:
    """A bad URL is a field error. Plain LDAP warns once and does not connect yet."""
    result = await _finish_user(hass, {**CONNECTION, "url": "http://ldap.example.com"})
    assert result["errors"] == {"url": "invalid_url"}

    plain = {**CONNECTION, "url": "ldap://ldap.example.com", "starttls": False}
    before = len(ldap_double.connections)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], plain)
    assert result["errors"] == {"base": "plain_ldap"}
    assert len(ldap_double.connections) == before

    result = await hass.config_entries.flow.async_configure(result["flow_id"], plain)
    assert result["step_id"] == "mapping"
    assert len(ldap_double.connections) > before


async def test_bad_base_then_recovers(hass: HomeAssistant) -> None:
    """A missing base DN is reported on the field and can be corrected."""
    result = await _finish_user(hass, {**CONNECTION, "base_dn": "ou=missing,dc=example,dc=com"})
    assert result["errors"] == {"base_dn": "bad_base"}

    result = await hass.config_entries.flow.async_configure(result["flow_id"], dict(CONNECTION))
    assert result["step_id"] == "mapping"


async def test_missing_ca_then_recovers(hass: HomeAssistant, tmp_path: Any) -> None:
    """A CA path that is not a file is an error until it points at a file."""
    result = await _finish_user(hass, {**CONNECTION, "ca_file": "/tmp/ldap-auth-missing-ca.pem"})
    assert result["errors"] == {"ca_file": "missing_ca"}

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("placeholder\n", encoding="utf-8")
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**CONNECTION, "ca_file": str(ca_file)}
    )
    assert result["step_id"] == "mapping"


async def test_already_configured_is_case_insensitive(hass: HomeAssistant) -> None:
    """The same host and base, differing only by case, is one directory."""
    result = await _finish_user(hass)
    await hass.config_entries.flow.async_configure(result["flow_id"], dict(MAPPING))

    again = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    upper = {**CONNECTION, "url": "LDAPS://LDAP.EXAMPLE.COM:636"}
    again = await hass.config_entries.flow.async_configure(again["flow_id"], upper)

    assert again["type"] is FlowResultType.ABORT
    assert again["reason"] == "already_configured"


async def test_mapping_errors_then_recover(hass: HomeAssistant) -> None:
    """A missing role and a bad filter are corrected on the mapping step."""
    result = await _finish_user(hass)
    empty = {**MAPPING, "admin_group": "", "user_group": "", "read_only_group": ""}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], empty)
    assert result["errors"] == {"base": "no_role_group"}

    broken = {**MAPPING, "user_filter": "(uid="}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], broken)
    assert result["errors"]["base"] == "invalid_filter" or result["errors"]["user_filter"] == "invalid_filter" or "invalid_filter" in result["errors"].values()

    result = await hass.config_entries.flow.async_configure(result["flow_id"], dict(MAPPING))
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_options_updates_group_and_keeps_the_entry_id(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """Options change the admin group and reload under the same entry id."""
    del ldap_double
    created = await _finish_user(hass)
    created = await hass.config_entries.flow.async_configure(created["flow_id"], dict(MAPPING))
    entry = created["result"]
    entry_id = entry.entry_id

    result = await hass.config_entries.options.async_init(entry_id)
    assert result["type"] is FlowResultType.FORM
    updated = {**MAPPING, "admin_group": "cn=other,ou=groups,dc=example,dc=com", "provider_name": "Directory"}
    result = await hass.config_entries.options.async_configure(result["flow_id"], updated)
    await hass.async_block_till_done()

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.entry_id == entry_id
    assert entry.options["admin_group"] == updated["admin_group"]
    assert entry.title == "Directory"
    provider = hass.auth.get_auth_provider(DOMAIN, entry_id)
    assert provider is not None
    assert provider.name == "Directory"


async def test_options_error_then_recovers(hass: HomeAssistant) -> None:
    """Options reject an empty role set, then accept a correction."""
    created = await _finish_user(hass)
    created = await hass.config_entries.flow.async_configure(created["flow_id"], dict(MAPPING))
    entry = created["result"]
    result = await hass.config_entries.options.async_init(entry.entry_id)
    empty = {**MAPPING, "admin_group": "", "user_group": "", "read_only_group": ""}
    result = await hass.config_entries.options.async_configure(result["flow_id"], empty)
    assert result["errors"] == {"base": "no_role_group"}

    result = await hass.config_entries.options.async_configure(result["flow_id"], dict(MAPPING))
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_reconfigure_port_and_collision(hass: HomeAssistant) -> None:
    """A new port updates the unique id. An existing host and base aborts."""
    first = MockConfigEntry(**{
        "domain": DOMAIN,
        "data": dict(CONNECTION),
        "options": dict(MAPPING),
        "unique_id": make_unique_id(URL, BASE),
        "title": "LDAP",
    })
    other = MockConfigEntry(
        domain=DOMAIN,
        data={**CONNECTION, "url": "ldaps://ldap.example.com:1636"},
        options=dict(MAPPING),
        unique_id=make_unique_id("ldaps://ldap.example.com:1636", BASE),
        title="Other",
    )
    first.add_to_hass(hass)
    other.add_to_hass(hass)

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "reconfigure", "entry_id": first.entry_id}
    )
    moved = {**CONNECTION, "url": "ldaps://other.example.com"}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], moved)
    await hass.async_block_till_done()

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert first.unique_id == make_unique_id("ldaps://other.example.com", BASE)

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "reconfigure", "entry_id": first.entry_id}
    )
    clash = {**CONNECTION, "url": "ldaps://ldap.example.com:1636"}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], clash)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_reconfigure_password_rules(hass: HomeAssistant, ldap_double: DirectoryDouble) -> None:
    """An empty password keeps the old one, unless the bind DN changed."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        data=dict(CONNECTION),
        options=dict(MAPPING),
        unique_id=make_unique_id(URL, BASE),
        title="LDAP",
    )
    entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "reconfigure", "entry_id": entry.entry_id}
    )
    kept = {**CONNECTION, "bind_password": ""}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], kept)
    await hass.async_block_till_done()
    assert entry.data["bind_password"] == PASSWORD

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "reconfigure", "entry_id": entry.entry_id}
    )
    changed = {**CONNECTION, "bind_dn": "uid=other,ou=services,dc=example,dc=com", "bind_password": ""}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], changed)
    assert result["errors"] == {"base": "invalid_auth"}

    ldap_double.entries["uid=other,ou=services,dc=example,dc=com"] = dict(
        ldap_double.entries[BIND]
    )
    ldap_double.entries["uid=other,ou=services,dc=example,dc=com"]["uid"] = ["other"]
    fixed = {**changed, "bind_password": PASSWORD}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], fixed)
    await hass.async_block_till_done()
    assert result["reason"] == "reconfigure_successful"
    assert entry.data["bind_dn"] == changed["bind_dn"]
    assert entry.data["bind_password"] == PASSWORD


async def test_reauth_rejects_then_replaces_the_password(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """Reauthentication replaces only the bind password."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        data=dict(CONNECTION),
        options=dict(MAPPING),
        unique_id=make_unique_id(URL, BASE),
        title="LDAP",
    )
    entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_REAUTH, "entry_id": entry.entry_id, "unique_id": entry.unique_id},
    )
    assert result["step_id"] == "reauth_confirm"

    ldap_double.fail = "auth"
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"bind_password": "wrong-password-value"}
    )
    assert result["errors"] == {"base": "invalid_auth"}

    ldap_double.fail = None
    ldap_double.entries[BIND]["userPassword"] = ["replacement-password"]
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"bind_password": "replacement-password"}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert entry.data["bind_password"] == "replacement-password"
    assert entry.data["bind_dn"] == BIND
    assert "replacement-password" not in entry.title


def test_flow_error_codes() -> None:
    """Known directory errors keep their code. Anything else is unknown."""
    from custom_components.ldap_auth.client import DirectoryError
    from custom_components.ldap_auth.config_flow import _bool, _flow_error, _text

    assert _flow_error(DirectoryError("certificate")) == "certificate"
    assert _flow_error(DirectoryError("nope")) == "unknown"
    assert _flow_error(RuntimeError("secret-flow")) == "unknown"
    assert _bool(None, True) is True
    assert _bool("yes", False) is True
    assert _bool("no", True) is False
    assert _text(None) == ""
    assert "secret-flow" not in _flow_error(RuntimeError("secret-flow"))


async def test_reconfigure_warns_before_plain_ldap(
    hass: HomeAssistant, ldap_double: DirectoryDouble
) -> None:
    """Reconfigure shows the clear-text warning before it connects."""
    entry = MockConfigEntry(**entry_kwargs_for_flow())
    entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "reconfigure", "entry_id": entry.entry_id}
    )
    plain = {**CONNECTION, "url": "ldap://ldap.example.com", "starttls": False}
    before = len(ldap_double.connections)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], plain)
    assert result["errors"] == {"base": "plain_ldap"}
    assert len(ldap_double.connections) == before

    result = await hass.config_entries.flow.async_configure(result["flow_id"], plain)
    await hass.async_block_till_done()
    assert result["reason"] == "reconfigure_successful"


async def test_reconfigure_can_clear_the_bind_account(hass: HomeAssistant) -> None:
    """An empty bind DN is an anonymous bind and does not keep the old password."""
    entry = MockConfigEntry(**entry_kwargs_for_flow())
    entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "reconfigure", "entry_id": entry.entry_id}
    )
    cleared = {**CONNECTION, "bind_dn": "", "bind_password": ""}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], cleared)
    await hass.async_block_till_done()
    assert result["reason"] == "reconfigure_successful"
    assert entry.data["bind_dn"] == ""
    assert entry.data["bind_password"] == ""


async def test_options_reject_a_bad_filter_then_accept_it(hass: HomeAssistant) -> None:
    """Options keep the form when the filter cannot be parsed."""
    created = await _finish_user(hass)
    created = await hass.config_entries.flow.async_configure(created["flow_id"], dict(MAPPING))
    entry = created["result"]
    result = await hass.config_entries.options.async_init(entry.entry_id)
    broken = {**MAPPING, "user_filter": "(uid="}
    result = await hass.config_entries.options.async_configure(result["flow_id"], broken)
    assert result["errors"]["base"] == "invalid_filter"
    result = await hass.config_entries.options.async_configure(result["flow_id"], dict(MAPPING))
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_relative_ca_is_stored_as_typed_and_used(
    hass: HomeAssistant,
) -> None:
    """Options and reconfigure open a relative CA inside the config directory."""
    ca_dir = Path(hass.config.config_dir) / "ssl"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "ldap-ca.pem").write_text("placeholder\n", encoding="utf-8")
    connection = {**CONNECTION, "ca_file": "ssl/ldap-ca.pem"}

    result = await _finish_user(hass, connection)
    assert result["step_id"] == "mapping"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], dict(MAPPING))
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = result["result"]
    assert entry.data["ca_file"] == "ssl/ldap-ca.pem"
    assert entry.state is ConfigEntryState.LOADED

    options = await hass.config_entries.options.async_init(entry.entry_id)
    options = await hass.config_entries.options.async_configure(
        options["flow_id"], dict(MAPPING)
    )
    await hass.async_block_till_done()
    assert options["type"] is FlowResultType.CREATE_ENTRY
    assert entry.data["ca_file"] == "ssl/ldap-ca.pem"

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "reconfigure", "entry_id": entry.entry_id}
    )
    result = await hass.config_entries.flow.async_configure(result["flow_id"], connection)
    await hass.async_block_till_done()
    assert result["reason"] == "reconfigure_successful"
    assert entry.data["ca_file"] == "ssl/ldap-ca.pem"


def entry_kwargs_for_flow() -> dict[str, Any]:
    """A stored entry the reconfigure tests can attach."""
    return {
        "domain": DOMAIN,
        "data": dict(CONNECTION),
        "options": dict(MAPPING),
        "unique_id": make_unique_id(URL, BASE),
        "title": "LDAP",
    }
