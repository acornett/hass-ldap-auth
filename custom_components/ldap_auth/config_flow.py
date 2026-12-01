"""Config flow for directory sign-in. There is no YAML setup."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

import probatio
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlowWithReload,
)
from homeassistant.core import callback
from homeassistant.helpers import selector

from .client import (
    DirectoryAuthFailed,
    DirectoryError,
    DirectoryMisconfigured,
    DirectoryUnreachable,
    LdapClient,
    has_role_group,
    settings_from_maps,
)
from .const import (
    CONF_ADMIN_GROUP,
    CONF_BASE_DN,
    CONF_BIND_DN,
    CONF_BIND_PASSWORD,
    CONF_CA_FILE,
    CONF_CREATE_USERS,
    CONF_DISPLAY_NAME_ATTRIBUTE,
    CONF_GROUP_ATTRIBUTE,
    CONF_LOCAL_ONLY_GROUP,
    CONF_PROVIDER_NAME,
    CONF_READ_ONLY_GROUP,
    CONF_STARTTLS,
    CONF_URL,
    CONF_USER_FILTER,
    CONF_USER_GROUP,
    CONF_USERNAME_ATTRIBUTE,
    CONF_VERIFY,
    DEFAULT_DISPLAY_NAME_ATTRIBUTE,
    DEFAULT_FILTER,
    DEFAULT_GROUP_ATTRIBUTE,
    DEFAULT_PROVIDER_NAME,
    DEFAULT_USERNAME_ATTRIBUTE,
    DOMAIN,
    FLOW_ERRORS,
)
from .util import is_plain_ldap, make_unique_id

_LOGGER = logging.getLogger(__name__)

_TEXT = selector.TextSelector()
_PASSWORD = selector.TextSelector(
    selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
)
_BOOL = selector.BooleanSelector()

_FIELD_ERRORS = {
    "invalid_url": CONF_URL,
    "bad_base": CONF_BASE_DN,
    "invalid_dn": CONF_BASE_DN,
    "missing_ca": CONF_CA_FILE,
    "certificate": CONF_CA_FILE,
}


def _flow_error(err: Exception) -> str:
    if isinstance(err, DirectoryUnreachable):
        return "cannot_connect"
    if isinstance(err, DirectoryAuthFailed):
        return "invalid_auth"
    if isinstance(err, DirectoryMisconfigured) and err.reason in FLOW_ERRORS:
        return err.reason
    if isinstance(err, DirectoryError) and err.reason in FLOW_ERRORS:
        return err.reason
    return "unknown"


def _place(code: str) -> dict[str, str]:
    return {_FIELD_ERRORS.get(code, "base"): code}


def _text(value: object) -> str:
    return str(value or "").strip()


def _bool(value: object, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).lower() in {"1", "true", "yes", "on"}


def _connection_payload(user_input: Mapping[str, Any]) -> dict[str, Any]:
    return {
        CONF_URL: _text(user_input.get(CONF_URL)),
        CONF_VERIFY: _bool(user_input.get(CONF_VERIFY), True),
        CONF_CA_FILE: _text(user_input.get(CONF_CA_FILE)),
        CONF_BASE_DN: _text(user_input.get(CONF_BASE_DN)),
        CONF_BIND_DN: _text(user_input.get(CONF_BIND_DN)),
        CONF_BIND_PASSWORD: str(user_input.get(CONF_BIND_PASSWORD, "")),
        CONF_STARTTLS: _bool(user_input.get(CONF_STARTTLS), True),
    }


def _options_payload(user_input: Mapping[str, Any]) -> dict[str, Any]:
    name = _text(user_input.get(CONF_PROVIDER_NAME)) or DEFAULT_PROVIDER_NAME
    return {
        CONF_USERNAME_ATTRIBUTE: _text(user_input.get(CONF_USERNAME_ATTRIBUTE))
        or DEFAULT_USERNAME_ATTRIBUTE,
        CONF_USER_FILTER: _text(user_input.get(CONF_USER_FILTER)) or DEFAULT_FILTER,
        CONF_DISPLAY_NAME_ATTRIBUTE: _text(user_input.get(CONF_DISPLAY_NAME_ATTRIBUTE))
        or DEFAULT_DISPLAY_NAME_ATTRIBUTE,
        CONF_GROUP_ATTRIBUTE: _text(user_input.get(CONF_GROUP_ATTRIBUTE))
        or DEFAULT_GROUP_ATTRIBUTE,
        CONF_ADMIN_GROUP: _text(user_input.get(CONF_ADMIN_GROUP)),
        CONF_USER_GROUP: _text(user_input.get(CONF_USER_GROUP)),
        CONF_READ_ONLY_GROUP: _text(user_input.get(CONF_READ_ONLY_GROUP)),
        CONF_LOCAL_ONLY_GROUP: _text(user_input.get(CONF_LOCAL_ONLY_GROUP)),
        CONF_CREATE_USERS: _bool(user_input.get(CONF_CREATE_USERS), True),
        CONF_PROVIDER_NAME: name,
    }


def _connection_schema(defaults: Mapping[str, Any] | None = None) -> probatio.Schema:
    current = defaults or {}
    return probatio.Schema(
        {
            probatio.Required(
                CONF_URL, default=current.get(CONF_URL, probatio.UNDEFINED)
            ): _TEXT,
            probatio.Required(
                CONF_VERIFY, default=current.get(CONF_VERIFY, True)
            ): _BOOL,
            probatio.Optional(
                CONF_CA_FILE, default=str(current.get(CONF_CA_FILE, ""))
            ): _TEXT,
            probatio.Required(
                CONF_BASE_DN, default=current.get(CONF_BASE_DN, probatio.UNDEFINED)
            ): _TEXT,
            probatio.Optional(
                CONF_BIND_DN, default=str(current.get(CONF_BIND_DN, ""))
            ): _TEXT,
            probatio.Optional(CONF_BIND_PASSWORD, default=""): _PASSWORD,
            probatio.Required(
                CONF_STARTTLS, default=current.get(CONF_STARTTLS, True)
            ): _BOOL,
        }
    )


def _options_schema(defaults: Mapping[str, Any] | None = None) -> probatio.Schema:
    current = defaults or {}
    return probatio.Schema(
        {
            probatio.Required(
                CONF_USERNAME_ATTRIBUTE,
                default=current.get(CONF_USERNAME_ATTRIBUTE, DEFAULT_USERNAME_ATTRIBUTE),
            ): _TEXT,
            probatio.Required(
                CONF_USER_FILTER,
                default=current.get(CONF_USER_FILTER, DEFAULT_FILTER),
            ): _TEXT,
            probatio.Required(
                CONF_DISPLAY_NAME_ATTRIBUTE,
                default=current.get(
                    CONF_DISPLAY_NAME_ATTRIBUTE, DEFAULT_DISPLAY_NAME_ATTRIBUTE
                ),
            ): _TEXT,
            probatio.Required(
                CONF_GROUP_ATTRIBUTE,
                default=current.get(CONF_GROUP_ATTRIBUTE, DEFAULT_GROUP_ATTRIBUTE),
            ): _TEXT,
            probatio.Optional(
                CONF_ADMIN_GROUP, default=str(current.get(CONF_ADMIN_GROUP, ""))
            ): _TEXT,
            probatio.Optional(
                CONF_USER_GROUP, default=str(current.get(CONF_USER_GROUP, ""))
            ): _TEXT,
            probatio.Optional(
                CONF_READ_ONLY_GROUP,
                default=str(current.get(CONF_READ_ONLY_GROUP, "")),
            ): _TEXT,
            probatio.Optional(
                CONF_LOCAL_ONLY_GROUP,
                default=str(current.get(CONF_LOCAL_ONLY_GROUP, "")),
            ): _TEXT,
            probatio.Required(
                CONF_CREATE_USERS, default=current.get(CONF_CREATE_USERS, True)
            ): _BOOL,
            probatio.Required(
                CONF_PROVIDER_NAME,
                default=current.get(CONF_PROVIDER_NAME, DEFAULT_PROVIDER_NAME),
            ): _TEXT,
        }
    )


class LdapConfigFlow(ConfigFlow, domain=DOMAIN):
    """Two-step setup, plus reauth and reconfigure."""

    VERSION = 1
    MINOR_VERSION = 1

    def __init__(self) -> None:
        self._connection: dict[str, Any] = {}
        self._plain_warned = False

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Collect the connection and test the service bind."""
        errors: dict[str, str] | None = None
        if user_input is not None:
            self._connection = _connection_payload(user_input)
            errors = _local_url_error(self._connection)
            if errors is None and self._needs_plain_warning(self._connection):
                errors = {"base": "plain_ldap"}
            if errors is None:
                errors = await self._test_connection(self._connection, None)
            if errors is None:
                unique = make_unique_id(
                    str(self._connection[CONF_URL]),
                    str(self._connection[CONF_BASE_DN]),
                )
                await self.async_set_unique_id(unique)
                self._abort_if_unique_id_configured()
                return await self.async_step_mapping()
        return self.async_show_form(
            step_id="user",
            data_schema=_connection_schema(self._connection or None),
            errors=errors,
        )

    async def async_step_mapping(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Collect the group mapping. No end-user password is asked."""
        errors: dict[str, str] | None = None
        if user_input is not None:
            options = _options_payload(user_input)
            errors = await self._test_options(self._connection, options)
            if errors is None:
                return self.async_create_entry(
                    title=str(options[CONF_PROVIDER_NAME]),
                    data=self._connection,
                    options=options,
                )
        return self.async_show_form(
            step_id="mapping",
            data_schema=_options_schema(),
            errors=errors,
        )

    async def async_step_reauth(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Home Assistant opens this after a rejected service bind."""
        del user_input
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Replace the bind password."""
        entry = self._get_reauth_entry()
        errors: dict[str, str] | None = None
        if user_input is not None:
            updated = dict(entry.data)
            updated[CONF_BIND_PASSWORD] = str(user_input.get(CONF_BIND_PASSWORD, ""))
            errors = await self._test_connection(updated, entry.options)
            if errors is None:
                return self.async_update_reload_and_abort(
                    entry,
                    data_updates={CONF_BIND_PASSWORD: updated[CONF_BIND_PASSWORD]},
                    reason="reauth_successful",
                )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=probatio.Schema(
                {probatio.Required(CONF_BIND_PASSWORD): _PASSWORD}
            ),
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Replace the connection. The entry id stays the same."""
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] | None = None
        if user_input is not None:
            updated = _connection_payload(user_input)
            password_error = _resolve_reconfigure_password(entry, updated)
            if password_error:
                errors = {"base": password_error}
            else:
                errors = _local_url_error(updated)
            if errors is None and self._needs_plain_warning(updated):
                errors = {"base": "plain_ldap"}
            if errors is None:
                errors = await self._test_connection(updated, entry.options)
            if errors is None:
                unique = make_unique_id(
                    str(updated[CONF_URL]), str(updated[CONF_BASE_DN])
                )
                for other in self._async_current_entries():
                    if other.entry_id != entry.entry_id and other.unique_id == unique:
                        return self.async_abort(reason="already_configured")
                return self.async_update_reload_and_abort(
                    entry,
                    data_updates=updated,
                    unique_id=unique,
                    reason="reconfigure_successful",
                )
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=_connection_schema(dict(entry.data)),
            errors=errors,
        )

    def _needs_plain_warning(self, connection: Mapping[str, Any]) -> bool:
        plain = is_plain_ldap(
            str(connection[CONF_URL]), bool(connection[CONF_STARTTLS])
        )
        if not plain or self._plain_warned:
            return False
        self._plain_warned = True
        return True

    async def _test_connection(
        self, connection: Mapping[str, Any], options: Mapping[str, Any] | None
    ) -> dict[str, str] | None:
        client = LdapClient(
            settings_from_maps(
                connection, options, config_dir=self.hass.config.config_dir
            )
        )
        try:
            await self.hass.async_add_executor_job(client.check_connection)
        except Exception as err:
            code = _flow_error(err)
            _LOGGER.debug("Directory connection test failed reason=%s", code)
            return _place(code)
        return None

    async def _test_options(
        self, connection: Mapping[str, Any], options: Mapping[str, Any]
    ) -> dict[str, str] | None:
        if not has_role_group(options):
            return {"base": "no_role_group"}
        client = LdapClient(
            settings_from_maps(
                connection, options, config_dir=self.hass.config.config_dir
            )
        )
        try:
            await self.hass.async_add_executor_job(client.validate_filter)
        except Exception as err:
            code = _flow_error(err)
            _LOGGER.debug("Directory filter test failed reason=%s", code)
            return _place(code)
        return None

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> LdapOptionsFlow:
        """Mapping fields, reloaded onto the same provider id."""
        del config_entry
        return LdapOptionsFlow()


class LdapOptionsFlow(OptionsFlowWithReload):
    """Change the mapping without retyping the bind password."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Validate the filter, then reload."""
        errors: dict[str, str] | None = None
        if user_input is not None:
            options = _options_payload(user_input)
            if not has_role_group(options):
                errors = {"base": "no_role_group"}
            else:
                client = LdapClient(
                    settings_from_maps(
                        self.config_entry.data,
                        options,
                        config_dir=self.hass.config.config_dir,
                    )
                )
                try:
                    await self.hass.async_add_executor_job(client.validate_filter)
                except Exception as err:
                    code = _flow_error(err)
                    _LOGGER.debug("Directory options test failed reason=%s", code)
                    errors = _place(code)
                else:
                    self.hass.config_entries.async_update_entry(
                        self.config_entry,
                        title=str(options[CONF_PROVIDER_NAME]),
                    )
                    return self.async_create_entry(data=options)
        return self.async_show_form(
            step_id="init",
            data_schema=_options_schema(self.config_entry.options),
            errors=errors,
        )


def _local_url_error(connection: Mapping[str, Any]) -> dict[str, str] | None:
    parsed = urlparse(str(connection[CONF_URL]))
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"ldap", "ldaps"} or not parsed.hostname:
        return {CONF_URL: "invalid_url"}
    return None


def _resolve_reconfigure_password(
    entry: ConfigEntry, updated: dict[str, Any]
) -> str | None:
    """Keep the stored password when the bind DN did not change."""
    if updated[CONF_BIND_PASSWORD]:
        return None
    old_dn = _text(entry.data.get(CONF_BIND_DN))
    if updated[CONF_BIND_DN] == old_dn:
        updated[CONF_BIND_PASSWORD] = str(entry.data.get(CONF_BIND_PASSWORD, ""))
        return None
    if updated[CONF_BIND_DN]:
        return "invalid_auth"
    return None
