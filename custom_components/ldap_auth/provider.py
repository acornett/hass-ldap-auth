"""Auth provider registered under the config entry id."""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast, override

import probatio
from homeassistant.auth import InvalidAuthError
from homeassistant.auth.models import AuthFlowResult, Credentials, RefreshToken, UserMeta
from homeassistant.auth.providers import AuthProvider, MfaLoginFlow
from homeassistant.core import HomeAssistant, callback
from homeassistant.data_entry_flow import FlowResultType

from .availability import note_available, note_unreachable
from .client import LdapClient, Outcome
from .const import (
    CONF_ADMIN_GROUP,
    CONF_CREATE_USERS,
    CONF_LOCAL_ONLY_GROUP,
    CONF_READ_ONLY_GROUP,
    CONF_USER_GROUP,
    DIRECTORY_CHECK_INTERVAL,
    DIRECTORY_UNREACHABLE_GRACE,
)
from .mapping import MappedRole, map_role
from .runtime import LdapAuthConfigEntry

_LOGGER = logging.getLogger(__name__)

# The directory could not be asked. A completed "no role" answer is not in this set.
_CANNOT_CHECK = frozenset({"unreachable", "error", "service_bind"})

_LOGIN_SCHEMA = probatio.Schema(
    {
        probatio.Required("username"): str,
        probatio.Required("password"): str,
    }
)


class _Pending:
    """Display name and role from the bind that just succeeded."""

    __slots__ = ("display_name", "group", "local_only")

    def __init__(self, display_name: str, group: str, local_only: bool) -> None:
        self.display_name = display_name
        self.group = group
        self.local_only = local_only


@dataclass(slots=True)
class _DirectoryDecision:
    """Cached directory answer for one username.

    ``allowed`` is True when the account has a role, False when a completed
    check denied it, and None when the directory could not be asked.
    ``allowed_at`` is the last time a check found a role.
    """

    allowed: bool | None
    checked_at: float
    allowed_at: float | None


class LdapAuthProvider(AuthProvider):
    """Directory sign-in. The provider id is the config entry id."""

    def __init__(
        self,
        hass: HomeAssistant,
        store: object,
        config: dict[str, str],
        *,
        entry: LdapAuthConfigEntry,
        client: LdapClient,
    ) -> None:
        super().__init__(hass, store, config)  # type: ignore[arg-type]
        self.entry = entry
        self.client = client
        self._pending: dict[str, _Pending] = {}
        self._decisions: dict[str, _DirectoryDecision] = {}
        self._inflight: set[str] = set()

    @override
    async def async_login_flow(
        self, context: Mapping[str, object] | None
    ) -> LdapLoginFlow:
        del context
        return LdapLoginFlow(self)

    async def async_find(self, username: str) -> Credentials | None:
        """Return stored credentials for this directory username, if any."""
        folded = username.casefold()
        for credentials in await self.async_credentials():
            if credentials.data.get("username") == folded:
                return credentials
        return None

    @override
    async def async_get_or_create_credentials(
        self, flow_result: Mapping[str, str]
    ) -> Credentials:
        username = flow_result["username"].casefold()
        for credentials in await self.async_credentials():
            if credentials.data.get("username") != username:
                continue
            return credentials
        return self.async_create_credentials({"username": username})

    @override
    async def async_user_meta_for_credentials(self, credentials: Credentials) -> UserMeta:
        username = str(credentials.data["username"])
        pending = self._pending.pop(username, None)
        if pending is None:
            from homeassistant.auth.const import GROUP_ID_USER

            return UserMeta(
                name=username,
                is_active=False,
                group=GROUP_ID_USER,
                local_only=True,
            )
        self.note_allowed(username)
        return UserMeta(
            name=pending.display_name,
            is_active=True,
            group=pending.group,
            local_only=pending.local_only,
        )

    async def async_apply_role(self, username: str) -> None:
        """Apply a completed sign-in to an existing user.

        A new account has no stored credentials yet. Leave the pending role
        for ``async_user_meta_for_credentials``. The owner is never changed.
        """
        key = username.casefold()
        pending = self._pending.get(key)
        if pending is None:
            return
        credentials = await self.async_find(key)
        if credentials is None:
            return
        user = await self.hass.auth.async_get_user_by_credentials(credentials)
        if user is None:
            return
        if not user.is_owner:
            await self.hass.auth.async_update_user(
                user,
                group_ids=[pending.group],
                local_only=pending.local_only,
            )
        self._pending.pop(key, None)
        self.note_allowed(key)

    def note_allowed(self, username: str) -> None:
        """Remember that this account had a role at this moment."""
        now = time.monotonic()
        self._decisions[username.casefold()] = _DirectoryDecision(True, now, now)

    @callback
    @override
    def async_validate_refresh_token(
        self, refresh_token: RefreshToken, remote_ip: str | None = None
    ) -> None:
        """Keep a directory session only while the account still has a role.

        The hook is synchronous. A stale answer schedules one search and this
        call uses the previous answer. The owner is exempt.
        """
        del remote_ip
        if refresh_token.user.is_owner:
            return
        credential = refresh_token.credential
        raw = credential.data.get("username") if credential is not None else None
        if not isinstance(raw, str) or not raw.strip():
            raise InvalidAuthError
        username = raw.casefold()
        decision = self._decisions.get(username)
        if _decision_is_stale(decision) and username not in self._inflight:
            self._schedule_recheck(username)
        if decision is None or decision.allowed is True:
            return
        if decision.allowed is False:
            raise InvalidAuthError
        allowed_at = decision.allowed_at
        if allowed_at is not None and time.monotonic() - allowed_at <= DIRECTORY_UNREACHABLE_GRACE:
            return
        raise InvalidAuthError

    def _schedule_recheck(self, username: str) -> None:
        self._inflight.add(username)
        self.hass.async_create_task(
            self._recheck(username), name=f"ldap_auth directory recheck {username}"
        )

    async def _recheck(self, username: str) -> None:
        try:
            outcome = await self.hass.async_add_executor_job(self.client.lookup, username)
        except Exception as err:
            _LOGGER.debug("Directory recheck failed type=%s", type(err).__name__)
            outcome = Outcome(reason="error")
        try:
            await self._apply_recheck(username, outcome)
        finally:
            self._inflight.discard(username)

    async def _apply_recheck(self, username: str, outcome: Outcome) -> None:
        now = time.monotonic()
        if outcome.reason in _CANNOT_CHECK:
            if outcome.reason == "unreachable":
                note_unreachable(self.hass, self.entry.entry_id)
            previous = self._decisions.get(username)
            self._decisions[username] = _DirectoryDecision(
                None,
                now,
                None if previous is None else previous.allowed_at,
            )
            return
        person = outcome.person
        mapped = _mapped_role(self, () if person is None else person.groups)
        group = mapped.group
        if person is None or group is None:
            self._decisions[username] = _DirectoryDecision(False, now, None)
            return
        note_available(self.hass, self.entry.entry_id)
        self.note_allowed(username)
        credentials = await self.async_find(username)
        if credentials is None:
            return
        user = await self.hass.auth.async_get_user_by_credentials(credentials)
        if user is None or user.is_owner:
            return
        current = {item.id for item in user.groups}
        if current == {group} and user.local_only == mapped.local_only:
            return
        await self.hass.auth.async_update_user(
            user,
            group_ids=[group],
            local_only=mapped.local_only,
        )

    def remember(self, username: str, pending: _Pending) -> None:
        """Keep the role until Home Assistant creates or updates the user."""
        self._pending[username.casefold()] = pending


class LdapLoginFlow(MfaLoginFlow[LdapAuthProvider]):
    """Username and password form. The password is not stored."""

    @override
    async def async_step_init(
        self, user_input: dict[str, str] | None = None
    ) -> AuthFlowResult:
        errors: dict[str, str] | None = None
        if user_input is not None:
            username = str(user_input.get("username", ""))
            password = str(user_input.get("password", ""))
            error = await self._accept(username, password)
            if error is None:
                return await self.async_finish({"username": username.casefold()})
            errors = {"base": error}
        return self.async_show_form(
            step_id="init",
            data_schema=_LOGIN_SCHEMA,
            errors=errors,
        )

    @override
    async def async_finish(self, flow_result: Any) -> AuthFlowResult:
        """Apply the role after the password step when no second factor is waiting."""
        result = await super().async_finish(flow_result)
        if result.get("type") is FlowResultType.CREATE_ENTRY:
            await self._auth_provider.async_apply_role(str(flow_result["username"]))
        return result

    @override
    async def async_step_mfa(
        self, user_input: dict[str, str] | None = None
    ) -> AuthFlowResult:
        """Apply the role after the second factor succeeds.

        ``MfaLoginFlow`` finishes through ``LoginFlow.async_finish``, so the
        override above does not run on this path.
        """
        result = await super().async_step_mfa(user_input)
        if result.get("type") is FlowResultType.CREATE_ENTRY:
            credential = cast(Credentials, self.credential)
            await self._auth_provider.async_apply_role(str(credential.data["username"]))
        return result

    async def _accept(self, username: str, password: str) -> str | None:
        """Return None when sign-in can finish, else the form error key."""
        provider = self._auth_provider
        outcome = await provider.hass.async_add_executor_job(
            provider.client.authenticate, username, password
        )
        if not isinstance(outcome, Outcome) or not outcome.ok or outcome.person is None:
            reason = outcome.reason if isinstance(outcome, Outcome) else "error"
            if reason == "unreachable":
                note_unreachable(provider.hass, provider.entry.entry_id)
                _log_denial(reason, username)
                return "directory_unavailable"
            _log_denial(reason, username)
            return "invalid_auth"
        note_available(provider.hass, provider.entry.entry_id)
        mapped = _mapped_role(provider, outcome.person.groups)
        if mapped.group is None:
            _log_denial("missing_group", username)
            return "invalid_auth"
        if (
            not _create_users(provider.entry.options)
            and await provider.async_find(username) is None
        ):
            _log_denial("create_users", username)
            return "invalid_auth"
        provider.remember(
            username,
            _Pending(outcome.person.display_name, mapped.group, mapped.local_only),
        )
        provider.note_allowed(username)
        return None


def _mapped_role(provider: LdapAuthProvider, groups: tuple[str, ...] | list[str]) -> MappedRole:
    """Map one search result with the entry's current options."""
    options = provider.entry.options
    return map_role(
        groups,
        admin_group=str(options.get(CONF_ADMIN_GROUP, "")),
        user_group=str(options.get(CONF_USER_GROUP, "")),
        read_only_group=str(options.get(CONF_READ_ONLY_GROUP, "")),
        local_only_group=str(options.get(CONF_LOCAL_ONLY_GROUP, "")),
    )


def _decision_is_stale(decision: _DirectoryDecision | None) -> bool:
    if decision is None:
        return True
    return time.monotonic() - decision.checked_at >= DIRECTORY_CHECK_INTERVAL


def _create_users(options: Mapping[str, object]) -> bool:
    value = options.get(CONF_CREATE_USERS, True)
    if isinstance(value, bool):
        return value
    return str(value).lower() in {"1", "true", "yes", "on"}


def _log_denial(reason: str, username: str) -> None:
    _LOGGER.info(
        "Directory sign-in denied reason=%s username=%s",
        reason,
        username.casefold(),
    )


@callback
def build_provider_config(entry: LdapAuthConfigEntry) -> dict[str, str]:
    """Provider config. The id is the entry id, never a fixed name."""
    from homeassistant.const import CONF_ID, CONF_NAME, CONF_TYPE

    from .const import CONF_PROVIDER_NAME, DEFAULT_PROVIDER_NAME, DOMAIN

    name = str(entry.options.get(CONF_PROVIDER_NAME, DEFAULT_PROVIDER_NAME)).strip()
    return {
        CONF_TYPE: DOMAIN,
        CONF_ID: entry.entry_id,
        CONF_NAME: name or DEFAULT_PROVIDER_NAME,
    }
