"""Authenticated page that links a directory username to the signed-in user."""

from __future__ import annotations

import json
import logging
from http import HTTPStatus
from pathlib import Path
from typing import Any

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant

from .availability import note_available, note_unreachable
from .client import Outcome
from .const import (
    CONF_ADMIN_GROUP,
    CONF_LOCAL_ONLY_GROUP,
    CONF_READ_ONLY_GROUP,
    CONF_USER_GROUP,
    DOMAIN,
    PANEL_ICON,
    PANEL_PATH,
    PANEL_TITLE,
)
from .mapping import map_role

_LOGGER = logging.getLogger(__name__)

_LINK_STRINGS: dict[str, Any] = json.loads(
    Path(__file__).parent.joinpath("link_strings.json").read_text(encoding="utf-8")
)


def link_message(key: str) -> str:
    """English sentence for a link-page error or the intro."""
    if key == "intro":
        return str(_LINK_STRINGS["intro"])
    errors = _LINK_STRINGS["error"]
    return str(errors[key])


class LinkView(HomeAssistantView):
    """POST a directory username and password onto the signed-in account."""

    url = "/api/ldap_auth/link"
    name = "api:ldap_auth:link"
    requires_auth = True

    async def get(self, request: web.Request) -> web.Response:
        """Intro text. A password in the query string is ignored."""
        del request
        return self.json({"intro": link_message("intro")})

    async def post(self, request: web.Request) -> web.Response:
        """Check the directory password and link it to this session."""
        hass: HomeAssistant = request.app["hass"]
        user = request["hass_user"]
        username, password = await _read_body(request)
        error = await async_link_directory(hass, user, username, password)
        if error == "already_linked":
            return self.json(
                {"error": error, "message": link_message(error)},
                status_code=HTTPStatus.CONFLICT,
            )
        if error == "ambiguous":
            return self.json(
                {"error": error, "message": link_message(error)},
                status_code=HTTPStatus.BAD_REQUEST,
            )
        if error:
            return self.json(
                {"error": error, "message": link_message("invalid_auth")},
                status_code=HTTPStatus.BAD_REQUEST,
            )
        return self.json({"ok": True})


async def _read_body(request: web.Request) -> tuple[str, str]:
    if request.content_type == "application/json":
        try:
            body: Any = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        return str(body.get("username", "")), str(body.get("password", ""))
    try:
        posted: Any = await request.post()
    except Exception:
        posted = {}
    return str(posted.get("username", "")), str(posted.get("password", ""))


async def async_link_directory(
    hass: HomeAssistant, user: Any, username: str, password: str
) -> str | None:
    """Link ``username`` to ``user``. Return an error code, or None on success.

    Each loaded directory is checked. Exactly one directory that accepts the
    password and has a role is linked. ``create_users`` does not apply here.
    """
    matches: list[tuple[Any, Any]] = []
    for entry in hass.config_entries.async_entries(DOMAIN):
        runtime = getattr(entry, "runtime_data", None)
        if runtime is None:
            continue
        outcome = await hass.async_add_executor_job(
            runtime.client.authenticate, username, password
        )
        if not isinstance(outcome, Outcome) or not outcome.ok or outcome.person is None:
            reason = outcome.reason if isinstance(outcome, Outcome) else "error"
            if reason == "unreachable":
                note_unreachable(hass, entry.entry_id)
            _LOGGER.info(
                "Directory link denied reason=%s username=%s",
                reason,
                username.casefold(),
            )
            continue
        note_available(hass, entry.entry_id)
        options = entry.options
        mapped = map_role(
            outcome.person.groups,
            admin_group=str(options.get(CONF_ADMIN_GROUP, "")),
            user_group=str(options.get(CONF_USER_GROUP, "")),
            read_only_group=str(options.get(CONF_READ_ONLY_GROUP, "")),
            local_only_group=str(options.get(CONF_LOCAL_ONLY_GROUP, "")),
        )
        if mapped.group is None:
            _LOGGER.info(
                "Directory link denied reason=%s username=%s",
                "missing_group",
                username.casefold(),
            )
            continue
        matches.append((runtime, mapped))
    if len(matches) > 1:
        _LOGGER.info(
            "Directory link denied reason=%s username=%s",
            "ambiguous",
            username.casefold(),
        )
        return "ambiguous"
    if len(matches) != 1:
        return "invalid_auth"
    runtime, mapped = matches[0]
    return await _link_one(hass, user, username, runtime, mapped)


async def _link_one(
    hass: HomeAssistant,
    user: Any,
    username: str,
    runtime: Any,
    mapped: Any,
) -> str | None:
    """Attach the one matching directory account and apply its role."""
    provider = runtime.provider
    existing = await provider.async_find(username)
    if existing is not None:
        linked = await hass.auth.async_get_user_by_credentials(existing)
        if linked is not None and linked.id != user.id:
            return "already_linked"
        if linked is not None and linked.id == user.id:
            await _apply_linked_role(hass, user, username, provider, mapped)
            return None
    else:
        existing = provider.async_create_credentials({"username": username.casefold()})
    try:
        await hass.auth.async_link_user(user, existing)
    except ValueError:
        return "already_linked"
    await _apply_linked_role(hass, user, username, provider, mapped)
    return None


async def _apply_linked_role(
    hass: HomeAssistant, user: Any, username: str, provider: Any, mapped: Any
) -> None:
    """Store the role on the linked user. The owner is left unchanged."""
    provider.note_allowed(username)
    group = mapped.group
    if user.is_owner or group is None:
        return
    await hass.auth.async_update_user(
        user, group_ids=[group], local_only=mapped.local_only
    )


async def async_register_link_panel(hass: HomeAssistant) -> None:
    """Sidebar entry. It is not limited to administrators."""
    from homeassistant.components import panel_custom
    from homeassistant.components.frontend import async_remove_panel

    async_remove_panel(hass, PANEL_PATH, warn_if_unknown=False)
    await panel_custom.async_register_panel(
        hass,
        frontend_url_path=PANEL_PATH,
        webcomponent_name="ldap-auth-link",
        sidebar_title=PANEL_TITLE,
        sidebar_icon=PANEL_ICON,
        module_url=f"/{DOMAIN}/link-panel.js",
        require_admin=False,
    )


async def async_unregister_link_panel(hass: HomeAssistant) -> None:
    """Remove the sidebar entry. Stored users are left in place."""
    from homeassistant.components.frontend import async_remove_panel

    async_remove_panel(hass, PANEL_PATH, warn_if_unknown=False)
