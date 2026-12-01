"""Runtime objects stored on the config entry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from homeassistant.config_entries import ConfigEntry

if TYPE_CHECKING:
    from .client import LdapClient
    from .provider import LdapAuthProvider


@dataclass(slots=True)
class LdapAuthRuntimeData:
    """Client and auth provider for one loaded entry."""

    client: LdapClient
    provider: LdapAuthProvider


type LdapAuthConfigEntry = ConfigEntry[LdapAuthRuntimeData]
