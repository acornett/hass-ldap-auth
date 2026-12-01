"""Map directory group DNs onto Home Assistant groups."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_READ_ONLY, GROUP_ID_USER

from .util import same_dn


@dataclass(frozen=True, slots=True)
class MappedRole:
    """A Home Assistant group id and the local-only flag.

    ``group`` is None when the directory entry is not in a configured role.
    Callers must deny the sign-in in that case. This function never fills in
    an administrator group on its own.
    """

    group: str | None
    local_only: bool


def _matches(groups: Sequence[str], configured: str) -> bool:
    """Match one configured DN. A comma or semicolon inside it is part of that DN.

    Spacing around commas is ignored. The attribute type is part of the DN.
    """
    text = configured.strip()
    if not text:
        return False
    return any(same_dn(group, text) for group in groups)


def map_role(
    groups: Sequence[str],
    *,
    admin_group: str,
    user_group: str,
    read_only_group: str,
    local_only_group: str,
) -> MappedRole:
    """Apply admin, then user, then read-only. Local-only is independent."""
    local_only = _matches(groups, local_only_group)
    if _matches(groups, admin_group):
        return MappedRole(GROUP_ID_ADMIN, local_only)
    if _matches(groups, user_group):
        return MappedRole(GROUP_ID_USER, local_only)
    if _matches(groups, read_only_group):
        return MappedRole(GROUP_ID_READ_ONLY, local_only)
    return MappedRole(None, local_only)
