"""Role mapping. No Home Assistant instance."""

from __future__ import annotations

from custom_components.ldap_auth.mapping import map_role

ADMIN = "cn=parents,ou=groups,dc=example,dc=com"
USERS = "cn=kids,ou=groups,dc=example,dc=com"
READERS = "cn=readers,ou=groups,dc=example,dc=com"


def test_admin_beats_user_and_read_only() -> None:
    """A person in every role group is an administrator."""
    mapped = map_role(
        [ADMIN, USERS, READERS],
        admin_group=ADMIN,
        user_group=USERS,
        read_only_group=READERS,
        local_only_group="",
    )

    assert mapped.group == "system-admin"
    assert mapped.local_only is False


def test_user_beats_read_only() -> None:
    """User is chosen when the person is not an administrator."""
    mapped = map_role(
        [READERS, USERS],
        admin_group=ADMIN,
        user_group=USERS,
        read_only_group=READERS,
        local_only_group="",
    )

    assert mapped.group == "system-users"


def test_read_only_when_that_is_the_only_match() -> None:
    """Read-only is the last role."""
    mapped = map_role(
        [READERS],
        admin_group=ADMIN,
        user_group=USERS,
        read_only_group=READERS,
        local_only_group="",
    )

    assert mapped.group == "system-read-only"


def test_no_match_is_not_an_administrator() -> None:
    """Nothing in the directory groups fills in system-admin."""
    mapped = map_role(
        ["cn=other,ou=groups,dc=example,dc=com"],
        admin_group=ADMIN,
        user_group=USERS,
        read_only_group=READERS,
        local_only_group="",
    )

    assert mapped.group is None
    assert mapped.local_only is False


def test_missing_and_empty_groups_deny() -> None:
    """No group attribute and an empty list both deny."""
    for groups in ([], [""]):
        mapped = map_role(
            groups,
            admin_group=ADMIN,
            user_group="",
            read_only_group="",
            local_only_group="",
        )
        assert mapped.group is None


def test_admin_and_local_only_are_independent() -> None:
    """The same person can be an administrator who is local-only."""
    mapped = map_role(
        [ADMIN, USERS],
        admin_group=ADMIN,
        user_group=USERS,
        read_only_group=READERS,
        local_only_group=USERS,
    )

    assert mapped.group == "system-admin"
    assert mapped.local_only is True


def test_dn_case_is_ignored() -> None:
    """Comparison is case-insensitive and otherwise exact."""
    mapped = map_role(
        ["CN=Parents,OU=Groups,DC=Example,DC=Com"],
        admin_group=ADMIN,
        user_group=USERS,
        read_only_group="",
        local_only_group="",
    )

    assert mapped.group == "system-admin"


def test_spacing_matches_and_a_renamed_attribute_does_not() -> None:
    """Spacing around commas is ignored. The attribute type is part of the DN."""
    spaced = map_role(
        ["cn=parents, ou=groups,dc=example,dc=com"],
        admin_group=ADMIN,
        user_group="",
        read_only_group="",
        local_only_group="",
    )
    renamed = map_role(
        ["uid=parents,ou=groups,dc=example,dc=com"],
        admin_group=ADMIN,
        user_group="",
        read_only_group="",
        local_only_group="",
    )

    assert spaced.group == "system-admin"
    assert renamed.group is None


def test_one_configured_string_is_one_dn() -> None:
    """A semicolon is not a separator between two groups."""
    combined = f"{ADMIN};{USERS}"
    mapped = map_role(
        [USERS],
        admin_group=combined,
        user_group="",
        read_only_group="",
        local_only_group="",
    )

    assert mapped.group is None
