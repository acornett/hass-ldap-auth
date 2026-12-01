"""Host normalization for the unique id."""

from __future__ import annotations

from custom_components.ldap_auth.util import (
    is_plain_ldap,
    make_unique_id,
    normalize_host,
    same_dn,
)


def test_normalize_host_drops_the_default_port_and_an_empty_host() -> None:
    """The default port is omitted. A URL with no host is empty."""
    assert normalize_host("not a url") == ""
    assert normalize_host("ldaps://LDAP.Example.COM:636") == "ldap.example.com"
    assert normalize_host("ldap://ldap.example.com:389") == "ldap.example.com"
    assert normalize_host("ldaps://ldap.example.com:1636") == "ldap.example.com:1636"
    assert make_unique_id("ldaps://LDAP.Example.COM", " OU=Users,DC=Example,DC=Com ") == (
        "ldap.example.com|ou=users,dc=example,dc=com"
    )
    assert is_plain_ldap("ldap://ldap.example.com", False) is True
    assert is_plain_ldap("ldaps://ldap.example.com", False) is False


def test_same_dn_ignores_spacing_and_rejects_a_bad_dn() -> None:
    """Spacing and case match. An empty or invalid DN matches nothing."""
    plain = "cn=parents,ou=groups,dc=example,dc=com"
    assert same_dn(f" {plain} ", "CN=Parents, OU=Groups, DC=Example, DC=Com") is True
    assert same_dn(plain, "uid=parents,ou=groups,dc=example,dc=com") is False
    assert same_dn("", plain) is False
    assert same_dn("not a dn", plain) is False
    assert same_dn("Ada@Example.com", "ada@example.com") is True
    assert same_dn("<GUID=ABC>", "<GUID=abc>") is True
    assert same_dn("a@b@c", "a@b@c") is False
