"""Branches the happy-path directory does not reach."""

from __future__ import annotations

import logging

import pytest

from custom_components.ldap_auth.client import (
    DirectoryAuthFailed,
    DirectoryMisconfigured,
    LdapClient,
    _attr_values,
    settings_from_maps,
)
from tests.conftest import BASE, PASSWORD, URL
from tests.ldap_fake import DirectoryDouble
from tests.unit.test_client import _settings


class _Attr:
    def __init__(self, values: list[object] | None, single: object = None) -> None:
        self.values = values
        self.value = single


class _Entry:
    def __init__(self, attrs: dict[str, _Attr]) -> None:
        self.attrs = attrs

    def __getitem__(self, name: str) -> _Attr:
        return self.attrs[name]


class _Probe:
    def __init__(self, result: object, entries: list[object] | None = None) -> None:
        self.result = result
        self.entries = entries or []

    def search(self, **kwargs: object) -> None:
        del kwargs


def test_settings_accept_text_and_other_booleans() -> None:
    """A stored yes/no string and a non-string both become a real bool."""
    yes = settings_from_maps(
        {"url": URL, "verify_certificate": "yes", "starttls": "off", "base_dn": BASE}
    )
    assert yes.verify is True
    assert yes.starttls is False
    other = settings_from_maps({"verify_certificate": 2, "starttls": 0})
    assert other.verify is True
    assert other.starttls is False


def test_attribute_values_skip_a_missing_or_empty_attribute() -> None:
    """One value, a missing attribute, and a null value all have a defined result."""
    entry = _Entry(
        {
            "cn": _Attr(None, "Solo"),
            "memberOf": _Attr(["cn=parents,dc=example,dc=com", None]),
        }
    )
    assert _attr_values(entry, "cn") == ("Solo",)
    assert _attr_values(entry, "missing") == ()
    assert _attr_values(entry, "memberOf") == ("cn=parents,dc=example,dc=com",)
    assert _attr_values(entry, "cn") != ()
    empty = _Entry({"cn": _Attr(None, None)})
    assert _attr_values(empty, "cn") == ()


def test_invalid_url_and_bad_attribute_do_not_return_success(
    ldap_double: DirectoryDouble,
) -> None:
    """A bad URL and a bad attribute name deny the sign-in."""
    outcome = LdapClient(_settings(url="http://ldap.example.com")).authenticate(
        "ada", PASSWORD
    )
    assert outcome.reason == "invalid_url"
    assert ldap_double.connections == []

    bad_name = LdapClient(_settings(username_attribute="not an attribute")).authenticate(
        "ada", PASSWORD
    )
    assert bad_name.reason == "invalid_filter"


def test_validate_filter_accepts_a_size_limit(
    ldap_double: DirectoryDouble,
) -> None:
    """Too many sample matches means the filter parsed."""
    ldap_double.fail = "search_size"
    LdapClient(_settings()).validate_filter()


def test_validate_filter_hides_an_unexpected_search_error(
    ldap_double: DirectoryDouble, caplog: pytest.LogCaptureFixture
) -> None:
    """The repair reason is a code. The library text is not the message."""
    ldap_double.fail = "search_boom"
    caplog.set_level(logging.DEBUG)
    with pytest.raises(DirectoryMisconfigured) as caught:
        LdapClient(_settings()).validate_filter()
    assert caught.value.reason == "error"
    assert "secret-search-detail" not in str(caught.value)


def test_authenticate_maps_search_and_rebind_failures(
    ldap_double: DirectoryDouble,
) -> None:
    """Search and the user bind fail closed, including a size limit."""
    client = LdapClient(_settings())
    ldap_double.fail = "search_size"
    assert client.authenticate("ada", PASSWORD).reason == "not_unique"

    ldap_double.fail = "search_timeout"
    assert client.authenticate("ada", PASSWORD).reason == "unreachable"

    ldap_double.fail = "search_filter"
    assert client.authenticate("ada", PASSWORD).reason == "invalid_filter"

    ldap_double.fail = "search_dn"
    assert client.authenticate("ada", PASSWORD).reason == "invalid_dn"

    ldap_double.fail = "search_misconfigured"
    assert client.authenticate("ada", PASSWORD).reason == "certificate"

    ldap_double.fail = "search_unreachable"
    assert client.authenticate("ada", PASSWORD).reason == "unreachable"

    ldap_double.fail = "search_auth"
    assert client.authenticate("ada", PASSWORD).reason == "service_bind"

    ldap_double.fail = "rebind_timeout"
    assert client.authenticate("ada", PASSWORD).reason == "unreachable"

    ldap_double.fail = "server"
    assert client.authenticate("ada", PASSWORD).reason == "error"
    assert "secret-server" not in str(client.authenticate("ada", PASSWORD))


def test_starttls_and_bind_false_are_configuration_errors(
    ldap_double: DirectoryDouble,
) -> None:
    """A refused STARTTLS or a bind that returns false does not continue."""
    ldap_double.fail = "starttls"
    with pytest.raises(DirectoryMisconfigured) as tls:
        LdapClient(_settings(url="ldap://ldap.example.com", starttls=True)).check_connection()
    assert tls.value.reason == "certificate"

    ldap_double.fail = "bind_false"
    with pytest.raises(DirectoryAuthFailed):
        LdapClient(_settings()).check_connection()


def test_unbind_failure_is_only_the_word(
    ldap_double: DirectoryDouble, caplog: pytest.LogCaptureFixture
) -> None:
    """Closing a connection that errors does not log the exception text."""
    ldap_double.fail = "unbind"
    caplog.set_level(logging.DEBUG)
    LdapClient(_settings()).check_connection()
    assert "unbind" in caplog.text
    assert "unbind-secret" not in caplog.text


def test_empty_base_result_distinguishes_syntax_from_a_missing_base() -> None:
    """No entry and an invalid DN syntax are different reasons."""
    client = LdapClient(_settings())
    with pytest.raises(DirectoryMisconfigured) as syntax:
        client._base_probe(_Probe({"description": "invalidDNSyntax"}))  # type: ignore[arg-type]
    assert syntax.value.reason == "invalid_dn"

    with pytest.raises(DirectoryMisconfigured) as missing:
        client._base_probe(_Probe("success"))  # type: ignore[arg-type]
    assert missing.value.reason == "bad_base"


def test_missing_display_name_uses_the_username(ldap_double: DirectoryDouble) -> None:
    """A person with no display attribute still signs in under the typed name."""
    ldap_double.entries["uid=ada,ou=users,dc=example,dc=com"].pop("cn")
    outcome = LdapClient(_settings()).authenticate("ada", PASSWORD)
    assert outcome.person is not None
    assert outcome.person.display_name == "ada"


