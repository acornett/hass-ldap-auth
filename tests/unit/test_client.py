"""Directory client against the in-process server."""

from __future__ import annotations

import inspect
import ssl
from dataclasses import replace
from pathlib import Path

from ldap3.utils.conv import escape_filter_chars

from custom_components.ldap_auth.client import LdapClient, LdapSettings
from tests.conftest import ADMIN, BASE, BIND, PASSWORD, URL
from tests.ldap_fake import DirectoryDouble


def _settings(**overrides: object) -> LdapSettings:
    values: dict[str, object] = {
        "url": URL,
        "verify": True,
        "ca_file": "",
        "base_dn": BASE,
        "bind_dn": BIND,
        "bind_password": PASSWORD,
        "starttls": False,
        "username_attribute": "uid",
        "user_filter": "(&(objectClass=posixAccount)(uid={username}))",
        "display_name_attribute": "cn",
        "group_attribute": "memberOf",
    }
    values.update(overrides)
    return LdapSettings(**values)  # type: ignore[arg-type]


def test_methods_are_synchronous() -> None:
    """The client stays synchronous so the executor boundary is obvious."""
    assert inspect.iscoroutinefunction(LdapClient.authenticate) is False
    assert inspect.iscoroutinefunction(LdapClient.check_connection) is False
    assert inspect.iscoroutinefunction(LdapClient.validate_filter) is False
    assert inspect.iscoroutinefunction(LdapClient.lookup) is False


def test_empty_password_never_connects(ldap_double: DirectoryDouble) -> None:
    """An empty password returns before a connection exists."""
    outcome = LdapClient(_settings()).authenticate("ada", "")

    assert outcome.ok is False
    assert outcome.reason == "empty_password"
    assert ldap_double.connections == []


def test_empty_username_never_connects(ldap_double: DirectoryDouble) -> None:
    """An empty username returns before a connection exists."""
    outcome = LdapClient(_settings()).authenticate("", PASSWORD)
    looked = LdapClient(_settings()).lookup("")

    assert outcome.reason == "empty_username"
    assert looked.reason == "empty_username"
    assert ldap_double.connections == []


def test_empty_service_password_never_connects(ldap_double: DirectoryDouble) -> None:
    """A bind DN with an empty password is rejected before the socket opens."""
    client = LdapClient(_settings(bind_password=""))

    try:
        client.check_connection()
    except Exception as err:
        assert type(err).__name__ == "DirectoryAuthFailed"
    else:
        raise AssertionError("expected DirectoryAuthFailed")
    assert ldap_double.connections == []


def test_special_characters_are_escaped(ldap_double: DirectoryDouble) -> None:
    """Characters that change a filter are escaped, and the search matches nothing."""
    username = "a(b*c\\d"
    outcome = LdapClient(_settings()).authenticate(username, PASSWORD)

    assert outcome.reason == "unknown_user"
    sent = ldap_double.searches[-1]["search_filter"]
    assert escape_filter_chars(username) in sent
    assert username not in sent


def test_zero_and_two_entries_do_not_bind_as_the_user(ldap_double: DirectoryDouble) -> None:
    """Only a single person entry is allowed to continue to the user bind."""
    missed = LdapClient(_settings()).authenticate("nobody", PASSWORD)
    assert missed.reason == "unknown_user"
    assert ldap_double.rebinds == []

    ldap_double.entries["uid=twin-a,ou=users,dc=example,dc=com"] = {
        "objectClass": ["top", "inetOrgPerson", "posixAccount"],
        "cn": ["Twin"],
        "sn": ["Example"],
        "uid": ["twin"],
        "uidNumber": ["1008"],
        "gidNumber": ["1008"],
        "homeDirectory": ["/home/twin"],
        "userPassword": [PASSWORD],
    }
    ldap_double.entries["uid=twin-b,ou=users,dc=example,dc=com"] = {
        "objectClass": ["top", "inetOrgPerson", "posixAccount"],
        "cn": ["Twin"],
        "sn": ["Example"],
        "uid": ["twin"],
        "uidNumber": ["1009"],
        "gidNumber": ["1009"],
        "homeDirectory": ["/home/twinb"],
        "userPassword": [PASSWORD],
    }
    both = LdapClient(_settings()).authenticate("twin", PASSWORD)

    assert both.reason == "not_unique"
    assert ldap_double.rebinds == []


def test_service_account_is_not_rebound(ldap_double: DirectoryDouble) -> None:
    """The search account cannot become a Home Assistant user."""
    client = LdapClient(_settings(base_dn="dc=example,dc=com"))
    outcome = client.authenticate("auth", PASSWORD)

    assert outcome.reason == "service_account"
    assert ldap_double.rebinds == []
    assert ldap_double.binds == [BIND]

    spaced = "uid=auth, ou=services, dc=example, dc=com"
    client = LdapClient(_settings(base_dn="dc=example,dc=com"))
    connection = client._open_bound()
    try:
        client.settings = replace(client.settings, bind_dn=spaced)
        found = client._find_person(connection, "auth")
    finally:
        client._close(connection)
    assert found.reason == "service_account"
    assert ldap_double.rebinds == []


def test_wrong_password_does_not_retry_the_service_bind(ldap_double: DirectoryDouble) -> None:
    """A bad user password stops after one user bind."""
    outcome = LdapClient(_settings()).authenticate("ada", "wrong-password-value")

    assert outcome.reason == "invalid_auth"
    assert ldap_double.binds == [BIND]
    assert ldap_double.rebinds == ["uid=ada,ou=users,dc=example,dc=com"]
    assert "wrong-password-value" not in str(ldap_double.binds)


def test_lookup_searches_without_binding_as_the_person(ldap_double: DirectoryDouble) -> None:
    """A session check searches and does not bind as the person."""
    found = LdapClient(_settings()).lookup("ada")

    assert found.ok is True
    assert found.person is not None
    assert found.person.username == "ada"
    assert ADMIN in found.person.groups
    assert ldap_double.rebinds == []

    ldap_double.fail = "down"
    down = LdapClient(_settings()).lookup("ada")
    assert down.reason == "unreachable"


def test_relative_ca_is_resolved_from_the_config_directory(
    ldap_double: DirectoryDouble, tmp_path: Path
) -> None:
    """A relative CA path is opened under the config directory."""
    directory = tmp_path / "ssl"
    directory.mkdir()
    ca_file = directory / "ldap-ca.pem"
    ca_file.write_text("not a real certificate\n", encoding="utf-8")
    LdapClient(
        _settings(ca_file="ssl/ldap-ca.pem", config_dir=str(tmp_path), verify=False)
    ).check_connection()
    assert ldap_double.servers[-1][1]["tls"].ca_certs_file == str(ca_file)

    missing = LdapClient(_settings(ca_file="ssl/ldap-ca.pem")).authenticate("ada", PASSWORD)
    assert missing.reason == "missing_ca"


def test_successful_bind_returns_groups(ldap_double: DirectoryDouble) -> None:
    """Ada is in the parents group and the connection is closed."""
    outcome = LdapClient(_settings()).authenticate("ada", PASSWORD)

    assert outcome.ok is True
    assert outcome.person is not None
    assert outcome.person.display_name == "Ada"
    assert outcome.person.username == "ada"
    assert ADMIN in outcome.person.groups
    assert ldap_double.unbinds == 1


def test_tls_defaults_and_timeouts(ldap_double: DirectoryDouble) -> None:
    """Verification is on, referrals are off, and both timeouts are 5 seconds."""
    LdapClient(_settings()).check_connection()

    _args, server = ldap_double.servers[-1]
    from ldap3 import NONE

    assert server["use_ssl"] is True
    assert server["connect_timeout"] == 5
    assert server["get_info"] == NONE
    assert server["tls"].validate == ssl.CERT_REQUIRED
    assert server["tls"].sni == "ldap.example.com"
    recorded = ldap_double.connections[-1]["kwargs"]
    assert recorded["auto_referrals"] is False
    assert recorded["receive_timeout"] == 5
    assert recorded["auto_bind"] is False
    assert recorded["read_only"] is True
    assert ldap_double.searches[-1]["size_limit"] == 1
    assert ldap_double.starttls == 0


def test_starttls_and_plain_and_ca_file(ldap_double: DirectoryDouble, tmp_path: Path) -> None:
    """STARTTLS is explicit, plain LDAP sends no TLS, and a CA path is passed through."""
    LdapClient(_settings(url="ldap://ldap.example.com", starttls=True)).check_connection()
    assert ldap_double.servers[-1][1]["use_ssl"] is False
    assert ldap_double.starttls == 1

    LdapClient(
        _settings(url="ldap://ldap.example.com", starttls=False, verify=False)
    ).check_connection()
    assert ldap_double.servers[-1][1]["tls"] is None

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("not a real certificate\n", encoding="utf-8")
    LdapClient(_settings(ca_file=str(ca_file), verify=False)).check_connection()
    assert ldap_double.servers[-1][1]["tls"].ca_certs_file == str(ca_file)
    assert ldap_double.servers[-1][1]["tls"].validate == ssl.CERT_NONE
    assert ldap_double.servers[-1][1]["tls"].sni == "ldap.example.com"


def test_failures_are_denials(ldap_double: DirectoryDouble) -> None:
    """A missing CA, a timeout, and an unexpected error do not succeed."""
    missing = LdapClient(_settings(ca_file="/tmp/ldap-auth-missing-ca.pem")).authenticate(
        "ada", PASSWORD
    )
    assert missing.ok is False
    assert missing.reason == "missing_ca"
    assert ldap_double.connections == []

    ldap_double.fail = "timeout"
    timed_out = LdapClient(_settings()).authenticate("ada", PASSWORD)
    assert timed_out.reason == "unreachable"

    ldap_double.fail = "boom"
    unexpected = LdapClient(_settings()).authenticate("ada", PASSWORD)
    assert unexpected.reason == "error"

    ldap_double.fail = "cert"
    certificate = LdapClient(_settings()).authenticate("ada", PASSWORD)
    assert certificate.reason == "certificate"

    ldap_double.fail = "down"
    down = LdapClient(_settings()).authenticate("ada", PASSWORD)
    assert down.reason == "unreachable"


def test_bind_failure_closes_and_the_next_attempt_is_new(ldap_double: DirectoryDouble) -> None:
    """The connection is closed when the bind raises, and the next attempt is new."""
    ldap_double.fail = "auth"
    outcome = LdapClient(_settings()).authenticate("ada", PASSWORD)

    assert outcome.reason == "service_bind"
    assert ldap_double.unbinds == 1
    ldap_double.fail = None
    again = LdapClient(_settings()).authenticate("ada", PASSWORD)

    assert again.ok is True
    assert len(ldap_double.connections) == 2


def test_user_search_uses_size_limit_two(ldap_double: DirectoryDouble) -> None:
    """Sign-in searches stop at two entries."""
    LdapClient(_settings()).authenticate("ada", PASSWORD)

    assert ldap_double.searches[-1]["size_limit"] == 2


def test_bad_base_and_invalid_filter(ldap_double: DirectoryDouble) -> None:
    """A missing base and a broken filter are configuration errors."""
    from custom_components.ldap_auth.client import DirectoryMisconfigured

    client = LdapClient(_settings(base_dn="ou=missing,dc=example,dc=com"))
    try:
        client.check_connection()
    except DirectoryMisconfigured as err:
        assert err.reason == "bad_base"
    else:
        raise AssertionError("expected a bad base")

    broken = LdapClient(_settings(user_filter="(uid="))
    try:
        broken.validate_filter()
    except DirectoryMisconfigured as err:
        assert err.reason == "invalid_filter"
    else:
        raise AssertionError("expected an invalid filter")

    unnamed = LdapClient(_settings(user_filter="(uid=example)"))
    try:
        unnamed.validate_filter()
    except DirectoryMisconfigured as err:
        assert err.reason == "invalid_filter"
    else:
        raise AssertionError("expected a missing username token")
