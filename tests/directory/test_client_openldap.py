"""The real client against the OpenLDAP container started by scripts/directory.sh."""

from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path

import pytest
import pytest_socket

from custom_components.ldap_auth.client import (
    DirectoryMisconfigured,
    DirectoryUnreachable,
    LdapClient,
    LdapSettings,
)
from custom_components.ldap_auth.mapping import map_role
from tests.conftest import ADMIN, BASE, BIND, KIDS, PASSWORD

pytestmark = [pytest.mark.directory, pytest.mark.enable_socket]

ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = ROOT / ".cache" / "directory" / "env"
# Captured at import, before Home Assistant's test plugin replaces name lookup.
_TRUE_GETADDRINFO = socket.getaddrinfo


def _load_env() -> None:
    if os.environ.get("LDAP_DIRECTORY_URL") and os.environ.get("LDAP_DIRECTORY_CA"):
        return
    if not ENV_FILE.is_file():
        pytest.fail("Run scripts/directory.sh up before pytest -m directory")
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        key, value = line.split("=", 1)
        os.environ.setdefault(key, value)


@pytest.fixture(autouse=True)
def directory_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow the container connection. The certificate name resolves to loopback."""
    _load_env()
    pytest_socket.enable_socket()

    def resolve(host: object, port: object, *args: object, **kwargs: object) -> object:
        if host == "ldap.example.com":
            host = "127.0.0.1"
        return _TRUE_GETADDRINFO(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


def _settings(**changes: object) -> LdapSettings:
    _load_env()
    values: dict[str, object] = {
        "url": os.environ["LDAP_DIRECTORY_URL"],
        "verify": True,
        "ca_file": os.environ["LDAP_DIRECTORY_CA"],
        "base_dn": BASE,
        "bind_dn": BIND,
        "bind_password": PASSWORD,
        "starttls": False,
        "username_attribute": "uid",
        "user_filter": "(&(objectClass=posixAccount)(uid={username}))",
        "display_name_attribute": "cn",
        "group_attribute": "memberOf",
    }
    values.update(changes)
    return LdapSettings(**values)  # type: ignore[arg-type]


def test_search_bind_and_groups() -> None:
    """Ada, Grace, and Sam match the in-process outcomes, including an empty group list."""
    client = LdapClient(_settings())
    client.check_connection()

    ada = client.authenticate("ada", PASSWORD)
    assert ada.ok is True
    assert ada.person is not None
    assert ada.person.display_name == "Ada"
    assert ADMIN.casefold() in {group.casefold() for group in ada.person.groups}

    grace = client.authenticate("grace", PASSWORD)
    assert grace.person is not None
    assert grace.person.display_name == "Grace"
    assert KIDS.casefold() in {group.casefold() for group in grace.person.groups}

    sam = client.authenticate("sam", PASSWORD)
    assert sam.person is not None
    assert sam.person.groups == ()
    assert (
        map_role(
            sam.person.groups,
            admin_group=ADMIN,
            user_group=KIDS,
            read_only_group="",
            local_only_group=KIDS,
        ).group
        is None
    )

    wrong = client.authenticate("ada", "wrong-password-value")
    assert wrong.reason == "invalid_auth"
    assert wrong.person is None
    assert "wrong-password-value" not in wrong.reason


def test_escape_and_service_account() -> None:
    """A filter metacharacter matches nothing, and the search account is not a user."""
    escaped = LdapClient(_settings()).authenticate("a(b*c\\d", PASSWORD)
    assert escaped.reason == "unknown_user"
    assert escaped.person is None

    service = LdapClient(_settings(base_dn="dc=example,dc=com")).authenticate("auth", PASSWORD)
    assert service.reason == "service_account"
    assert service.person is None


def test_tls_verification_is_what_rejects_the_wrong_ca(tmp_path: Path) -> None:
    """The container CA is accepted. Another CA fails only while verification is on."""
    key = tmp_path / "other.key"
    other = tmp_path / "other.crt"
    subprocess.check_call(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(other),
            "-days",
            "1",
            "-subj",
            "/CN=Other Test CA",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    LdapClient(_settings()).check_connection()
    with pytest.raises(DirectoryMisconfigured) as caught:
        LdapClient(_settings(ca_file=str(other))).check_connection()
    assert caught.value.reason == "certificate"
    LdapClient(_settings(ca_file=str(other), verify=False)).check_connection()


def test_stopped_container_closes_the_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A port left behind by a stopped container is a connection error, and unbind runs."""
    _load_env()
    closed: list[object] = []
    from custom_components.ldap_auth import client as client_module

    original = client_module.Connection.unbind

    def record(self: object) -> object:
        closed.append(self)
        return original(self)

    monkeypatch.setattr(client_module.Connection, "unbind", record)
    dead = os.environ["LDAP_DIRECTORY_DEAD_URL"]
    with pytest.raises(DirectoryUnreachable):
        LdapClient(_settings(url=dead)).check_connection()
    assert closed
