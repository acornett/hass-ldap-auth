"""In-process directory. Each attempt gets a new connection and a fresh copy."""

from __future__ import annotations

import ssl
import threading
from pathlib import Path
from typing import Any

from ldap3 import MOCK_SYNC, Connection, Server
from ldap3.core.exceptions import (
    LDAPInvalidCredentialsResult,
    LDAPInvalidDNSyntaxResult,
    LDAPInvalidFilterError,
    LDAPSizeLimitExceededResult,
    LDAPSocketOpenError,
)

FIXTURE = Path(__file__).parent / "fixtures" / "directory.ldif"


def parse_ldif(text: str) -> dict[str, dict[str, list[str]]]:
    """Parse the small fixture LDIF. Values stay as lists."""
    entries: dict[str, dict[str, list[str]]] = {}
    dn: str | None = None
    attrs: dict[str, list[str]] = {}

    def flush() -> None:
        nonlocal dn, attrs
        if dn is not None:
            entries[dn] = attrs
        dn = None
        attrs = {}

    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.startswith("#"):
            if not line:
                flush()
            continue
        key, value = line.split(": ", 1)
        if key == "dn":
            flush()
            dn = value
            continue
        attrs.setdefault(key, []).append(value)
    flush()
    return entries


def with_member_of(
    entries: dict[str, dict[str, list[str]]],
) -> dict[str, dict[str, list[str]]]:
    """Copy entries and attach memberOf from groupOfNames members."""
    copied = {dn: {key: list(values) for key, values in attrs.items()} for dn, attrs in entries.items()}
    for dn, attrs in entries.items():
        classes = {item.casefold() for item in attrs.get("objectClass", [])}
        if "groupofnames" not in classes:
            continue
        for member in attrs.get("member", []):
            copied.setdefault(member, {}).setdefault("memberOf", []).append(dn)
    return copied


class DirectoryDouble:
    """Records what the client asked ldap3 to do."""

    def __init__(self) -> None:
        self.servers: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.connections: list[dict[str, Any]] = []
        self.binds: list[str | None] = []
        self.rebinds: list[str | None] = []
        self.unbinds = 0
        self.searches: list[dict[str, Any]] = []
        self.starttls = 0
        self.threads: list[threading.Thread] = []
        self.fail: str | None = None
        self.entries = parse_ldif(FIXTURE.read_text(encoding="utf-8"))


def install(monkeypatch: Any) -> DirectoryDouble:
    """Replace Server and Connection inside the client module."""
    from custom_components.ldap_auth import client as client_module

    double = DirectoryDouble()

    def server_factory(*args: Any, **kwargs: Any) -> Server:
        double.servers.append((args, kwargs))
        if double.fail == "server":
            raise RuntimeError("secret-server")
        return Server(*args, **kwargs)

    def connection_factory(server: Server, user: str | None = None, password: str | None = None, **kwargs: Any) -> Connection:
        del server
        double.threads.append(threading.current_thread())
        double.connections.append(
            {"user": user, "password": password, "kwargs": kwargs}
        )
        connection = Connection(
            Server("ldap://mock.example.com"),
            user=user,
            password=password,
            client_strategy=MOCK_SYNC,
            auto_bind=False,
            raise_exceptions=True,
            auto_referrals=False,
            receive_timeout=kwargs.get("receive_timeout"),
            read_only=kwargs.get("read_only", True),
        )
        for dn, attrs in with_member_of(double.entries).items():
            connection.strategy.add_entry(dn, attrs)
        _wrap(connection, double, user)
        return connection

    monkeypatch.setattr(client_module, "Server", server_factory)
    monkeypatch.setattr(client_module, "Connection", connection_factory)
    return double


def _wrap(connection: Connection, double: DirectoryDouble, user: str | None) -> None:
    original_open = connection.open
    original_bind = connection.bind
    original_rebind = connection.rebind
    original_search = connection.search
    original_unbind = connection.unbind
    nested = {"rebind": False}

    def open_(*args: Any, **kwargs: Any) -> Any:
        if double.fail == "down":
            raise LDAPSocketOpenError("unavailable")
        if double.fail == "timeout":
            raise TimeoutError("timed out")
        if double.fail == "boom":
            raise RuntimeError("secret-boom-detail")
        if double.fail == "cert":
            raise ssl.SSLCertVerificationError("certificate verify failed")
        return original_open(*args, **kwargs)

    def bind_(*args: Any, **kwargs: Any) -> Any:
        # rebind() calls bind() after it has already been recorded.
        if not nested["rebind"]:
            double.binds.append(user)
        if double.fail == "auth":
            raise LDAPInvalidCredentialsResult("bind-secret-should-not-log")
        if double.fail == "bind_false":
            return False
        return original_bind(*args, **kwargs)

    def rebind_(*args: Any, **kwargs: Any) -> Any:
        target = kwargs.get("user")
        if target is None and args:
            target = args[0]
        double.rebinds.append(target if isinstance(target, str) else None)
        if double.fail == "rebind_timeout":
            raise TimeoutError("timed out")
        nested["rebind"] = True
        try:
            return original_rebind(*args, **kwargs)
        finally:
            nested["rebind"] = False

    def search_(*args: Any, **kwargs: Any) -> Any:
        double.searches.append(kwargs)
        if double.fail == "search_size":
            raise LDAPSizeLimitExceededResult("size")
        if double.fail == "search_timeout":
            raise TimeoutError("timed out")
        if double.fail == "search_filter":
            raise LDAPInvalidFilterError("bad filter")
        if double.fail == "search_dn":
            raise LDAPInvalidDNSyntaxResult("bad dn")
        if double.fail == "search_boom":
            raise RuntimeError("secret-search-detail")
        if double.fail == "search_misconfigured":
            from custom_components.ldap_auth.client import DirectoryMisconfigured

            raise DirectoryMisconfigured("certificate")
        if double.fail == "search_unreachable":
            from custom_components.ldap_auth.client import DirectoryUnreachable

            raise DirectoryUnreachable()
        if double.fail == "search_auth":
            from custom_components.ldap_auth.client import DirectoryAuthFailed

            raise DirectoryAuthFailed()
        return original_search(*args, **kwargs)

    def unbind_(*args: Any, **kwargs: Any) -> Any:
        double.unbinds += 1
        if double.fail == "unbind":
            raise RuntimeError("unbind-secret")
        return original_unbind(*args, **kwargs)

    def start_tls(*args: Any, **kwargs: Any) -> bool:
        del args, kwargs
        double.starttls += 1
        return double.fail != "starttls"

    connection.open = open_  # type: ignore[method-assign]
    connection.bind = bind_  # type: ignore[method-assign]
    connection.rebind = rebind_  # type: ignore[method-assign]
    connection.search = search_  # type: ignore[method-assign]
    connection.unbind = unbind_  # type: ignore[method-assign]
    connection.start_tls = start_tls  # type: ignore[method-assign]
