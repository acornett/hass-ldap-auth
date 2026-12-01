"""Synchronous LDAP client. Callers run it in an executor."""

from __future__ import annotations

import logging
import re
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn
from urllib.parse import urlparse

from ldap3 import (
    ANONYMOUS,
    BASE,
    NONE,
    SIMPLE,
    SUBTREE,
    SYNC,
    Connection,
    Server,
    Tls,
)
from ldap3.core.exceptions import (
    LDAPCertificateError,
    LDAPInvalidCredentialsResult,
    LDAPInvalidDNSyntaxResult,
    LDAPInvalidDnError,
    LDAPInvalidFilterError,
    LDAPNoSuchObjectResult,
    LDAPResponseTimeoutError,
    LDAPSessionTerminatedByServerError,
    LDAPSizeLimitExceededResult,
    LDAPSocketOpenError,
    LDAPSocketReceiveError,
    LDAPStartTLSError,
)
from ldap3.utils.conv import escape_filter_chars

from .const import (
    CONF_ADMIN_GROUP,
    CONF_BASE_DN,
    CONF_BIND_DN,
    CONF_BIND_PASSWORD,
    CONF_CA_FILE,
    CONF_DISPLAY_NAME_ATTRIBUTE,
    CONF_GROUP_ATTRIBUTE,
    CONF_READ_ONLY_GROUP,
    CONF_STARTTLS,
    CONF_URL,
    CONF_USER_FILTER,
    CONF_USER_GROUP,
    CONF_USERNAME_ATTRIBUTE,
    CONF_VERIFY,
    CONNECT_TIMEOUT,
    DEFAULT_DISPLAY_NAME_ATTRIBUTE,
    DEFAULT_FILTER,
    DEFAULT_GROUP_ATTRIBUTE,
    DEFAULT_USERNAME_ATTRIBUTE,
    SEARCH_SIZE_LIMIT,
)
from .util import same_dn

_LOGGER = logging.getLogger(__name__)
logging.getLogger("ldap3").setLevel(logging.CRITICAL)
logging.getLogger("pyasn1").setLevel(logging.CRITICAL)

_ATTRIBUTE = re.compile(r"[A-Za-z][A-Za-z0-9-]*$")


class DirectoryError(Exception):
    """Directory failure whose message is a reason code, never a password."""

    reason = "error"

    def __init__(self, reason: str | None = None) -> None:
        self.reason = reason or type(self).reason
        super().__init__(self.reason)


class DirectoryUnreachable(DirectoryError):
    """The server did not answer."""

    reason = "unreachable"


class DirectoryAuthFailed(DirectoryError):
    """The service account was rejected."""

    reason = "invalid_auth"

    def __init__(self) -> None:
        super().__init__("Directory rejected the service account")
        self.reason = "invalid_auth"


class DirectoryMisconfigured(DirectoryError):
    """The saved settings cannot work until somebody changes them."""


@dataclass(frozen=True, slots=True)
class LdapSettings:
    """Connection and search settings for one attempt."""

    url: str
    verify: bool
    ca_file: str
    base_dn: str
    bind_dn: str
    bind_password: str
    starttls: bool
    username_attribute: str = DEFAULT_USERNAME_ATTRIBUTE
    user_filter: str = DEFAULT_FILTER
    display_name_attribute: str = DEFAULT_DISPLAY_NAME_ATTRIBUTE
    group_attribute: str = DEFAULT_GROUP_ATTRIBUTE
    config_dir: str = ""


@dataclass(frozen=True, slots=True)
class Person:
    """One directory account that passed the password check."""

    username: str
    dn: str
    display_name: str
    groups: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Outcome:
    """Result of a sign-in attempt. Failure never carries a password."""

    person: Person | None = None
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.person is not None and self.reason == ""


def valid_attribute(name: str) -> bool:
    """True for a single LDAP attribute name."""
    return _ATTRIBUTE.fullmatch(name) is not None


def build_filter(template: str, username_attribute: str, username: str) -> str:
    """Substitute the attribute token and the escaped username."""
    escaped = escape_filter_chars(username)
    return template.replace("{username_attribute}", username_attribute).replace(
        "{username}", escaped
    )


def has_role_group(options: Mapping[str, object]) -> bool:
    """At least one of the three role DNs is filled in."""
    return any(
        str(options.get(key, "")).strip()
        for key in (CONF_ADMIN_GROUP, CONF_USER_GROUP, CONF_READ_ONLY_GROUP)
    )


def settings_from_maps(
    connection: Mapping[str, object],
    options: Mapping[str, object] | None = None,
    *,
    config_dir: str = "",
) -> LdapSettings:
    """Build settings from config-entry data and options.

    ``config_dir`` resolves a relative CA path when a connection opens.
    The value stored on the config entry stays the path the user typed.
    """
    mapping = options or {}
    return LdapSettings(
        url=str(connection.get(CONF_URL, "")).strip(),
        verify=_as_bool(connection.get(CONF_VERIFY, True)),
        ca_file=str(connection.get(CONF_CA_FILE, "")).strip(),
        base_dn=str(connection.get(CONF_BASE_DN, "")).strip(),
        bind_dn=str(connection.get(CONF_BIND_DN, "")).strip(),
        bind_password=str(connection.get(CONF_BIND_PASSWORD, "")),
        starttls=_as_bool(connection.get(CONF_STARTTLS, True)),
        username_attribute=str(
            mapping.get(CONF_USERNAME_ATTRIBUTE, DEFAULT_USERNAME_ATTRIBUTE)
        ).strip(),
        user_filter=str(mapping.get(CONF_USER_FILTER, DEFAULT_FILTER)).strip(),
        display_name_attribute=str(
            mapping.get(CONF_DISPLAY_NAME_ATTRIBUTE, DEFAULT_DISPLAY_NAME_ATTRIBUTE)
        ).strip(),
        group_attribute=str(
            mapping.get(CONF_GROUP_ATTRIBUTE, DEFAULT_GROUP_ATTRIBUTE)
        ).strip(),
        config_dir=config_dir,
    )


def _ca_path(settings: LdapSettings) -> str:
    """Resolve a relative CA path against the Home Assistant config directory."""
    raw = settings.ca_file
    if not raw or Path(raw).is_absolute() or not settings.config_dir:
        return raw
    return str(Path(settings.config_dir) / raw)


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _attr_values(entry: object, attribute: str) -> tuple[str, ...]:
    try:
        attr = entry[attribute]  # type: ignore[index]
    except Exception:
        return ()
    values = getattr(attr, "values", None)
    if not values:
        single = getattr(attr, "value", None)
        if single is None:
            return ()
        values = [single]
    return tuple(str(value) for value in values if value is not None)


class LdapClient:
    """One settings object. Each attempt opens its own connection and closes it."""

    def __init__(self, settings: LdapSettings) -> None:
        self.settings = settings

    def check_connection(self) -> None:
        """Service bind, then a base-scope search of size 1."""
        connection = self._open_bound()
        try:
            self._base_probe(connection)
        finally:
            self._close(connection)

    def validate_filter(self) -> None:
        """Reject a filter the directory cannot parse. Requires ``{username}``."""
        self._check_filter_shape()
        sample = build_filter(
            self.settings.user_filter,
            self.settings.username_attribute,
            "example",
        )
        connection = self._open_bound()
        try:
            try:
                connection.search(
                    search_base=self.settings.base_dn,
                    search_filter=sample,
                    search_scope=SUBTREE,
                    attributes=["objectClass"],
                    size_limit=1,
                )
            except LDAPSizeLimitExceededResult:
                return
            except Exception as err:
                self._reraise(err)
        finally:
            self._close(connection)

    def authenticate(self, username: str, password: str) -> Outcome:
        """Search, then bind as the person. Empty secrets never open a socket."""
        if password == "":
            return Outcome(reason="empty_password")
        if username == "":
            return Outcome(reason="empty_username")
        opened = self._open_for_person()
        if isinstance(opened, Outcome):
            return opened
        try:
            found = self._find_person(opened, username)
            if not found.ok or found.person is None:
                return found
            try:
                opened.rebind(user=found.person.dn, password=password)
            except LDAPInvalidCredentialsResult:
                return Outcome(reason="invalid_auth")
            except Exception as err:
                return Outcome(reason=_reason_for(err))
            return found
        finally:
            self._close(opened)

    def lookup(self, username: str) -> Outcome:
        """Search for an account. The person's password is not required."""
        if username == "":
            return Outcome(reason="empty_username")
        opened = self._open_for_person()
        if isinstance(opened, Outcome):
            return opened
        try:
            return self._find_person(opened, username)
        finally:
            self._close(opened)

    def _check_filter_shape(self) -> None:
        if "{username}" not in self.settings.user_filter:
            raise DirectoryMisconfigured("invalid_filter")
        names = (
            self.settings.username_attribute,
            self.settings.display_name_attribute,
            self.settings.group_attribute,
        )
        if any(not valid_attribute(name) for name in names):
            raise DirectoryMisconfigured("invalid_filter")

    def _open_for_person(self) -> Connection | Outcome:
        """Open the search connection, or an outcome when it cannot be used."""
        try:
            return self._open_bound()
        except DirectoryUnreachable:
            return Outcome(reason="unreachable")
        except DirectoryAuthFailed:
            return Outcome(reason="service_bind")
        except DirectoryMisconfigured as err:
            return Outcome(reason=err.reason)
        except Exception:
            return Outcome(reason="error")

    def _find_person(self, connection: Connection, username: str) -> Outcome:
        try:
            self._check_filter_shape()
        except DirectoryMisconfigured as err:
            return Outcome(reason=err.reason)
        query = build_filter(
            self.settings.user_filter,
            self.settings.username_attribute,
            username,
        )
        attributes = list(
            dict.fromkeys(
                [
                    self.settings.display_name_attribute,
                    self.settings.group_attribute,
                ]
            )
        )
        try:
            connection.search(
                search_base=self.settings.base_dn,
                search_filter=query,
                search_scope=SUBTREE,
                attributes=attributes,
                size_limit=SEARCH_SIZE_LIMIT,
            )
        except LDAPSizeLimitExceededResult:
            return Outcome(reason="not_unique")
        except Exception as err:
            return Outcome(reason=_reason_for(err))
        entries = list(connection.entries)
        if len(entries) == 0:
            return Outcome(reason="unknown_user")
        if len(entries) != 1:
            return Outcome(reason="not_unique")
        entry = entries[0]
        distinguished = str(entry.entry_dn)
        bind_dn = self.settings.bind_dn
        if bind_dn and same_dn(distinguished, bind_dn):
            return Outcome(reason="service_account")
        display = _attr_values(entry, self.settings.display_name_attribute)
        groups = _attr_values(entry, self.settings.group_attribute)
        return Outcome(
            person=Person(
                username=username.casefold(),
                dn=distinguished,
                display_name=display[0] if display else username,
                groups=groups,
            )
        )

    def _base_probe(self, connection: Connection) -> None:
        try:
            connection.search(
                search_base=self.settings.base_dn,
                search_filter="(objectClass=*)",
                search_scope=BASE,
                attributes=["objectClass"],
                size_limit=1,
            )
        except Exception as err:
            self._reraise(err)
        if list(connection.entries):
            return
        result = connection.result
        description = ""
        if isinstance(result, dict):
            description = str(result.get("description", ""))
        if description in {"invalidDNSyntax", "invalidDN"}:
            raise DirectoryMisconfigured("invalid_dn")
        raise DirectoryMisconfigured("bad_base")

    def _open_bound(self) -> Connection:
        if self.settings.bind_dn and self.settings.bind_password == "":
            raise DirectoryAuthFailed()
        ca_file = _ca_path(self.settings)
        if ca_file and not Path(ca_file).is_file():
            raise DirectoryMisconfigured("missing_ca")
        server, starttls = self._build_server(ca_file)
        connection = self._build_connection(server)
        try:
            connection.open()
            if starttls:
                if not connection.start_tls():
                    raise DirectoryMisconfigured("certificate")
            if not connection.bind():
                raise DirectoryAuthFailed()
        except Exception as err:
            self._close(connection)
            self._reraise(err)
        return connection

    def _build_server(self, ca_file: str) -> tuple[Server, bool]:
        parsed = urlparse(self.settings.url.strip())
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname
        if scheme not in {"ldap", "ldaps"} or not host:
            raise DirectoryMisconfigured("invalid_url")
        use_ssl = scheme == "ldaps"
        starttls = scheme == "ldap" and self.settings.starttls
        tls: Tls | None = None
        if use_ssl or starttls:
            tls = Tls(
                validate=ssl.CERT_REQUIRED if self.settings.verify else ssl.CERT_NONE,
                version=ssl.PROTOCOL_TLS_CLIENT,
                ca_certs_file=ca_file or None,
                sni=host,
            )
        server = Server(
            host,
            port=parsed.port,
            use_ssl=use_ssl,
            tls=tls,
            get_info=NONE,
            connect_timeout=CONNECT_TIMEOUT,
        )
        return server, starttls

    def _build_connection(self, server: Server) -> Connection:
        bind_dn = self.settings.bind_dn or None
        return Connection(
            server,
            user=bind_dn,
            password=self.settings.bind_password if bind_dn else None,
            auto_bind=False,
            auto_referrals=False,
            receive_timeout=CONNECT_TIMEOUT,
            read_only=True,
            authentication=SIMPLE if bind_dn else ANONYMOUS,
            raise_exceptions=True,
            client_strategy=SYNC,
        )

    def _close(self, connection: Connection) -> None:
        try:
            connection.unbind()
        except Exception:
            _LOGGER.debug("Directory connection close failed type=%s", "unbind")

    def _reraise(self, err: Exception) -> NoReturn:
        if isinstance(err, DirectoryError):
            raise err
        reason = _reason_for(err)
        if reason == "unreachable":
            raise DirectoryUnreachable() from None
        if reason == "service_bind" or isinstance(err, LDAPInvalidCredentialsResult):
            raise DirectoryAuthFailed() from None
        if reason == "error":
            raise DirectoryMisconfigured("error") from None
        raise DirectoryMisconfigured(reason) from None


def _reason_for(err: Exception) -> str:
    """Map a library exception to a reason code. The text is discarded."""
    if isinstance(err, DirectoryMisconfigured):
        return err.reason
    if isinstance(err, DirectoryUnreachable):
        return "unreachable"
    if isinstance(err, DirectoryAuthFailed):
        return "service_bind"
    if isinstance(err, (ssl.SSLError, LDAPCertificateError, LDAPStartTLSError)):
        return "certificate"
    if isinstance(err, (LDAPInvalidDnError, LDAPInvalidDNSyntaxResult)):
        return "invalid_dn"
    if isinstance(err, LDAPNoSuchObjectResult):
        return "bad_base"
    if isinstance(err, LDAPInvalidFilterError):
        return "invalid_filter"
    if isinstance(err, LDAPInvalidCredentialsResult):
        return "service_bind"
    if isinstance(
        err,
        (
            TimeoutError,
            ConnectionError,
            OSError,
            LDAPSocketOpenError,
            LDAPSocketReceiveError,
            LDAPResponseTimeoutError,
            LDAPSessionTerminatedByServerError,
        ),
    ):
        return "unreachable"
    return "error"
