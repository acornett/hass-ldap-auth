"""Small pure helpers shared by the flow and the client."""

from __future__ import annotations

from urllib.parse import urlparse

from ldap3.core.exceptions import LDAPInvalidDnError
from ldap3.utils.dn import parse_dn, safe_dn

_SPECIAL_DN = ("<GUID=", "<WKGUID=", "<SID=")


def same_dn(left: str, right: str) -> bool:
    """True when two DNs are the same directory object.

    Spacing around commas and equals signs is ignored. The attribute type
    stays part of the name, so ``cn`` and ``uid`` do not match. An invalid DN
    matches nothing.
    """
    try:
        return _normalize_dn(left) == _normalize_dn(right)
    except LDAPInvalidDnError:
        return False


def _normalize_dn(value: str) -> str:
    """Return one comparable DN. Raises when the text is not a DN."""
    text = value.strip()
    if not text:
        raise LDAPInvalidDnError("empty dn")
    if text.startswith(_SPECIAL_DN) and text.endswith(">"):
        return text.casefold()
    if "=" not in text:
        return str(safe_dn(text)).casefold()
    rendered = [
        f"{attribute}={raw_value}{separator}"
        for attribute, raw_value, separator in parse_dn(text, escape=True, strip=True)
    ]
    return "".join(rendered).casefold()


def normalize_host(url: str) -> str:
    """Return the host, with the port only when it is not the scheme default."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    scheme = (parsed.scheme or "").lower()
    port = parsed.port
    default = 636 if scheme == "ldaps" else 389
    if port is None or port == default:
        return host
    return f"{host}:{port}"


def make_unique_id(url: str, base_dn: str) -> str:
    """Identity of one directory: normalized host plus the base DN."""
    return f"{normalize_host(url)}|{base_dn.strip().casefold()}"


def is_plain_ldap(url: str, starttls: bool) -> bool:
    """True when the password would be sent with neither LDAPS nor STARTTLS."""
    parsed = urlparse(url.strip())
    return (parsed.scheme or "").lower() == "ldap" and not starttls
