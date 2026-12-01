"""Constants for the LDAP authentication integration."""

from __future__ import annotations

DOMAIN = "ldap_auth"

DEFAULT_PROVIDER_NAME = "LDAP"
DEFAULT_FILTER = "({username_attribute}={username})"
DEFAULT_USERNAME_ATTRIBUTE = "uid"
DEFAULT_DISPLAY_NAME_ATTRIBUTE = "cn"
DEFAULT_GROUP_ATTRIBUTE = "memberOf"

PANEL_PATH = "ldap-auth-link"
PANEL_TITLE = "Link directory account"
PANEL_ICON = "mdi:account-key"

CONNECT_TIMEOUT = 5
SEARCH_SIZE_LIMIT = 2
REDACTED = "**REDACTED**"

# How long a directory answer can satisfy later access-token refreshes.
DIRECTORY_CHECK_INTERVAL = 300
# How long an open session survives after the last successful directory check
# while the directory does not answer.
DIRECTORY_UNREACHABLE_GRACE = 900

CONF_URL = "url"
CONF_VERIFY = "verify_certificate"
CONF_CA_FILE = "ca_file"
CONF_BASE_DN = "base_dn"
CONF_BIND_DN = "bind_dn"
CONF_BIND_PASSWORD = "bind_password"
CONF_STARTTLS = "starttls"

CONF_USERNAME_ATTRIBUTE = "username_attribute"
CONF_USER_FILTER = "user_filter"
CONF_DISPLAY_NAME_ATTRIBUTE = "display_name_attribute"
CONF_GROUP_ATTRIBUTE = "group_attribute"
CONF_ADMIN_GROUP = "admin_group"
CONF_USER_GROUP = "user_group"
CONF_READ_ONLY_GROUP = "read_only_group"
CONF_LOCAL_ONLY_GROUP = "local_only_group"
CONF_CREATE_USERS = "create_users"
CONF_PROVIDER_NAME = "provider_name"

DATA_DOWN = "down"
DATA_HTTP = "http"

ISSUE_MISCONFIGURED = "misconfigured"

FLOW_ERRORS = frozenset(
    {
        "cannot_connect",
        "invalid_auth",
        "plain_ldap",
        "invalid_url",
        "bad_base",
        "invalid_dn",
        "certificate",
        "missing_ca",
        "invalid_filter",
        "no_role_group",
        "unknown",
    }
)
