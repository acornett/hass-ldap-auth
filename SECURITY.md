# Reporting a vulnerability

Report a vulnerability privately through GitHub:

https://github.com/acornett/hass-ldap-auth/security/advisories/new

Do not open a public issue for a security report. Do not paste a password, a bind credential, or a certificate private key into the report. Describe the version, the Home Assistant Core version, and what an attacker can do.

The operator of a Home Assistant installation is responsible for configuring this integration safely. A directory password is checked at sign-in and is not stored. The search account password is stored by Home Assistant with the config entry.
