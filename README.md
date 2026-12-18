<p align="center">
  <img src="custom_components/ldap_auth/brand/logo.png" alt="LDAP authentication" width="320">
</p>

# LDAP authentication

Directory sign-in for Home Assistant. People sign in with an OpenLDAP or Active Directory username and password. The directory decides the Home Assistant group, and it can limit a group to the local network.

Home Assistant Core 2026.11 or newer is required. The integration registers its own login provider. The local password provider stays in place, and the integration does not write `auth_providers` in `configuration.yaml`.

`ldap3` is LGPL v3. Home Assistant installs that release from PyPI. It is not copied into this repository. The operator is responsible for configuring this integration safely.

<!-- ha-marketplace:exclude-start -->

[![Open your Home Assistant instance and open a repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=acornett&repository=hass-ldap-auth&category=integration)
[![CI](https://github.com/acornett/hass-ldap-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/acornett/hass-ldap-auth/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/acornett/hass-ldap-auth?display_name=tag)](https://github.com/acornett/hass-ldap-auth/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Home Assistant](https://img.shields.io/badge/Home%20Assistant-2026.11%2B-41BDF5)](https://www.home-assistant.io/)

<!-- ha-marketplace:exclude-end -->

## Contents

- [What you can do](#what-you-can-do)
- [Requirements](#requirements)
<!-- ha-marketplace:exclude-start -->
- [Install](#install)
<!-- ha-marketplace:exclude-end -->
- [Before you start](#before-you-start)
- [Setup](#setup)
- [Linking an existing account](#linking-an-existing-account)
- [What a sign-in does](#what-a-sign-in-does)
- [Options, reconfigure, and downtime](#options-reconfigure-and-downtime)
- [Removal](#removal)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)
<!-- ha-marketplace:exclude-start -->
- [Development](#development)
<!-- ha-marketplace:exclude-end -->
- [Support](#support)

## What you can do

- Sign in with a directory username and password.
- Map one directory group to administrators, one to regular users, and one to read-only users.
- Keep a group on the local network only.
- Create a Home Assistant user at the first successful sign-in, or accept linked usernames only.
- Link a directory username to a Home Assistant account that already exists.

Three ways people use it:

1. **New directory users.** Create users stays on. The first successful sign-in creates the Home Assistant user and copies the display name once.
2. **People who already have a local account.** They open Home Assistant with the local password, then use **Link directory account**. After that, either password opens the same user.
3. **A local-only group.** Those members sign in only from the local network. The role and the local-only flag are independent, so an administrator can be local-only.

A sign-in runs in this order:

1. The login screen shows the provider name. The default label is `LDAP`.
2. The person types a directory username and password.
3. The integration searches with the bind account, then checks the password by binding as that person.
4. The first matching role is applied. When a second factor is enabled, the role is applied after that factor succeeds.
5. Home Assistant issues its own session. An access token lasts about 30 minutes. The directory is asked again when that token is refreshed.

## Requirements

- Home Assistant Core 2026.11 or newer.
- A directory that accepts a simple bind. SASL and GSSAPI are outside this version.
- A group attribute the directory already maintains, usually `memberOf`. This integration does not walk nested groups, and it does not read a group's member list to invent that attribute.
- A search account that is not itself a login. Anonymous search is allowed only when the directory actually returns entries to it. The search account should be able to read names and the group attribute. It does not need to read passwords. The password check is a second bind as the person who is signing in.

On Active Directory, `memberOf` omits the primary group, which is often Domain Users. Point each role at a group that appears on the account.

<!-- ha-marketplace:exclude-start -->

## Install

This repository is public and includes `hacs.json`. It is not in the default Marketplace catalog, so add it from a link. The badge at the top opens that page on your Home Assistant instance. Adding a repository that is not in the catalog asks you to sign in to GitHub with a device code. That sign-in belongs to Home Assistant.

1. Open **Settings → Marketplace**.
2. Choose **Add from link**. Category: **Integration**. Repository: `https://github.com/acornett/hass-ldap-auth`.
3. Install **LDAP authentication**.
4. Restart Home Assistant once so Core loads the login provider.
5. Open **Settings → Devices & services → Add integration** and choose **LDAP authentication**.

Saving the config entry later does not need a second restart.

The Marketplace is the built-in catalog that replaced the standalone HACS app. The repository and `hacs.json` are the same kind of install.

### Copy the folder yourself

Download a [release](https://github.com/acornett/hass-ldap-auth/releases) and copy `custom_components/ldap_auth` into the Home Assistant config directory:

```text
config/custom_components/ldap_auth/
```

Restart Home Assistant once, then add the integration under **Settings → Devices & services**.

<!-- ha-marketplace:exclude-end -->

## Before you start

- Decide which directory group is administrators, which is regular users, and which is read-only. At least one of those three is required. Each field is one group DN.
- Put the CA file in the Home Assistant config directory when the directory uses a private CA, and note the path relative to that directory. A public certificate needs no CA file.
- Prefer `ldaps://` on port 636. A plain `ldap://` address can use STARTTLS. A plain address without STARTTLS asks you to submit the step again before it connects.
- Turn **Create users** off before the first sign-in when a person should be linked to an account they already have.

## Setup

Every field is in the config flow. Connection settings are stored on the entry. The mapping is stored as options, so a later change reloads the entry and keeps the same provider id.

The form starts with the filter `({username_attribute}={username})`, the username attribute `uid`, the display name attribute `cn`, the group attribute `memberOf`, and the provider name `LDAP`. Create users starts on. Replace the filter with one of the examples below when the directory needs a tighter search.

The flow checks the search account and the base DN before it saves. It does not ask for an end-user password during setup.

### Directory connection

| Field | What to enter |
|---|---|
| Server URL | Address of the directory, such as `ldaps://ldap.example.com:636`. |
| Verify certificate | Check the server certificate and hostname. |
| CA file | Path of a private CA. A relative path is inside the Home Assistant config directory. An absolute path is used as entered. Leave empty for a public certificate. The stored value stays the path you typed. |
| Base DN | Where accounts are searched, such as `ou=users,dc=example,dc=com`. |
| Bind DN | Account used to search. Leave empty only when anonymous search works. |
| Bind password | Password for that search account. Home Assistant stores it with this integration. |
| Use STARTTLS | Upgrade an `ldap://` connection before the password is sent. Ignored for `ldaps://`. |

A plain `ldap://` address without STARTTLS shows a warning before the integration connects. Submit that step again to continue, or turn STARTTLS on. The password would otherwise cross the network without encryption.

The connection sends the URL hostname as the TLS server name whenever TLS is used, including when certificate verification is off. That hostname has to be on the certificate when verification is on.

### Directory mapping

| Field | What to enter |
|---|---|
| Username attribute | What people type at sign-in. `uid` on OpenLDAP, `sAMAccountName` on Active Directory. |
| User filter | Filter run for that name. `{username}` is replaced with the escaped value. The characters `\`, `*`, `(`, `)`, and NUL are escaped. |
| Display name attribute | Copied onto the Home Assistant user the first time they sign in. |
| Group attribute | Attribute that lists group DNs. Usually `memberOf`. |
| Admin group | DN of the directory group for administrators. At least one of the three role groups is required. |
| User group | DN of the directory group for regular users. At least one of the three role groups is required. |
| Read-only group | DN of the directory group for read-only users. At least one of the three role groups is required. |
| Local-only group | Members can sign in only from the local network. |
| Create users | On creates a Home Assistant user at the first successful sign-in. Off allows linked usernames only. |
| Provider name | Label on the login screen. |

Each role field is one DN. A semicolon does not split the field into two groups. Neither example below includes a password. Type the search account password into the form.

### OpenLDAP

```text
Server URL:          ldaps://ldap.example.com:636
Base DN:             ou=users,dc=example,dc=com
Bind DN:             uid=auth,ou=services,dc=example,dc=com
Username attribute:  uid
User filter:         (&(objectClass=posixAccount)(uid={username}))
Display name:        cn
Group attribute:     memberOf
```

### Active Directory

```text
Server URL:          ldaps://dc1.contoso.com:636
Base DN:             CN=Users,DC=contoso,DC=com
Bind DN:             CN=Home Assistant,OU=Services,DC=contoso,DC=com
Username attribute:  sAMAccountName
User filter:         (&(objectClass=user)(sAMAccountName={username}))
Display name:        displayName
Group attribute:     memberOf
```

Do not point a role at the primary group. Active Directory leaves that group out of `memberOf`. It is often Domain Users.

## Linking an existing account

The sidebar entry **Link directory account** connects a directory username to the Home Assistant account that is already signed in.

Open Home Assistant with the local password first when this person already has an account. Someone who uses the directory button on the login screen first gets a second Home Assistant user. An administrator deletes that second user. The owner cannot be deleted, and the owner is never that second user. An administrator cannot type someone else's password into the link page on their behalf.

The page checks the directory password and does not save it. After a username is linked, either password opens the same user. The person, the device trackers, and the existing refresh tokens stay. The local password still works.

A wrong password, an unknown user, and an account that is not in a configured group all show the same error on this page. Two results are distinct: the username is already linked to another Home Assistant account, or the username matched more than one loaded directory.

Linking applies the directory group and the local-only flag in the same step. The owner is left unchanged. A later link of the same username applies a new role the same way.

The page checks every loaded directory. It links the one directory that accepts the password and includes a configured role. When two directories both match, the page rejects the attempt and links neither.

`Create users` off means the login page accepts linked usernames only. Linking still works while that option is off.

## What a sign-in does

The login form shows the provider name and the username and password fields. A bad password, an unknown user, and a missing group all show the same `invalid_auth` error. When the directory cannot be reached, the form returns `directory_unavailable`. That result does not count toward Home Assistant's login IP ban. The log line has the reason and the username. It does not contain the password. The login page does not show a translated sentence for either key, so the alert can look blank. The log line is the place to read the reason.

Role order is administrator, then user, then read-only. The first match wins. An account that matches none of the three is denied. There is no implicit administrator. Local-only is independent of that order: a person can be an administrator who can sign in only from the local network.

One DN is configured for each role. Comparison ignores case and spacing around commas and equals signs. The attribute type is part of the DN, so `cn` and `uid` are different. A comma inside a value stays part of that DN.

The display name is written when the Home Assistant user is created. A later sign-in does not rename that user. A later group change is applied when Home Assistant next refreshes an access token, about every 30 minutes. The directory answer is cached for about 5 minutes. When the account no longer has a role, that directory session ends on the next refresh after the check. An unreachable directory leaves the session in place for about 15 minutes after the last successful check. The local password still opens the same user. The role is applied after a second factor succeeds, when one is enabled.

The owner is never demoted and never marked local-only by a directory group. A directory sign-in does not become the owner. The first local account remains the owner.

`Create users` on, which is the default, creates a Home Assistant user at the first successful sign-in. Turn it off before that first sign-in when the person should be linked to an existing account instead.

Local-only uses the client address Home Assistant sees. A reverse proxy has to be listed under Home Assistant's trusted proxies, or every session looks local, or none of them do. This integration does not read proxy headers itself.

The search account cannot sign in, even when the base DN includes it.

## Options, reconfigure, and downtime

Options are the mapping fields: attributes, filters, the three role groups, the local-only group, create users, and the provider name. Saving options reloads the integration. The provider id stays the same, so existing directory sessions keep working.

Reconfigure changes the server URL, certificate check, CA file, base DN, and bind account. Leave the bind password empty to keep the stored password when the bind DN stays the same. Clearing both the bind DN and the bind password switches the search to anonymous.

If the directory rejects the search account, Home Assistant asks for the bind password again. A directory that is only unreachable is retried. The login provider stays registered during that retry, including after a restart, so an open session can be checked. Home Assistant logs one line when it goes down and one line when a later attempt succeeds. A standing mistake, such as a base DN that does not exist or a certificate that no longer verifies, opens a repair on the integration and removes the login provider. Downtime does not open that repair.

Supported directories are OpenLDAP and Active Directory when the configured group attribute is already present on the user entry. The same code path serves both. The difference is the URL, the base DN, the username attribute, the filter, and the display name attribute.

Supported functions are sign-in, role mapping, local-only, create users, and the link page.

A second directory is a second config entry. The same host and base DN cannot be added twice. The link page uses the one directory that accepts the password and has a role. Two matches are rejected. This version does not share one mapping across two hosts.

## Removal

Removing the config entry removes the login provider. Users created by the directory remain until an administrator deletes them. The next refresh of a directory session fails. Local sessions stay. Unload leaves an existing repair in place, and the next successful setup clears it.

Deleting `custom_components/ldap_auth` and restarting has the same effect on sign-in. Do not run a second integration that also inserts an auth provider.

Diagnostics are on the device page. The download redacts the bind DN and the bind password.

## Troubleshooting

- The login form uses one error for a bad password, an unknown user, and a missing group. The log line names the reason and the username. Look for the logger `custom_components.ldap_auth`.
- A certificate failure is a repair, not a successful sign-in. A relative CA path is inside the config directory. An absolute path is used as entered. The stored value stays the path that was typed. The connection sends the URL hostname as the TLS server name, and that hostname has to be on the certificate when verification is on.
- Home Assistant bans a client address after repeated wrong passwords and invalid authentication codes. An unreachable directory returns `directory_unavailable` and does not count toward that ban. The ban clears the same way any other login ban clears.
- The search account cannot become a user. Give people their own accounts.
- Local-only behind a reverse proxy follows the address Home Assistant sees. Set Home Assistant's trusted proxies. This integration does not read forwarded headers.
- A group edit that the directory has not written onto `memberOf` yet is invisible here. Fix that on the directory. This integration will not query the group entries to compensate.
- Active Directory's primary group matches nobody when a role points at it. Pick a group that `memberOf` actually lists.
- Two Home Assistant users after a first directory sign-in means the person used the directory button before linking. An administrator deletes the extra user. The owner is never that extra user.

## Known limitations

- Registration uses a private Home Assistant auth API. A Core change can stop the provider from appearing. The local provider still signs people in, because this integration never writes `auth_providers`.
- One DN per role. There is no nested-group walk.
- The search account password is stored in the config entry, which is how Home Assistant stores integration secrets.
- Signing in on the directory button before linking creates a second user. An administrator deletes that extra user.
- The group attribute must already be maintained by the directory.
- A directory session ends on the next token refresh after the account loses every configured role. The check is cached for about 5 minutes. An unreachable directory keeps the session for about 15 minutes after the last success.
- Active Directory's primary group is not in `memberOf`. A role pointed at that group matches nobody.
- Password changes are made in the directory, not in Home Assistant.
- No person entities are created.
- SASL and GSSAPI are not in this version.
- A second directory is a second config entry. The link page uses the one directory that accepts the password and has a role. Two matches are rejected. This version does not share one mapping across two hosts.

On Home Assistant's quality scale, every rule is done or exempt except `async-dependency`. That rule stays open because `ldap3` is synchronous. Directory calls run in an executor.

<!-- ha-marketplace:exclude-start -->

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full check list. The short path:

```sh
uv python install 3.14
uv sync
uv run python scripts/run_pytest.py -m "not directory"
scripts/directory.sh up
uv run python scripts/run_pytest.py -m directory
scripts/directory.sh down
scripts/render-brand.sh
```

`scripts/directory.sh` starts a pinned OpenLDAP image, points `memberOf` at `groupOfNames`, and loads `tests/fixtures/directory.ldif`. The fixture domain is `example.com`. Laptop runs that skip the container use `scripts/run_pytest.py -m "not directory"`.

Brand art is the SVG in `brand/`. `scripts/render-brand.sh` rasterizes it with resvg 0.45.1 and the DejaVu Sans file under `third_party/dejavu/`. That font's license is `third_party/dejavu/COPYRIGHT`. The four PNGs in `custom_components/ldap_auth/brand/` are what Home Assistant serves. CI renders to a temporary directory and fails if a committed PNG differs.

CI also runs mypy in strict mode, hassfest, and the HACS integration check. Coverage stays above 95% in every module, and at 100% in `config_flow.py` and `diagnostics.py`.

<!-- ha-marketplace:exclude-end -->

## Support

Questions and bugs go to [Issues](https://github.com/acornett/hass-ldap-auth/issues). Remove passwords, bind credentials, and private keys before you post. The log reason and the username are enough.

Report a vulnerability in private. The address and the rules are in [SECURITY.md](SECURITY.md).

This project is [MIT](LICENSE), copyright 2026 Adam Cornett. `ldap3` stays on PyPI under the LGPL and is not vendored here.
