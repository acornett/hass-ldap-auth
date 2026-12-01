# Contributing

Issues and pull requests are welcome. Report a vulnerability in private through [Security advisories](https://github.com/acornett/hass-ldap-auth/security/advisories/new). Do not paste a password, a bind credential, or a certificate private key into an issue, a pull request, or a log.

## Develop

Home Assistant Core 2026.11 or newer, Python 3.14.2 or newer, and [uv](https://docs.astral.sh/uv/).

```sh
uv python install 3.14
uv sync
uv run python scripts/run_pytest.py -m "not directory" --cov=custom_components/ldap_auth --cov-report=term-missing --cov-report=json
uv run python scripts/check_coverage.py
uv run python scripts/check_quality_scale.py
uv run python scripts/check_translations.py
uv run python scripts/check_house_strings.py
uv run mypy
```

`scripts/directory.sh up` starts a pinned OpenLDAP container for `uv run python scripts/run_pytest.py -m directory`. Stop it with `scripts/directory.sh down`. The fixture domain is `example.com`. `scripts/run_pytest.py` applies Home Assistant's httpx alias before pytest plugins load.

`scripts/render-brand.sh` rasterizes `brand/` into the four PNGs Home Assistant serves. CI fails when a committed PNG differs from that render.

## Conventions

- The config flow and repairs take their text from `strings.json`. Keep `translations/en.json` identical to it. Link-page sentences live in `link_strings.json`.
- Keep every rule name in `quality_scale.yaml`. `async-dependency` stays open while `ldap3` is synchronous.
- Coverage stays above 95% in every module, and at 100% in `config_flow.py` and `diagnostics.py`.
- A directory password is checked and not stored. The search-account password stays in the config entry, which is how Home Assistant stores integration secrets. Do not log it.
- Lights, colors, and house-specific names do not belong in this repository. The publish check rejects a private directory name in the tree.
