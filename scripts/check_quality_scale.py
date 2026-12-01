"""Fail unless quality_scale.yaml names each of the 54 rules."""

from __future__ import annotations

import re
import sys
from pathlib import Path

RULES = """
action-setup
appropriate-polling
brands
common-modules
config-flow
config-flow-test-coverage
dependency-transparency
docs-actions
docs-conditions
docs-high-level-description
docs-installation-instructions
docs-removal-instructions
docs-triggers
entity-event-setup
entity-unique-id
has-entity-name
runtime-data
test-before-configure
test-before-setup
unique-config-entry
action-exceptions
config-entry-unloading
docs-configuration-parameters
docs-installation-parameters
entity-unavailable
integration-owner
log-when-unavailable
parallel-updates
reauthentication-flow
test-coverage
devices
diagnostics
discovery
discovery-update-info
docs-data-update
docs-examples
docs-known-limitations
docs-supported-devices
docs-supported-functions
docs-troubleshooting
docs-use-cases
dynamic-devices
entity-category
entity-device-class
entity-disabled-by-default
entity-translations
exception-translations
icon-translations
reconfiguration-flow
repair-issues
stale-devices
async-dependency
inject-websession
strict-typing
""".split()

PATH = Path(__file__).resolve().parents[1] / "custom_components/ldap_auth/quality_scale.yaml"


def main() -> int:
    """Compare the file with the rule list."""
    text = PATH.read_text(encoding="utf-8")
    found = re.findall(r"^  ([a-z0-9-]+):\s*$", text, re.M)
    expected = set(RULES)
    names = set(found)
    missing = sorted(expected - names)
    extra = sorted(names - expected)
    failed = False
    if len(RULES) != 54 or len(set(RULES)) != 54:
        print("the checker list is not 54 unique rules")
        failed = True
    if missing:
        print("missing rules: " + ", ".join(missing))
        failed = True
    if extra:
        print("unknown rules: " + ", ".join(extra))
        failed = True
    blocks = re.split(r"\n  (?=[a-z0-9-]+:)", "\n" + text.split("rules:", 1)[-1])
    for block in blocks:
        match = re.match(r"\s*([a-z0-9-]+):\s*", block)
        if match is None:
            continue
        status = re.search(r"status:\s*(\w+)", block)
        if status is None or status.group(1) not in {"done", "exempt", "todo"}:
            print(f"{match.group(1)} needs status done, exempt, or todo")
            failed = True
            continue
        if status.group(1) in {"exempt", "todo"} and "comment:" not in block:
            print(f"{match.group(1)} is {status.group(1)} and needs a comment")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
