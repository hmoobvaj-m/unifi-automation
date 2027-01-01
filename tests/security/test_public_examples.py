"""Enforce exact public templates, including comments and duplicate keys."""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
POLICIES = (
    "administration",
    "gateway",
    "dns",
    "automation",
    "surveillance",
    "storage",
    "printing",
    "hosting",
    "media",
    "vpn",
)
EXAMPLES = {
    "examples/network-lists.yaml": "network_lists: []\n",
    "examples/templates.yaml": "templates: []\n",
    "examples/zones.yaml": "zones: []\n",
    **{
        f"examples/policies/{i:02d}-{name}.yaml": "policies: []\n"
        for i, name in enumerate(POLICIES, start=1)
    },
}


def test_example_inventory() -> None:
    names = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "examples"], cwd=ROOT
    ).split(b"\0")
    if set(filter(None, names)) != {p.encode() for p in EXAMPLES}:
        pytest.fail("Unexpected or missing example files.", pytrace=False)


@pytest.mark.parametrize(("path", "expected"), EXAMPLES.items())
def test_example(path: str, expected: str) -> None:
    data = subprocess.check_output(["git", "show", f":{path}"], cwd=ROOT)
    if data != expected.encode():
        pytest.fail("Replace example with the reviewed template.", pytrace=False)


def test_environment_template() -> None:
    expected = b"""# UniFi Automation
#
# Copy this file to .env before configuring a controller.
# Never commit real credentials or controller addresses.

# Controller connection
UNIFI_BASE_URL=https://controller.example.com
UNIFI_SITE_ID=
UNIFI_API_KEY=

# TLS certificate verification
UNIFI_VERIFY_SSL=true
UNIFI_CONNECT_IP=
UNIFI_CA_BUNDLE=

# HTTP timeout in seconds
UNIFI_TIMEOUT=30

# Default deployment behavior
UNIFI_DRY_RUN=true
"""
    data = subprocess.check_output(["git", "show", ":.env.example"], cwd=ROOT)
    if data != expected:
        pytest.fail("Unexpected environment template contents.", pytrace=False)
