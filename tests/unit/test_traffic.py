from pathlib import Path

import pytest

from unifi_firewall.desired import compile_config
from unifi_firewall.models.traffic import endpoint, rebuild

uid = "00000000-0000-0000-0000-000000000001"


def test_refs() -> None:
    refs = {"one": uid}

    assert endpoint(None, None, refs) is None

    assert (endpoint(None, "one", refs) or {})["type"] == "PORT"

    combined = endpoint(
        "one",
        "one",
        refs,
    )

    assert combined and combined["type"] == "IP_ADDRESS" and "portFilter" in combined

    assert rebuild(combined) == combined


@pytest.mark.parametrize(
    ("kind", "key", "value"),
    [
        (
            "NETWORK",
            "networkFilter",
            {
                "networkIds": [uid],
                "matchOpposite": True,
            },
        ),
        (
            "DOMAIN",
            "domainFilter",
            {
                "type": "DOMAINS",
                "domains": ["example.org"],
            },
        ),
        (
            "APPLICATION",
            "applicationFilter",
            {
                "applicationIds": [1],
            },
        ),
        (
            "MAC_ADDRESS",
            "macAddressFilter",
            {
                "macAddresses": ["02:00:00:00:00:01"],
            },
        ),
        (
            "PORT",
            "portFilter",
            {
                "type": "PORTS",
                "matchOpposite": False,
                "items": [
                    {
                        "type": "PORT_NUMBER",
                        "value": 443,
                    }
                ],
            },
        ),
        (
            "IP_ADDRESS",
            "ipAddressFilter",
            {
                "type": "IP_ADDRESSES",
                "matchOpposite": False,
                "items": [
                    {
                        "type": "IP_ADDRESS",
                        "value": "192.0.2.1",
                    },
                    {
                        "type": "SUBNET",
                        "value": "2001:db8::/32",
                    },
                ],
            },
        ),
    ],
)
def test_shapes(
    kind: str,
    key: str,
    value: dict[str, object],
) -> None:
    raw: dict[str, object] = {
        "type": kind,
        key: value,
    }

    assert rebuild(raw) == raw

    with pytest.raises(ValueError):
        rebuild(
            {
                **raw,
                "extra": True,
            }
        )


def test_loss() -> None:
    with pytest.raises(ValueError, match="Lossy"):
        rebuild(
            {
                "type": "PORT",
                "portFilter": {
                    "type": "PORTS",
                    "matchOpposite": False,
                    "items": [
                        {
                            "type": "PORT_NUMBER",
                            "value": 443,
                            "extra": 1,
                        }
                    ],
                },
            }
        )


def test_source(tmp_path: Path) -> None:
    (tmp_path / "zones.yaml").write_text("zones: [Lab, Test]")

    (tmp_path / "network-lists.yaml").write_text(
        "network_lists: [{name: Web, kind: PORTS}]"
    )

    (tmp_path / "policies").mkdir()

    (tmp_path / "policies/r.yaml").write_text("policies: []")

    path = tmp_path / "templates.yaml"

    text = "templates: [{name: Demo, action: ALLOW, protocol: TCP, source_ports: Web}]"

    path.write_text(text)

    assert compile_config(tmp_path).templates[0].source_ports == "Web"

    path.write_text(text.replace("Web", "Missing"))

    with pytest.raises(ValueError):
        compile_config(tmp_path)


def test_custom_filters(tmp_path: Path) -> None:
    from unifi_firewall.reconcile import render

    (tmp_path / "zones.yaml").write_text("zones: [Lab, Demo]")

    (tmp_path / "network-lists.yaml").write_text("network_lists: []")

    (tmp_path / "policies").mkdir()

    (tmp_path / "policies/r.yaml").write_text("policies: []")

    path = tmp_path / "templates.yaml"

    ip = (
        "{type: IP_ADDRESS, ipAddressFilter: {type: IP_ADDRESSES,"
        " matchOpposite: true, items: "
        "[{type: IP_ADDRESS, value: 192.0.2.1}]}}"
    )

    def write(options: str) -> None:
        path.write_text("templates: [{name: Demo, action: ALLOW, " + options + "}]")

    write("source_filter: " + ip)

    t = compile_config(tmp_path).templates[0]

    assert (render(t.source_filter, None, None, {}) or {})["type"] == "IP_ADDRESS"

    for bad in (
        "source_filter: " + ip + ", source_list: Bad",
        "source_filter: {type: DOMAIN, domainFilter: {type: DOMAINS,"
        " domains: [example.org]}}",
        "destination_filter: {type: PORT, portFilter: {type: PORTS,"
        " matchOpposite: false, items: [{type: PORT_NUMBER, value: 80}]}}",
    ):
        write(bad)

        with pytest.raises(ValueError):
            compile_config(tmp_path)
