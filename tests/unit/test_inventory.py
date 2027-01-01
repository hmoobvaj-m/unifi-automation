from uuid import UUID

from unifi_firewall.inventory import classify_members
from unifi_firewall.models.network import Network
from unifi_firewall.models.zone import FirewallZone


def test_classify_members() -> None:
    a, b, c, d, e, f = [UUID(int=i) for i in range(6)]

    network = Network.model_validate(
        {
            "id": a,
            "name": "Demo",
            "enabled": True,
            "default": True,
            "management": "DEMO",
        }
    )

    zones = [
        FirewallZone.model_validate(
            {
                "id": UUID(int=10),
                "name": "Demo",
                "networkIds": [a, b, c, d, e, f],
            }
        ),
        FirewallZone.model_validate(
            {
                "id": UUID(int=11),
                "name": "Empty",
                "networkIds": [],
            }
        ),
        FirewallZone.model_validate(
            {
                "id": UUID(int=12),
                "name": "Unknown",
            }
        ),
    ]

    resources = {
        "wan": {b, e},
        "vpn_server": {c, e},
        "tunnel": {d},
    }

    assert classify_members([network], zones, resources) == {
        UUID(int=10): {
            a: "network",
            b: "wan",
            c: "vpn_server",
            d: "tunnel",
            e: "ambiguous",
            f: "unresolved",
        },
        UUID(int=11): {},
    }
