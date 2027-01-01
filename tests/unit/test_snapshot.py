from unittest.mock import create_autospec
from uuid import UUID

import pytest

from unifi_firewall.client import Site, UniFiClient
from unifi_firewall.exceptions import (
    ConfigurationError,
    ControllerResponseError,
)
from unifi_firewall.models.policy import FirewallPolicy
from unifi_firewall.ordering import PolicyOrder
from unifi_firewall.snapshot import collect_snapshot


def test_snapshot() -> None:
    client = create_autospec(
        UniFiClient,
        instance=True,
    )

    uid, a, b = [UUID(int=i) for i in range(1, 4)]

    client.list_sites.return_value = [Site(id=uid, name="Private demo")]

    client.list_networks.return_value = []
    client.list_firewall_zones.return_value = []
    client.list_traffic_matching_lists.return_value = []

    client.zone_resource_ids.return_value = {
        "wan": {a},
        "vpn_server": set(),
        "tunnel": set(),
    }

    def rule(i: int, origin: str) -> FirewallPolicy:
        return FirewallPolicy.model_validate(
            {
                "id": UUID(int=i),
                "name": "Demo",
                "index": i,
                "enabled": True,
                "metadata": {
                    "origin": origin,
                },
                "action": {
                    "type": "ALLOW",
                },
                "source": {
                    "zoneId": a,
                },
                "destination": {
                    "zoneId": b if i < 6 else a,
                },
                "ipProtocolScope": {
                    "ipVersion": "IPV4",
                },
                "loggingEnabled": False,
                "reportFlowEnabled": True,
            }
        )

    client.list_firewall_policies.return_value = [
        rule(4, "USER_DEFINED"),
        rule(5, "USER_DEFINED"),
        rule(6, "DERIVED"),
        rule(7, "SYSTEM_DEFINED"),
    ]

    order = PolicyOrder.model_validate(
        {
            "orderedFirewallPolicyIds": {
                "beforeSystemDefined": [
                    UUID(int=5),
                    UUID(int=4),
                ],
                "afterSystemDefined": [],
            }
        }
    )

    client.get_policy_order.return_value = order

    events: list[str] = []

    snapshot = collect_snapshot(
        client,
        str(uid),
        events.append,
    )

    assert snapshot.orders == (((a, b), order),)

    assert len(snapshot.policies) == 4

    assert snapshot.wan == frozenset({a})

    assert snapshot.seconds >= 0
    assert snapshot.started.tzinfo is not None

    assert events[-1] == "Ordering 1/1"

    assert "Private demo" not in repr(snapshot)

    client.get_policy_order.assert_called_once_with(
        uid,
        a,
        b,
    )

    assert len(client.method_calls) == 7

    client.get_policy_order.side_effect = ControllerResponseError("failed")

    with pytest.raises(ControllerResponseError):
        collect_snapshot(client, uid)


def test_inaccessible_site() -> None:
    client = create_autospec(
        UniFiClient,
        instance=True,
    )

    client.list_sites.return_value = []

    with pytest.raises(ConfigurationError):
        collect_snapshot(client, UUID(int=1))

    assert len(client.method_calls) == 1
