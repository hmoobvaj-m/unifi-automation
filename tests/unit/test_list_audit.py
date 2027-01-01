import json
from uuid import UUID

import pytest
from pydantic import ValidationError

from unifi_firewall.list_audit import audit_lists
from unifi_firewall.models.matching import (
    InlineAddresses,
    MatchingList,
    PortItem,
    PortList,
)
from unifi_firewall.models.policy import FirewallPolicy, PolicyEndpoint


def ref(i: int) -> dict[str, object]:
    return {
        "type": "TRAFFIC_MATCHING_LIST",
        "matchOpposite": False,
        "trafficMatchingListId": str(UUID(int=i)),
    }


def test_audit() -> None:
    port = PortItem(
        type="PORT_NUMBER",
        value=443,
    )

    lists: list[MatchingList] = [
        PortList(
            id=UUID(int=i),
            name="Demo",
            type="PORTS",
            items=(port,) if i < 3 else (),
        )
        for i in (1, 2, 3)
    ]

    zone = str(UUID(int=10))

    policy = FirewallPolicy.model_validate_json(
        json.dumps(
            {
                "id": zone,
                "index": 1,
                "name": "Demo",
                "enabled": True,
                "action": {"type": "ALLOW"},
                "metadata": {"origin": "USER_DEFINED"},
                "source": {
                    "zoneId": zone,
                    "trafficFilter": {
                        "type": "IP_ADDRESS",
                        "ipAddressFilter": ref(1),
                        "portFilter": ref(1),
                    },
                },
                "destination": {
                    "zoneId": zone,
                    "trafficFilter": {
                        "type": "PORT",
                        "portFilter": ref(4),
                    },
                },
                "ipProtocolScope": {
                    "ipVersion": "IPV4",
                },
                "loggingEnabled": False,
                "reportFlowEnabled": True,
            }
        )
    )

    assert audit_lists([policy], lists) == {
        "references": 3,
        "referenced_lists": 1,
        "unreferenced_lists": 2,
        "missing_ids": 1,
        "wrong_type_references": 1,
        "empty_lists": 1,
        "duplicate_groups": 1,
    }


def test_inline() -> None:
    data = {
        "zoneId": str(UUID(int=1)),
        "trafficFilter": {
            "type": "IP_ADDRESS",
            "ipAddressFilter": {
                "type": "IP_ADDRESSES",
                "matchOpposite": True,
                "items": [
                    {
                        "type": "IP_ADDRESS",
                        "value": "192.0.2.1",
                    }
                ],
            },
            "portFilter": {
                "type": "PORTS",
                "matchOpposite": False,
                "items": [
                    {
                        "type": "PORT_NUMBER",
                        "value": 443,
                    }
                ],
            },
        },
    }

    endpoint = PolicyEndpoint.model_validate_json(json.dumps(data))

    assert endpoint.traffic_filter == data["trafficFilter"]
    assert endpoint.filters
    assert endpoint.filters.addresses
    assert endpoint.filters.addresses.opposite
    assert endpoint.filters.ports is not None


@pytest.mark.parametrize(
    "bad",
    [
        {
            "type": "TRAFFIC_MATCHING_LIST",
            "matchOpposite": True,
        },
        {
            **ref(1),
            "items": [],
        },
        {
            "type": "PORTS",
            "matchOpposite": False,
            "items": [
                {"type": "UNKNOWN", "value": 443},
            ],
        },
    ],
)
def test_invalid_filter(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        PolicyEndpoint.model_validate(
            {
                "zoneId": UUID(int=1),
                "trafficFilter": {
                    "portFilter": bad,
                },
            }
        )


@pytest.mark.parametrize(
    "kind,value,version",
    [
        ("IP_ADDRESS", "192.0.2.1", 4),
        ("IP_ADDRESS", "2001:db8::1", 6),
        ("SUBNET", "192.0.2.0/24", 4),
        ("SUBNET", "2001:db8::/64", 6),
        ("SUBNET", "2001:db8::1/64", None),
        ("IP_ADDRESS", "invalid", None),
        ("IP_ADDRESS", 123, None),
    ],
)
def test_inline_ip(
    kind: str,
    value: object,
    version: int | None,
) -> None:
    data = json.dumps(
        {
            "type": "IP_ADDRESSES",
            "matchOpposite": False,
            "items": [
                {
                    "type": kind,
                    "value": value,
                }
            ],
        }
    )

    if version is None:
        with pytest.raises(ValidationError):
            InlineAddresses.model_validate_json(data)

        return

    item = InlineAddresses.model_validate_json(data).items[0]

    assert item.value.version == version
    assert str(item.value) == value
