from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

from unifi_firewall.client import Site
from unifi_firewall.models.network import Network
from unifi_firewall.models.policy import FirewallPolicy
from unifi_firewall.models.zone import FirewallZone
from unifi_firewall.ordering import PolicyOrder
from unifi_firewall.snapshot import Snapshot
from unifi_firewall.snapshot_audit import audit_snapshot

a, b, n, p = [UUID(int=i) for i in range(1, 5)]


def sample() -> Snapshot:
    now = datetime.now(UTC)

    net = Network.model_validate(
        {
            "id": n,
            "name": "Demo",
            "enabled": True,
            "default": True,
            "management": "DEMO",
            "zoneId": a,
        }
    )

    zones = tuple(
        FirewallZone.model_validate(
            {
                "id": zone,
                "name": "Demo",
                "networkIds": ids,
            }
        )
        for zone, ids in [(a, [n]), (b, [])]
    )

    policy = FirewallPolicy.model_validate(
        {
            "id": p,
            "name": "Demo",
            "index": 1,
            "enabled": True,
            "metadata": {
                "origin": "USER_DEFINED",
            },
            "action": {
                "type": "ALLOW",
            },
            "source": {
                "zoneId": a,
                "trafficFilter": {
                    "networkFilter": {
                        "networkIds": [n],
                    }
                },
            },
            "destination": {
                "zoneId": b,
            },
            "ipProtocolScope": {
                "ipVersion": "IPV4",
            },
            "loggingEnabled": False,
            "reportFlowEnabled": True,
        }
    )

    order = PolicyOrder.model_validate(
        {
            "orderedFirewallPolicyIds": {
                "beforeSystemDefined": [p],
                "afterSystemDefined": [],
            }
        }
    )

    return Snapshot(
        now,
        now,
        0.1,
        Site(id=UUID(int=10), name="Demo"),
        (net,),
        zones,
        (policy,),
        (),
        frozenset(),
        frozenset(),
        frozenset(),
        (((a, b), order),),
    )


def test_consistent() -> None:
    s = sample()

    assert audit_snapshot(s) == {}

    assert audit_snapshot(replace(s, policies=(), orders=())) == {}


def test_orders() -> None:
    s = sample()

    assert audit_snapshot(replace(s, orders=())) == {"missing_pairs": 1}

    assert audit_snapshot(replace(s, orders=s.orders * 2)) == {"duplicate_pairs": 1}

    assert audit_snapshot(replace(s, policies=())) == {
        "extra_pairs": 1,
        "order_unexpected": 1,
    }


def test_members() -> None:
    s = sample()

    assert audit_snapshot(replace(s, networks=())) == {
        "unresolved": 1,
        "unknown_filter_network": 1,
    }

    assert audit_snapshot(replace(s, wan=frozenset({n}))) == {
        "ambiguous": 1,
    }

    assert audit_snapshot(replace(s, zones=s.zones[:1])) == {
        "unknown_policy_zone": 1,
    }


def test_invalid_filter() -> None:
    s = sample()

    policy = s.policies[0]

    endpoint = policy.source.model_copy(
        update={
            "traffic_filter": {
                "networkFilter": {},
            },
        }
    )

    bad = policy.model_copy(update={"source": endpoint})

    assert audit_snapshot(replace(s, policies=(bad,))) == {
        "invalid_network_filter": 1,
    }


def test_system_only() -> None:
    s = sample()

    policy = s.policies[0]

    metadata = policy.metadata.model_copy(update={"origin": "SYSTEM_DEFINED"})

    system = policy.model_copy(update={"metadata": metadata})

    assert (
        audit_snapshot(
            replace(
                s,
                policies=(system,),
                orders=(),
            )
        )
        == {}
    )
