from uuid import UUID

import pytest

from unifi_firewall.models.policy import FirewallPolicy
from unifi_firewall.policies import policy_key


def rule(**changes: object) -> FirewallPolicy:
    data: dict[str, object] = {
        "id": UUID(int=1),
        "name": "fixture",
        "index": 1,
        "enabled": True,
        "metadata": {"origin": "USER_DEFINED"},
        "action": {"type": "ALLOW"},
        "source": {"zoneId": UUID(int=2)},
        "destination": {"zoneId": UUID(int=3)},
        "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": False,
        "reportFlowEnabled": False,
    }
    return FirewallPolicy.model_validate(data | changes)


def test_identity_and_state_order() -> None:
    a = rule(connectionStateFilter=["RELATED", "ESTABLISHED"])
    b = rule(
        id=UUID(int=4),
        name="another",
        description="example",
        index=7,
        metadata={"origin": "SYSTEM_DEFINED"},
        connectionStateFilter=["ESTABLISHED", "RELATED", "RELATED"],
    )
    assert len({policy_key(a), policy_key(b)}) == 1
    assert a.states == ("RELATED", "ESTABLISHED")
    assert repr(policy_key(a)) == "PolicyKey()"


@pytest.mark.parametrize(
    "change",
    [
        {"enabled": False},
        {"action": {"type": "BLOCK"}},
        {"action": {"type": "ALLOW", "allowReturnTraffic": False}},
        {"source": {"zoneId": UUID(int=3)}},
        {"destination": {"zoneId": UUID(int=2)}},
        {"ipProtocolScope": {"ipVersion": "IPV6"}},
        {"connectionStateFilter": []},
        {"connectionStateFilter": ["NEW"]},
        {"loggingEnabled": True},
        {"reportFlowEnabled": True},
    ],
)
def test_distinct_fields(change: dict[str, object]) -> None:
    assert policy_key(rule()) != policy_key(rule(**change))


def test_nested_filters() -> None:
    def scoped(values: list[int], reverse: bool = False) -> FirewallPolicy:
        raw = {"type": "EXAMPLE", "values": values}
        return rule(
            source={
                "zoneId": UUID(int=2),
                "trafficFilter": dict(reversed(raw.items())) if reverse else raw,
            }
        )

    key = policy_key(scoped([1, 2]))
    assert key == policy_key(scoped([1, 2], True))
    assert key != policy_key(scoped([2, 1]))
