from uuid import UUID

from unifi_firewall.models.policy import FirewallPolicy
from unifi_firewall.ordering import PolicyOrder, audit_order


def test_order_audit() -> None:
    src, dst, a, b, c, d = [UUID(int=i) for i in range(1, 7)]

    def row(
        uid: UUID,
        index: int,
        origin: str = "USER_DEFINED",
    ) -> FirewallPolicy:
        return FirewallPolicy.model_validate(
            {
                "id": uid,
                "index": index,
                "name": "Demo",
                "enabled": True,
                "metadata": {
                    "origin": origin,
                },
                "action": {
                    "type": "ALLOW",
                },
                "source": {
                    "zoneId": src,
                },
                "destination": {
                    "zoneId": dst,
                },
                "ipProtocolScope": {
                    "ipVersion": "IPV4",
                },
                "loggingEnabled": False,
                "reportFlowEnabled": True,
            }
        )

    rows = [
        row(a, 1),
        row(b, 3),
        row(c, 2, "SYSTEM_DEFINED"),
        row(d, 4, "DERIVED"),
    ]

    def check(
        left: list[UUID],
        right: list[UUID],
    ) -> dict[str, int]:
        order = PolicyOrder.model_validate(
            {
                "orderedFirewallPolicyIds": {
                    "beforeSystemDefined": left,
                    "afterSystemDefined": right,
                }
            }
        )

        return audit_order((src, dst), order, rows)

    assert not any(check([a], [b]).values())

    assert check([a], [])["missing"] == 1

    assert check([a, c, d], [b])["unexpected"] == 2

    assert check([a], [a, b])["overlap"] == 1

    assert check([a, a], [b])["duplicates"] == 1

    bad = check([b], [a])

    assert bad["out_of_order"] == 1
    assert bad["before_conflicts"] == 1
    assert bad["after_conflicts"] == 1
