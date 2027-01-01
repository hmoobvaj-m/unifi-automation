from uuid import UUID

from pydantic import AliasPath, BaseModel, Field

from .models.policy import FirewallPolicy

type Pair = tuple[UUID, UUID]


class PolicyOrder(BaseModel, frozen=True):
    before: tuple[UUID, ...] = Field(
        validation_alias=AliasPath(
            "orderedFirewallPolicyIds",
            "beforeSystemDefined",
        ),
        repr=False,
    )

    after: tuple[UUID, ...] = Field(
        validation_alias=AliasPath(
            "orderedFirewallPolicyIds",
            "afterSystemDefined",
        ),
        repr=False,
    )


def audit_order(
    pair: Pair,
    order: PolicyOrder,
    policies: list[FirewallPolicy],
) -> dict[str, int]:
    group = [
        policy
        for policy in policies
        if (
            policy.source.zone_id,
            policy.destination.zone_id,
        )
        == pair
    ]

    users = {
        policy.id: policy.index
        for policy in group
        if policy.metadata.origin == "USER_DEFINED"
    }

    system = [
        policy.index for policy in group if policy.metadata.origin == "SYSTEM_DEFINED"
    ]

    ids = order.before + order.after

    seen = set(ids)

    indexes = [users[uid] for uid in ids if uid in users]

    return {
        "missing": len(users.keys() - seen),
        "unexpected": len(seen - users.keys()),
        "duplicates": len(ids) - len(seen),
        "overlap": len(set(order.before).intersection(order.after)),
        "index_ties": len(indexes) - len(set(indexes)),
        "out_of_order": int(indexes != sorted(indexes)),
        "before_conflicts": sum(
            users[uid] >= min(system) for uid in order.before if uid in users and system
        ),
        "after_conflicts": sum(
            users[uid] <= max(system) for uid in order.after if uid in users and system
        ),
    }
