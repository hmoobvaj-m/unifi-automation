from collections import Counter, defaultdict
from math import isfinite
from uuid import UUID

from pydantic import BaseModel, ValidationError

from .inventory import classify_members
from .list_audit import audit_lists
from .models.policy import FirewallPolicy
from .ordering import Pair, audit_order
from .snapshot import Snapshot


class _NetworkFilter(BaseModel):
    networkIds: tuple[UUID, ...]


def audit_snapshot(s: Snapshot) -> dict[str, int]:
    issues: Counter[str] = Counter()

    issues["invalid_duration"] = int(not isfinite(s.seconds) or s.seconds < 0)

    issues["reversed_time"] = int(s.finished < s.started)

    nets = {n.id for n in s.networks}
    zones = {z.id for z in s.zones}

    issues["duplicate_networks"] = len(s.networks) - len(nets)

    issues["duplicate_zones"] = len(s.zones) - len(zones)

    issues["duplicate_lists"] = len(s.lists) - len({item.id for item in s.lists})

    issues["duplicate_policies"] = len(s.policies) - len({p.id for p in s.policies})

    resources = {
        "wan": set(s.wan),
        "vpn_server": set(s.vpn_server),
        "tunnel": set(s.tunnel),
    }

    members = classify_members(
        list(s.networks),
        list(s.zones),
        resources,
    )

    issues["unavailable_membership"] = len(zones - members.keys())

    ids = Counter(uid for group in members.values() for uid in group)

    issues["multiple_zones"] = sum(count > 1 for count in ids.values())

    kinds = Counter(kind for group in members.values() for kind in group.values())

    for key in ("ambiguous", "unresolved"):
        issues[key] = kinds[key]

    forward = {
        (network.id, network.zone_id)
        for network in s.networks
        if network.zone_id is not None
    }

    reverse = {
        (uid, zone) for zone, group in members.items() for uid in group if uid in nets
    }

    issues["unknown_network_zone"] = sum(zone not in zones for _, zone in forward)

    issues["missing_reverse"] = sum(zone in members for _, zone in forward - reverse)

    issues["missing_forward"] = len(reverse - forward)

    groups: dict[Pair, list[FirewallPolicy]] = defaultdict(list)

    expected: set[Pair] = set()

    for policy in s.policies:
        pair = (
            policy.source.zone_id,
            policy.destination.zone_id,
        )

        groups[pair].append(policy)

        if policy.metadata.origin == "USER_DEFINED":
            expected.add(pair)

        for endpoint in (
            policy.source,
            policy.destination,
        ):
            issues["unknown_policy_zone"] += endpoint.zone_id not in zones

            raw = endpoint.traffic_filter or {}

            if "networkFilter" in raw:
                try:
                    network_filter = _NetworkFilter.model_validate(raw["networkFilter"])

                except ValidationError:
                    issues["invalid_network_filter"] += 1

                else:
                    issues["unknown_filter_network"] += sum(
                        uid not in nets for uid in network_filter.networkIds
                    )

    actual = {pair for pair, _ in s.orders}

    issues["missing_pairs"] = len(expected - actual)
    issues["extra_pairs"] = len(actual - expected)
    issues["duplicate_pairs"] = len(s.orders) - len(actual)

    for pair, order in s.orders:
        result = audit_order(
            pair,
            order,
            groups[pair],
        )

        for key, count in result.items():
            issues["order_" + key] += count

    lists = audit_lists(
        list(s.policies),
        list(s.lists),
    )

    issues["unknown_list"] = lists["missing_ids"]

    issues["wrong_list_type"] = lists["wrong_type_references"]

    return dict(+issues)
