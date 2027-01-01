"""Read-only comparison of declared fields against a validated inventory."""

from collections import Counter
from uuid import UUID

from .desired import Desired
from .snapshot import Snapshot
from .snapshot_audit import audit_snapshot


def reconcile(
    cfg: Desired,
    s: Snapshot,
) -> dict[str, dict[str, int]]:
    if audit_snapshot(s):
        raise ValueError("Inconsistent snapshot")

    counts: Counter[str] = Counter(
        dict.fromkeys(
            (
                "missing",
                "collision",
                "unresolved",
                "invalid_binding",
                "unsupported",
                "matching",
                "changed",
            ),
            0,
        )
    )

    users = {x.id: x for x in s.policies if x.metadata.origin == "USER_DEFINED"}

    names = {x.name for x in s.policies}

    zones = {name: [z.id for z in s.zones if z.name == name] for name in cfg.zones}

    refs = {r.name: [x for x in s.lists if x.name == r.name] for r in cfg.lists}

    lists = {
        r.name: str(refs[r.name][0].id)
        for r in cfg.lists
        if len(refs[r.name]) == 1 and refs[r.name][0].type == r.kind
    }

    positions = {
        uid: (side, i)
        for _, o in s.orders
        for side, ids in (
            ("before", o.before),
            ("after", o.after),
        )
        for i, uid in enumerate(ids)
    }

    bound: set[UUID] = set()

    last: dict[tuple[str, str, str], int] = {}

    for rule in cfg.rules:
        p, t = rule.policy, rule.settings

        src, dst = zones[p.source], zones[p.destination]

        required = {
            t.source_list,
            t.destination_list,
            t.ports,
        } - {None}

        if len(src) != 1 or len(dst) != 1 or not required.issubset(lists):
            counts["unresolved"] += 1
            continue

        if p.adopt_id is None:
            counts["collision" if p.name in names else "missing"] += 1
            continue

        uid = UUID(p.adopt_id)

        if uid not in users:
            counts["invalid_binding"] += 1
            continue

        x = users[uid]

        bound.add(uid)

        side, index = positions[uid]

        group = (
            p.source,
            p.destination,
            p.position,
        )

        pair = (
            x.source.zone_id,
            x.destination.zone_id,
        )

        misplaced = pair != (src[0], dst[0]) or side != p.position

        inversion = index <= last.get(group, -1)

        if not misplaced:
            last[group] = max(
                index,
                last.get(group, -1),
            )

        def endpoint(
            address: str | None,
            port: str | None,
        ) -> dict[str, object] | None:
            return {
                k: {
                    "type": "TRAFFIC_MATCHING_LIST",
                    "matchOpposite": False,
                    "trafficMatchingListId": lists[v],
                }
                for k, v in (
                    ("ipAddressFilter", address),
                    ("portFilter", port),
                )
                if v is not None
            } or None

        proto = x.scope.protocol_filter

        expected = (
            None
            if t.protocol == "ANY"
            else {
                "type": "PROTOCOL",
                "protocol": {"name": t.protocol},
                "matchOpposite": False,
            }
        )

        if (
            x.states is not None
            or x.action.allow_return_traffic
            or x.scope.ip_version != "IPV4"
            or (proto is not None and proto != expected)
        ):
            counts["unsupported"] += 1
            continue

        actual = (
            x.name,
            x.enabled,
            x.action.type,
            x.logging_enabled,
            x.source.traffic_filter,
            x.destination.traffic_filter,
            proto,
        )

        target = (
            p.name,
            p.enabled,
            t.action,
            t.logging,
            endpoint(t.source_list, None),
            endpoint(t.destination_list, t.ports),
            expected,
        )

        counts[
            "changed" if misplaced or inversion or actual != target else "matching"
        ] += 1

    review = sum(counts.values()) - counts["matching"]

    return {
        "summary": {
            "desired": len(cfg.rules),
            "review": review,
            "bound": len(bound),
            "unmanaged": len(users) - len(bound),
            "excluded": len(s.policies) - len(users),
        },
        "comparison": dict(counts),
    }
