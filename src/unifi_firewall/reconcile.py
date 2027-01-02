"""Read-only comparison of declared fields against a validated inventory."""

from collections import Counter
from uuid import UUID

from .desired import Desired
from .snapshot import Snapshot
from .snapshot_audit import audit_snapshot


def reconcile(
    cfg: Desired,
    s: Snapshot,
    *,
    preview: bool = False,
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

    entries: dict[str, dict[str, int]] = {}

    def record(
        number: int,
        status: str,
        fields: tuple[str, ...] = (),
    ) -> None:
        counts[status] += 1

        action = {
            "missing": "create_candidate",
            "changed": "update_candidate",
            "matching": "unchanged",
        }.get(status, "blocked")

        entries[f"rule_{number:04d}"] = {
            action: 1,
            status: 1,
            **dict.fromkeys(fields, 1),
        }

    for number, rule in enumerate(cfg.rules, 1):
        p, t = rule.policy, rule.settings

        src, dst = zones[p.source], zones[p.destination]

        required = {
            t.source_list,
            t.destination_list,
            t.ports,
        } - {None}

        if len(src) != 1 or len(dst) != 1 or not required.issubset(lists):
            record(number, "unresolved")
            continue

        if p.adopt_id is None:
            record(number, "collision" if p.name in names else "missing")
            continue

        uid = UUID(p.adopt_id)

        if uid not in users:
            record(number, "invalid_binding")
            continue

        x = users[uid]

        bound.add(uid)

        if any(other.name == p.name and other.id != uid for other in s.policies):
            record(number, "collision")
            continue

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
                "type": "NAMED_PROTOCOL",
                "protocol": {"name": t.protocol},
                "matchOpposite": False,
            }
        )

        if (
            x.scope.ip_version not in ("IPV4", "IPV4_AND_IPV6")
            or x.action.type not in ("ALLOW", "BLOCK")
            or x.source.traffic_filter is not None
            or x.destination.traffic_filter is not None
            or not set(x.states or ()).issubset(
                {"NEW", "ESTABLISHED", "RELATED", "INVALID"}
            )
            or x.states == ()
            or (
                proto is not None
                and proto
                not in [
                    {
                        "type": "NAMED_PROTOCOL",
                        "protocol": {"name": name},
                        "matchOpposite": False,
                    }
                    for name in ("TCP", "UDP")
                ]
            )
        ):
            record(number, "unsupported")
            continue

        actual = (
            x.name,
            x.enabled,
            x.action.type,
            x.logging_enabled,
            x.report_flow_enabled,
            x.scope.ip_version,
            bool(x.action.allow_return_traffic),
            sorted(x.states or ()),
            x.source.traffic_filter,
            x.destination.traffic_filter,
            proto,
        )

        target = (
            p.name,
            p.enabled,
            t.action,
            t.logging,
            t.report_flow,
            t.ip_version,
            t.return_traffic,
            sorted(t.states or []),
            endpoint(t.source_list, None),
            endpoint(t.destination_list, t.ports),
            expected,
        )

        labels = (
            "name",
            "enabled",
            "action",
            "logging",
            "report_flow",
            "ip_version",
            "return_traffic",
            "states",
            "source_filter",
            "destination_filter",
            "protocol",
        )

        fields = tuple(
            k
            for k, a, b in zip(
                labels,
                actual,
                target,
                strict=True,
            )
            if a != b
        )

        if misplaced:
            fields += ("placement",)

        if inversion:
            fields += ("relative_order",)

        record(
            number,
            "changed" if fields else "matching",
            fields,
        )

    review = sum(counts.values()) - counts["matching"]

    result = {
        "summary": {
            "desired": len(cfg.rules),
            "review": review,
            "bound": len(bound),
            "unmanaged": len(users) - len(bound),
            "excluded": len(s.policies) - len(users),
        },
        "comparison": dict(counts),
    }

    if preview:
        blocked = review - counts["changed"] - counts["missing"]

        result["plan"] = {
            "creates": counts["missing"],
            "updates": counts["changed"],
            "blocked": blocked,
            "deletes": 0,
            "writes": 0,
        }

        result.update(entries)

    return result
